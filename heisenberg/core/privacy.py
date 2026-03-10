"""Privacy & permission analysis (core/privacy.py) - pure, in-process.

The apkAnalyzer cross-check idea, upgraded: declared permissions are
compared against API usage recovered from the DEX method/field reference
surface. Both directions are reported honestly:

  - used-not-declared: an API needing a dangerous permission is referenced
    but the permission is NOT in the manifest. Either the manifest was
    stripped (analysis evasion) or the code dead-paths.
  - declared-not-used: over-permissioning (least privilege failure).

Also: the SDK inventory with tracker flags (Exodus-style fingerprints,
in-process substring matching over the type surface).
"""

from __future__ import annotations

from dataclasses import dataclass

from heisenberg.core.evidence import snippet_hash
from heisenberg.models.component import Permission, Sdk
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

DUMP_ARTIFACT = "privacy/permissions.dump.txt"

# Permission -> documented platform API signatures found in DEX refs/strings.
_PERMISSION_API_MAP: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("android.permission.READ_PHONE_STATE", (
        "Landroid/telephony/TelephonyManager;->getDeviceId",
        "Landroid/telephony/TelephonyManager;->getImei",
        "Landroid/telephony/TelephonyManager;->getMeid",
        "Landroid/telephony/TelephonyManager;->getSubscriberId",
        "Landroid/telephony/TelephonyManager;->getSimSerialNumber",
    )),
    ("android.permission.READ_SMS", (
        "content://sms",
        "Landroid/telephony/SmsMessage;->createFromPdu",
    )),
    ("android.permission.SEND_SMS", (
        "Landroid/telephony/SmsManager;->sendTextMessage",
        "Landroid/telephony/SmsManager;->sendMultipartTextMessage",
    )),
    ("android.permission.RECEIVE_SMS", (
        "Landroid/telephony/SmsMessage;->createFromPdu",
    )),
    ("android.permission.CALL_PHONE", (
        "Landroid/content/Intent;->ACTION_CALL",
    )),
    ("android.permission.READ_CALL_LOG", (
        "content://call_log",
    )),
    ("android.permission.ACCESS_FINE_LOCATION", (
        "Landroid/location/LocationManager;->requestLocationUpdates",
        "Landroid/location/LocationManager;->getLastKnownLocation",
        "Lcom/google/android/gms/location/FusedLocationProviderClient;",
    )),
    ("android.permission.ACCESS_COARSE_LOCATION", (
        "Landroid/location/LocationManager;->requestLocationUpdates",
        "Landroid/location/LocationManager;->getLastKnownLocation",
    )),
    ("android.permission.READ_CONTACTS", (
        "Landroid/provider/ContactsContract;",
        "content://com.android.contacts",
    )),
    ("android.permission.CAMERA", (
        "Landroid/hardware/camera2/CameraManager;->openCamera",
        "Landroid/hardware/Camera;->open",
    )),
    ("android.permission.RECORD_AUDIO", (
        "Landroid/media/AudioRecord;->",
        "Landroid/media/MediaRecorder;->setAudioSource",
    )),
    ("android.permission.READ_EXTERNAL_STORAGE", (
        "Landroid/os/Environment;->getExternalStorageDirectory",
    )),
)

# Well-known SDK fingerprints (package prefixes from the public Exodus
# tracker database; substring match over the DEX type surface).
_SDK_FINGERPRINTS: tuple[tuple[str, str, str, bool], ...] = (
    # prefix, name, kind, tracker
    ("Lcom/google/android/gms/ads", "Google Mobile Ads", "ads", True),
    ("Lcom/google/android/gms/analytics", "Google Analytics", "analytics", True),
    ("Lcom/google/android/gms/tagmanager", "Google Tag Manager", "analytics", True),
    ("Lcom/google/firebase/analytics", "Firebase Analytics", "analytics", True),
    ("Lcom/facebook/appevents", "Facebook Analytics", "analytics", True),
    ("Lcom/facebook/login", "Facebook Login", "social", False),
    ("Lcom/facebook/share", "Facebook Share", "social", False),
    ("Lcom/appsflyer", "AppsFlyer", "attribution", True),
    ("Lcom/adjust", "Adjust", "attribution", True),
    ("Lcom/amplitude", "Amplitude", "analytics", True),
    ("Lcom/segment/analytics", "Segment", "analytics", True),
    ("Lio/branch/referral", "Branch", "attribution", True),
    ("Lcom/onesignal", "OneSignal", "push", True),
    ("Lcom/crashlytics", "Crashlytics", "crash", False),
    ("Lio/sentry", "Sentry", "crash", False),
    ("Lcom/flurry", "Flurry", "analytics", True),
    ("Lcom/localytics", "Localytics", "analytics", True),
    ("Lcom/kochava", "Kochava", "attribution", True),
    ("Lcom/tapjoy", "Tapjoy", "ads", True),
    ("Lcom/mintegral", "Mintegral", "ads", True),
    ("Lcom/ironsrc", "IronSource", "ads", True),
    ("Lcom/applovin", "AppLovin", "ads", True),
    ("Lcom/chartbeat", "Chartbeat", "analytics", True),
    ("Lcom/mixpanel", "Mixpanel", "analytics", True),
    ("Lcom/newrelic", "New Relic", "monitoring", True),
    ("Lcom/sensorsdata", "Sensors Analytics", "analytics", True),
    ("Lcom/umeng", "Umeng", "analytics", True),
    ("Lcom/unity3d", "Unity", "engine", False),
    ("Lio/flutter", "Flutter", "framework", False),
    ("Lkotlin/", "Kotlin stdlib", "language", False),
    ("Lokhttp3", "OkHttp", "network", False),
    ("Lretrofit2", "Retrofit", "network", False),
    ("Lcom/squareup/picasso", "Picasso", "imaging", False),
    ("Lcom/bumptech/glide", "Glide", "imaging", False),
    ("Lcom/google/gson", "Gson", "serialization", False),
    ("Lorg/jsoup", "Jsoup", "html", False),
    ("Lorg/bouncycastle", "BouncyCastle", "crypto", False),
    ("Lcom/squareup/otto", "Otto", "bus", False),
    ("Lcom/google/dagger", "Dagger", "di", False),
    ("Landroidx/", "AndroidX", "framework", False),
    ("Landroid/support/", "Support Library", "framework", False),
)


@dataclass(frozen=True)
class PrivacyScan:
    permissions: tuple[Permission, ...]
    sdk_inventory: tuple[Sdk, ...]
    findings: tuple[Finding, ...]
    dump_lines: tuple[str, ...]


def analyse(
    declared: tuple[Permission, ...],
    dex_types: tuple[str, ...],
    dex_strings: tuple[str, ...],
    dex_methods: tuple[str, ...],
) -> PrivacyScan:
    """Cross-check declared permissions vs observed API usage + SDK inventory."""
    declared_names = {p.name for p in declared}
    lines: list[str] = []
    findings: list[Finding] = []
    permissions = list(declared)

    def note(text: str) -> int:
        lines.append(text)
        return len(lines)

    surface = "\n".join(dex_methods) + "\n" + "\n".join(dex_strings)

    # --- used vs declared
    used_map: dict[str, str] = {}
    for permission, signatures in _PERMISSION_API_MAP:
        for signature in signatures:
            if signature in surface:
                used_map[permission] = signature
                break

    updated: list[Permission] = []
    for perm in permissions:
        used = used_map.get(perm.name) is not None
        updated.append(Permission(name=perm.name, protection_level=perm.protection_level, declared=True, used=used or None))
    permissions = updated

    for permission, api in used_map.items():
        line = note(f"used: {permission} via {api}")
        if permission not in declared_names:
            findings.append(
                Finding(
                    id=f"HBS-PERM-{len(findings) + 1:03d}",
                    rule="HBS-PERM-USED-NOT-DECLARED",
                    title=f"API requiring {permission.split('.')[-1]} is called but the permission is not declared",
                    severity=Severity.HIGH,
                    tier_contribution=2,
                    confidence=Confidence.MEDIUM,
                    evidence=Evidence(
                        artifact=DUMP_ARTIFACT,
                        entity=api,
                        location=EvidenceLocation(line=line),
                        snippet_hash=snippet_hash(lines[line - 1]),
                    ),
                    masvs=("MASVS-PLATFORM-1",),
                    m1_m10=("M3",),
                    remediation="Declare the permission (the API will throw SecurityException without it) or remove the API usage.",
                    limits="API reference matching, not call-graph proof: the reference may be dead code",
                )
            )
    for perm in permissions:
        if perm.used is None:
            note(f"declared-unused: {perm.name}")
            findings.append(
                Finding(
                    id=f"HBS-PERM-{len(findings) + 1:03d}",
                    rule="HBS-PERM-DECLARED-NOT-USED",
                    title=f"{perm.name.split('.')[-1]} is declared but no matching API usage was observed",
                    severity=Severity.LOW,
                    tier_contribution=1,
                    confidence=Confidence.LOW,
                    evidence=Evidence(
                        artifact=DUMP_ARTIFACT,
                        entity=perm.name,
                        location=EvidenceLocation(line=len(lines)),
                        snippet_hash=snippet_hash(lines[-1]),
                    ),
                    masvs=("MASVS-PRIVACY-1",),
                    m1_m10=("M6",),
                    remediation="Remove the permission (least privilege) unless the usage hides behind reflection.",
                    limits="string-surface matching only: reflective or JNI usage can appear unused",
                )
            )

    # --- SDK inventory
    type_surface = "\n".join(dex_types)
    sdks: list[Sdk] = []
    for prefix, name, kind, tracker in _SDK_FINGERPRINTS:
        if prefix in type_surface:
            sdks.append(Sdk(name=name, version=None, kind=kind, tracker=tracker, evidence=f"type:{prefix}"))
    sdks.sort(key=lambda s: s.name)
    for sdk in sdks:
        note(f"sdk: {sdk.name} kind={sdk.kind} tracker={'yes' if sdk.tracker else 'no'}")
    trackers = [s for s in sdks if s.tracker]
    if trackers:
        findings.append(
            Finding(
                id=f"HBS-PERM-{len(findings) + 1:03d}",
                rule="HBS-TRACKERS-PRESENT",
                title=f"{len(trackers)} tracker SDK(s) embedded: {', '.join(s.name for s in trackers)}",
                severity=Severity.MEDIUM,
                tier_contribution=1,
                confidence=Confidence.MEDIUM,
                evidence=Evidence(
                    artifact=DUMP_ARTIFACT,
                    entity="sdk-inventory",
                    location=EvidenceLocation(line=len(lines)),
                    snippet_hash=snippet_hash(lines[-1]),
                ),
                masvs=("MASVS-PRIVACY-2",),
                m1_m10=("M6",),
                remediation="Verify the tracker list against privacy disclosures (GDPR/Play Data Safety).",
                limits="prefix fingerprints, not versions; an engine (Exodus DB) refines this list when installed",
            )
        )

    return PrivacyScan(
        permissions=tuple(permissions),
        sdk_inventory=tuple(sdks),
        findings=tuple(findings),
        dump_lines=tuple(lines),
    )


__all__ = ["DUMP_ARTIFACT", "PrivacyScan", "analyse"]
