"""Manifest analysis (core/manifest.py) - pure, in-process.

Parses the binary AndroidManifest.xml (via core/axml.py) into
ManifestInfo, Component inventory (with honest export reasoning) and the
declared permission set. The APKHunt entry-graph and apkAnalyzer
manifest-triage ideas live on top of this module.

Export semantics implemented (platform rules):
  - android:exported explicitly set -> honour it;
  - not set -> exported=True when the component has an intent filter
    (implicit capability), else False (pre-Android-12 default).
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from heisenberg.core.axml import AxmlElement, AxmlError, parse_axml
from heisenberg.models.component import Component, ManifestInfo, Permission
from heisenberg.models.evidence import EvidenceLocation

DANGEROUS_PERMISSIONS: frozenset[str] = frozenset(
    p
    for p in (
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.BODY_SENSORS",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.GET_ACCOUNTS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    )
    if p
)


@dataclass(frozen=True)
class ManifestAnalysis:
    info: ManifestInfo
    components: tuple[Component, ...]
    permissions: tuple[Permission, ...]
    dump_lines: tuple[str, ...]
    dump_attr_index: dict[str, int]  # "component:<name>:<attr>" -> dump line (1-based)


def _to_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value.strip(), 10)
    except (ValueError, TypeError):
        return None


def analyse(manifest_bytes: bytes | None) -> ManifestAnalysis:
    """Parse AndroidManifest.xml bytes into the manifest model.

    A missing payload is reported honestly (parse_status=missing); a
    malformed payload records parse_status=unreadable. Never raises for
    content problems.
    """
    if manifest_bytes is None:
        return ManifestAnalysis(
            info=ManifestInfo(parse_status="missing"),
            components=(),
            permissions=(),
            dump_lines=(),
            dump_attr_index={},
        )
    try:
        root = parse_axml(manifest_bytes)
    except (AxmlError, ValueError, IndexError):
        return ManifestAnalysis(
            info=ManifestInfo(parse_status="unreadable"),
            components=(),
            permissions=(),
            dump_lines=(),
            dump_attr_index={},
        )
    if root is None or root.tag != "manifest":
        return ManifestAnalysis(
            info=ManifestInfo(parse_status="unreadable"),
            components=(),
            permissions=(),
            dump_lines=(),
            dump_attr_index={},
        )

    lines: list[str] = []
    attr_index: dict[str, int] = {}
    components: list[Component] = []
    permissions: list[Permission] = []
    info = ManifestInfo(parse_status="parsed")

    def note(key: str | None, text: str) -> None:
        lines.append(text)
        if key:
            attr_index[key] = len(lines)  # 1-based line number

    # --- root attributes
    info = ManifestInfo(
        parse_status="parsed",
        package=root.attr("package"),
        version_name=root.attr("versionName"),
        version_code=_to_int(root.attr("versionCode")),
        compile_sdk_version=_to_int(root.attr("compileSdkVersion")),
    )
    note(None, f"manifest package={info.package or ''}")
    if info.version_name:
        note("manifest:versionName", f"  versionName={info.version_name}")
    if info.version_code is not None:
        note("manifest:versionCode", f"  versionCode={info.version_code}")

    for child in root.children:
        if child.tag == "uses-permission" or child.tag == "uses-feature":
            name = child.attr("name")
            if name and child.tag == "uses-permission":
                permissions.append(
                    Permission(
                        name=name,
                        protection_level="dangerous" if name in DANGEROUS_PERMISSIONS else None,
                        declared=True,
                    )
                )
                note(f"permission:{name}", f"  uses-permission android.name={name}")
        elif child.tag == "uses-sdk":
            info = _replace_info(
                info,
                min_sdk=_to_int(child.attr("minSdkVersion")),
                target_sdk=_to_int(child.attr("targetSdkVersion")),
            )
            note(None, f"  uses-sdk minSdkVersion={info.min_sdk} targetSdkVersion={info.target_sdk}")
        elif child.tag == "application":
            info = _replace_info(
                info,
                debuggable=_to_bool(child.attr("debuggable")),
                allow_backup=_to_bool(child.attr("allowBackup")),
                uses_cleartext_traffic=_to_bool(child.attr("usesCleartextTraffic")),
            )
            note(
                None,
                f"  application debuggable={info.debuggable} allowBackup={info.allow_backup} usesCleartextTraffic={info.uses_cleartext_traffic}",
            )
            for component_el in child.children:
                if component_el.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    comp = _build_component(component_el)
                    components.append(comp)
                    attrs = " ".join(
                        f"{a.qualified}={a.typed_value}" for _, a in sorted(component_el.attrs.items())
                    )
                    note(f"component:{comp.name}", f"    {component_el.tag} {attrs}".rstrip())
                    for sub in component_el.children:
                        if sub.tag == "intent-filter":
                            actions = []
                            schemes = []
                            for leaf in sub.children:
                                if leaf.tag == "action":
                                    actions.append(leaf.attr("name") or "")
                                if leaf.tag == "data":
                                    scheme = leaf.attr("scheme")
                                    host = leaf.attr("host")
                                    if scheme:
                                        schemes.append(f"{scheme}://{host or ''}")
                            note(None, f"      intent-filter actions={','.join(actions)}")
                            comp_actions = set(comp.intent_actions) | set(actions)
                            comp_schemes = set(comp.deep_links) | set(schemes)
                            comp = _replace_component(
                                comp, intent_actions=tuple(sorted(a for a in comp_actions if a)), deep_links=tuple(sorted(comp_schemes))
                            )
                            components[-1] = comp
        # unknown manifest children are ignored (instrumentation, meta-data...)
    return ManifestAnalysis(
        info=info,
        components=tuple(components),
        permissions=tuple(permissions),
        dump_lines=tuple(lines),
        dump_attr_index=attr_index,
    )


def _replace_info(info: ManifestInfo, **kwargs) -> ManifestInfo:
    return replace(info, **{k: v for k, v in kwargs.items() if v is not None})


def _build_component(element: AxmlElement) -> Component:
    name = element.attr("name") or ""
    exported = _to_bool(element.attr("exported"))
    has_filter = any(child.tag == "intent-filter" for child in element.children)
    if exported is None:
        exported_value = has_filter
        reason = "intent-filter" if has_filter else None
    else:
        exported_value = exported
        reason = "declared-exported"
    actions = tuple(
        leaf.attr("name") or ""
        for child in element.children
        if child.tag == "intent-filter"
        for leaf in child.children
        if leaf.tag == "action"
    )
    return Component(
        kind=element.tag,
        name=name,
        exported=exported_value,
        export_reason=reason,
        permission=element.attr("permission"),
        intent_actions=tuple(a for a in actions if a),
    )


def _replace_component(comp: Component, **kwargs) -> Component:
    return replace(comp, **kwargs)


def evidence_location(attr_index: dict[str, int], key: str) -> EvidenceLocation:
    line = attr_index.get(key, 0)
    return EvidenceLocation(line=line if line > 0 else None)


__all__ = ["DANGEROUS_PERMISSIONS", "ManifestAnalysis", "analyse"]
