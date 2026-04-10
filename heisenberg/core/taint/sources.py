"""Taint source/sink/sanitiser catalogues (core/taint/sources.py).

Pure DATA - no logic, no I/O. These catalogues are the input to the taint
tracer once it lands (docs/MIGRATION.md). Kept as data in the skeleton so
rule authors can extend them without touching engine code.
"""

from __future__ import annotations

SOURCES: tuple[tuple[str, str], ...] = (
    ("getDeviceId", "device identifier"),
    ("getSubscriberId", "device identifier"),
    ("getSimSerialNumber", "device identifier"),
    ("getLine1Number", "device identifier"),
    ("LocationManager", "location"),
    ("getLastKnownLocation", "location"),
    ("ContactsContract", "contacts"),
    ("TelephonyManager", "telephony"),
    ("ClipboardManager", "clipboard"),
    ("MediaStore", "media"),
    ("SensorManager", "sensors"),
    ("AccountManager", "accounts"),
    ("getInstalledPackages", "installed packages"),
    ("content://sms", "SMS/MMS content"),
    ("content://mms", "SMS/MMS content"),
)

SINKS: tuple[tuple[str, str], ...] = (
    ("Log;", "log output"),
    ("SharedPreferences", "local storage"),
    ("FileOutputStream", "file write"),
    ("SQLite", "database write"),
    ("Intent.putExtra", "inter-process transport"),
    ("WebView.loadUrl", "web transport"),
    ("addJavascriptInterface", "JS bridge"),
    ("HttpURLConnection", "network"),
    ("OkHttp", "network"),
    ("Retrofit", "network"),
    ("Socket", "network"),
    ("Firebase", "network"),
)

SANITISERS: tuple[str, ...] = (
    "MessageDigest",
    "HMac",
    "Cipher",
    "truncate",
    "anonymise",
    "hashCode",
)

__all__ = ["SOURCES", "SINKS", "SANITISERS"]
