package heisenberg.sootup;

/*
 * HEISENBERG SootUp runner - source/sink/sanitiser catalogue.
 *
 * This table MIRRORS heisenberg/core/taint/sources.py (the in-process data
 * catalogue) so the JVM engine and the Python core speak the same language.
 * Keep both in sync; the harvest layer cites this file's labels verbatim.
 *
 * Matching is quark-style and deliberately coarse on classes (substring on
 * the dotted declaring class name) and exact on method names:
 *   - method == null  -> any method of the class is a hit;
 *   - method == "*"   -> any method of the class is a hit;
 *   - method ends with '*' -> prefix match.
 */

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** One catalogue entry: class substring + method pattern + human label. */
final class Entry {
  final String classContains;
  final String method;
  final String label;

  Entry(String classContains, String method, String label) {
    this.classContains = classContains;
    this.method = method;
    this.label = label;
  }
}

public final class SourceSinkTable {

  // -- sources: value-returning privacy-relevant APIs -----------------------
  // Mirrors SOURCES in core/taint/sources.py; class-level python entries
  // are spelled with their canonical value-returning getters.

  static final List<Entry> SOURCES =
      Collections.unmodifiableList(
          Arrays.asList(
              new Entry("android.telephony.TelephonyManager", "getDeviceId", "device identifier"),
              new Entry("android.telephony.TelephonyManager", "getImei", "device identifier"),
              new Entry("android.telephony.TelephonyManager", "getMeid", "device identifier"),
              new Entry("android.telephony.TelephonyManager", "getSubscriberId", "device identifier"),
              new Entry("android.telephony.TelephonyManager", "getSimSerialNumber", "device identifier"),
              new Entry("android.telephony.TelephonyManager", "getLine1Number", "device identifier"),
              new Entry("android.location.LocationManager", "getLastKnownLocation", "location"),
              new Entry("android.location.Location", "getLatitude", "location"),
              new Entry("android.location.Location", "getLongitude", "location"),
              new Entry("android.location.Location", "getAltitude", "location"),
              new Entry("android.accounts.AccountManager", "getAccounts", "accounts"),
              new Entry("android.accounts.AccountManager", "getAccountsByType", "accounts"),
              new Entry("android.content.ClipboardManager", "getPrimaryClip", "clipboard"),
              new Entry("android.content.ContentResolver", "query", "content provider"),
              new Entry("android.app.ApplicationPackageManager", "getInstalledPackages", "installed packages"),
              new Entry("android.content.pm.PackageManager", "getInstalledPackages", "installed packages"),
              new Entry("android.content.pm.PackageManager", "getInstalledApplications", "installed packages"),
              new Entry("android.net.wifi.WifiInfo", "getMacAddress", "device identifier"),
              new Entry("android.net.wifi.WifiInfo", "getBSSID", "device identifier"),
              new Entry("android.provider.Settings$Secure", "getString", "android id"),
              new Entry("android.os.Build", "getSerial", "device identifier")));

  // -- sinks: where tainted values must not arrive --------------------------
  // Mirrors SINKS in core/taint/sources.py.

  static final List<Entry> SINKS =
      Collections.unmodifiableList(
          Arrays.asList(
              new Entry("android.util.Log", "*", "log output"),
              new Entry("java.io.PrintStream", "println*", "log output"),
              new Entry("java.io.PrintStream", "print*", "log output"),
              new Entry("android.content.SharedPreferences$Editor", "put*", "local storage"),
              new Entry("android.content.SharedPreferences", "put*", "local storage"),
              new Entry("java.io.FileOutputStream", "*", "file write"),
              new Entry("java.io.FileWriter", "*", "file write"),
              new Entry("android.database.sqlite", "*", "database write"),
              new Entry("android.content.Intent", "putExtra", "inter-process transport"),
              new Entry("android.webkit.WebView", "loadUrl", "web transport"),
              new Entry("android.webkit.WebView", "addJavascriptInterface", "JS bridge"),
              new Entry("java.net.HttpURLConnection", "*", "network"),
              new Entry("java.net.URL", "openConnection*", "network"),
              new Entry("java.net.URL", "openStream*", "network"),
              new Entry("java.net.URL", "getContent*", "network"),
              new Entry("okhttp", "*", "network"),
              new Entry("retrofit", "*", "network"),
              new Entry("java.net.Socket", "*", "network"),
              new Entry("firebase", "*", "network")));

  // -- sanitiser boundaries: taint dies crossing these -----------------------
  // Mirrors SANITISERS in core/taint/sources.py: a tainted value hashed or
  // encrypted before the sink is NOT a demonstrated leak (tier 3 requires
  // an unsanitised path). Class-based AND method-name-based members.

  static final List<String> SANITISER_CLASSES =
      Collections.unmodifiableList(
          Arrays.asList(
              "java.security.MessageDigest",
              "javax.crypto.Mac",
              "javax.crypto.Cipher",
              "javax.crypto.spec.SecretKeySpec"));

  static final List<String> SANITISER_METHODS =
      Collections.unmodifiableList(Arrays.asList("truncate", "anonymise", "anonymize", "hashCode"));

  private SourceSinkTable() {}

  /** True when the (dotted class name, method) hits the entry. */
  static boolean hits(Entry e, String dottedClassName, String methodName) {
    if (!dottedClassName.contains(e.classContains)) {
      return false;
    }
    String m = e.method == null ? "*" : e.method;
    if (m.equals("*")) {
      return true;
    }
    if (m.endsWith("*")) {
      return methodName.startsWith(m.substring(0, m.length() - 1));
    }
    return methodName.equals(m);
  }

  /** First matching source entry, or null. */
  static Entry source(String dottedClassName, String methodName) {
    for (Entry e : SOURCES) {
      if (hits(e, dottedClassName, methodName)) {
        return e;
      }
    }
    return null;
  }

  /** First matching sink entry, or null. */
  static Entry sink(String dottedClassName, String methodName) {
    for (Entry e : SINKS) {
      if (hits(e, dottedClassName, methodName)) {
        return e;
      }
    }
    return null;
  }

  /** True when the callee (dotted class + method) is a sanitiser boundary. */
  static boolean sanitiser(String dottedClassName, String methodName) {
    for (String s : SANITISER_CLASSES) {
      if (dottedClassName.contains(s)) {
        return true;
      }
    }
    for (String m : SANITISER_METHODS) {
      if (methodName.equals(m)) {
        return true;
      }
    }
    return false;
  }

  /** Sink category for MASVS mapping (mirrors the harvest layer). */
  static String sinkCategory(Entry e) {
    switch (e.label) {
      case "network":
        return "network";
      case "local storage":
      case "file write":
      case "database write":
      case "log output":
        return "storage";
      case "inter-process transport":
        return "ipc";
      case "web transport":
      case "JS bridge":
        return "webview";
      default:
        return "other";
    }
  }

  static List<String> labels(List<Entry> table) {
    List<String> out = new ArrayList<>();
    for (Entry e : table) {
      out.add(e.classContains + "#" + e.method + "#" + e.label);
    }
    return out;
  }
}
