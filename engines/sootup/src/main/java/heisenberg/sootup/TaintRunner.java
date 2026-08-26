package heisenberg.sootup;

/*
 * HEISENBERG SootUp taint runner - the engine entry point.
 *
 * Usage (invoked by the Python adapter as a subprocess):
 *
 *   java -Xmx<memory> -cp "<install>/lib/*" heisenberg.sootup.TaintRunner \
 *        --apk <app.apk> --platforms <android-platforms dir> [--android-jar] \
 *        [--watchdog <seconds>] [--max-findings <n>]
 *
 * `--android-jar` is OPTIONAL and OFF by default: source/sink detection is
 * signature-based (no framework bodies needed), and skipping the android.jar
 * keeps memory bounded on 4 GB-class machines. With it, CHA additionally
 * resolves framework edges - useful for deep path reconstruction only.
 *
 * stdout: ONE JSON document (the stable engine contract):
 * {
 *   "tool": "sootup",
 *   "contract": 1,
 *   "apk": "<path>",
 *   "api_level": 33,
 *   "classes_total": 1234, "app_classes": 567, "methods_with_bodies": 2345,
 *   "source_sites": 8, "solver": "ifds-heros", "callgraph": "cha",
 *   "seconds": 25.4,
 *   "findings": [ {
 *       "source": "<android.telephony.TelephonyManager: java.lang.String getDeviceId()>",
 *       "source_label": "device identifier",
 *       "source_method": "<com.x.Main: void leak()>",
 *       "source_stmt": 42,
 *       "sink": "<java.net.URL: void <init>(java.lang.String)>",
 *       "sink_label": "network",
 *       "sink_method": "<com.x.Net: void send()>",
 *       "sink_stmt": 7,
 *       "path": ["<com.x.Main: void leak()>", "<com.x.Net: void send()>"]
 *   } ]
 * }
 *
 * Exit codes: 0 = analysis completed (findings or not), 2 = usage error,
 * 3 = watchdog fired (run too long), 4 = analysis crashed.
 *
 * The runner makes NO network calls and writes NO files: stdout only.
 */

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sootup.apk.frontend.ApkAnalysisInputLocation;
import sootup.apk.frontend.DexBodyInterceptors;
import sootup.apk.frontend.main.AndroidVersionInfo;
import sootup.analysis.interprocedural.ifds.JimpleIFDSSolver;
import sootup.analysis.interprocedural.icfg.JimpleBasedInterproceduralCFG;
import sootup.callgraph.CallGraph;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.jimple.common.expr.AbstractInvokeExpr;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.model.Body;
import sootup.core.model.SootClass;
import sootup.core.model.SootMethod;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.java.core.JavaSootClass;
import sootup.java.core.views.JavaView;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;

public final class TaintRunner {

  private static final Logger LOG = LoggerFactory.getLogger(TaintRunner.class);

  private static final AtomicBoolean WATCHDOG_FIRED = new AtomicBoolean(false);

  public static void main(String[] args) throws Exception {
    long startedAt = System.currentTimeMillis();
    Path apk = null;
    Path platforms = null;
    int watchdogSecondsValue = 0;
    int maxFindings = 500;
    boolean withAndroidJar = false;

    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case "--apk":
          apk = Paths.get(args[++i]);
          break;
        case "--platforms":
          platforms = Paths.get(args[++i]);
          break;
        case "--watchdog":
          watchdogSecondsValue = Integer.parseInt(args[++i]);
          break;
        case "--max-findings":
          maxFindings = Integer.parseInt(args[++i]);
          break;
        case "--android-jar":
          withAndroidJar = true;
          break;
        default:
          usage("unknown argument: " + args[i]);
      }
    }
    if (apk == null || platforms == null) {
      usage("--apk and --platforms are required");
      return;
    }
    if (watchdogSecondsValue > 0) {
      final int watchdogSeconds = watchdogSecondsValue;
      final long watchdogMillis = watchdogSeconds * 1000L;
      Thread watchdog =
          new Thread(
              () -> {
                try {
                  Thread.sleep(watchdogMillis);
                } catch (InterruptedException ignored) {
                  // normal shutdown
                }
                if (WATCHDOG_FIRED.compareAndSet(false, true)) {
                  System.err.println(
                      "sootup-runner: watchdog fired after " + watchdogSeconds + "s - aborting");
                  Runtime.getRuntime().halt(3);
                }
              },
              "heisenberg-watchdog");
      watchdog.setDaemon(true);
      watchdog.start();
    }

    try {
      run(apk, platforms, maxFindings, withAndroidJar, startedAt);
    } catch (UsageError e) {
      usage(e.getMessage());
    } catch (Throwable t) {
      // An analysis crash is an honest error - never a silent empty result.
      System.err.println("sootup-runner: analysis failed: " + t);
      t.printStackTrace();
      System.exit(4);
    }
  }

  private static void usage(String message) {
    System.err.println("usage: TaintRunner --apk <file.apk> --platforms <dir>"
        + " [--watchdog <s>] [--max-findings <n>]");
    System.err.println("error: " + message);
    System.exit(2);
  }

  private static final class UsageError extends RuntimeException {
    UsageError(String message) {
      super(message);
    }
  }

  private static void run(
      Path apk, Path platforms, int maxFindings, boolean withAndroidJar, long startedAt)
      throws Exception {
    // -- 1. view: APK DEX classes (+ android.jar only when asked for) --------
    AndroidVersionInfo info = new AndroidVersionInfo(apk, platforms.toString());
    int api = info.getApi_version(); // parses the manifest, clamps to installed

    ApkAnalysisInputLocation apkLocation =
        new ApkAnalysisInputLocation(
            apk, info, DexBodyInterceptors.Default.bodyInterceptors());
    List<sootup.core.inputlocation.AnalysisInputLocation> locations = new ArrayList<>(2);
    locations.add(apkLocation);
    if (withAndroidJar) {
      Path androidJar = firstAndroidJar(platforms);
      if (androidJar != null) {
        locations.add(
            new JavaClassPathAnalysisInputLocation(
                androidJar.toString(), SourceType.Library));
      }
    }
    JavaView view = new JavaView(locations);

    // -- 2. pre-scan: find source sites in app classes -----------------------
    TaintProblem.MethodSites sites = new TaintProblem.MethodSites();
    int classesTotal = 0;
    int appClasses = 0;
    int methodsWithBodies = 0;
    Set<MethodSignature> sourceContainingMethods = new LinkedHashSet<>();

    Iterable<JavaSootClass> allClasses = view.getClasses()::iterator;
    for (JavaSootClass clazz : allClasses) {
      classesTotal++;
      if (isLibrary(clazz)) {
        continue;
      }
      appClasses++;
      for (SootMethod method : clazz.getMethods()) {
        if (!method.hasBody()) {
          continue;
        }
        methodsWithBodies++;
        Body body;
        try {
          body = method.getBody();
        } catch (Exception e) {
          continue; // unparseable body - honest partial scan
        }
        String methodSig = method.getSignature().toString();
        List<Stmt> stmts = body.getStmts();
        for (int idx = 0; idx < stmts.size(); idx++) {
          Stmt stmt = stmts.get(idx);
          sites.index(stmt, idx, methodSig);
          AbstractInvokeExpr expr = TaintProblem.invokeOf(stmt);
          if (expr == null) {
            continue;
          }
          MethodSignature callee = expr.getMethodSignature();
          String cls = callee.getDeclClassType().getFullyQualifiedName();
          String name = callee.getName();
          if (SourceSinkTable.source(cls, name) != null) {
            sites.addSource(stmt);
            sourceContainingMethods.add(method.getSignature());
          }
        }
      }
    }

    // -- 3. call graph (CHA) seeded from the source-containing methods -------
    CallGraph cg = null;
    try {
      cg =
          new ClassHierarchyAnalysisAlgorithm(view)
              .initialize(new ArrayList<>(sourceContainingMethods));
    } catch (Exception e) {
      LOG.debug("CHA construction failed", e);
    }

    // -- 4. IFDS taint propagation -------------------------------------------
    List<TaintProblem.SinkHit> hits = new ArrayList<>();
    if (!sites.sourceStmts.isEmpty()) {
      JimpleBasedInterproceduralCFG icfg =
          new JimpleBasedInterproceduralCFG(cg, view, false, false);
      LinkedHashSet<TaintProblem.SinkHit> dedupe = new LinkedHashSet<>();
      TaintProblem problem =
          new TaintProblem(
              icfg,
              sites,
              hit -> {
                if (dedupe.add(hit)) {
                  hits.add(hit);
                }
              });
      JimpleIFDSSolver<TaintProblem.TaintFact, JimpleBasedInterproceduralCFG> solver =
          new JimpleIFDSSolver<>(problem);
      solver.solve();
    }

    // -- 5. method-level paths via the CHA graph -----------------------------
    Map<String, TaintProblem.SinkHit> best = new LinkedHashMap<>();
    for (TaintProblem.SinkHit hit : hits) {
      best.putIfAbsent(hit.origin, hit);
    }
    List<Map.Entry<String, TaintProblem.SinkHit>> limited =
        new ArrayList<>(best.entrySet());
    if (limited.size() > maxFindings) {
      limited = limited.subList(0, maxFindings);
    }

    StringBuilder json = new StringBuilder(4096);
    double seconds = (System.currentTimeMillis() - startedAt) / 1000.0;
    json.append("{\n");
    json.append("  \"tool\": \"sootup\",\n");
    json.append("  \"contract\": 1,\n");
    json.append("  \"apk\": ").append(q(apk.toString())).append(",\n");
    json.append("  \"api_level\": ").append(api).append(",\n");
    json.append("  \"classes_total\": ").append(classesTotal).append(",\n");
    json.append("  \"app_classes\": ").append(appClasses).append(",\n");
    json.append("  \"methods_with_bodies\": ").append(methodsWithBodies).append(",\n");
    json.append("  \"source_sites\": ").append(sites.sourceStmts.size()).append(",\n");
    json.append("  \"solver\": \"ifds-heros\",\n");
    json.append("  \"callgraph\": \"cha\",\n");
    json.append("  \"sanitisers\": ")
        .append(SourceSinkTable.SANITISER_CLASSES.size()
            + SourceSinkTable.SANITISER_METHODS.size())
        .append(",\n");
    json.append("  \"seconds\": ").append(String.format("%.1f", seconds)).append(",\n");
    json.append("  \"findings\": [");
    boolean first = true;
    for (Map.Entry<String, TaintProblem.SinkHit> entry : limited) {
      TaintProblem.SinkHit hit = entry.getValue();
      List<String> path =
          (cg != null) ? methodPath(cg, hit.sourceMethod, hit.sinkMethod) : new ArrayList<>();
      if (!first) {
        json.append(",");
      }
      first = false;
      json.append("\n    {");
      json.append("\"source\": ").append(q(hit.origin)).append(", ");
      json.append("\"source_label\": ").append(q(hit.sourceApi)).append(", ");
      json.append("\"source_method\": ").append(q(hit.sourceMethod)).append(", ");
      json.append("\"source_stmt\": ").append(hit.sourceStmt).append(", ");
      json.append("\"sink\": ").append(q(hit.sinkApi)).append(", ");
      json.append("\"sink_label\": ").append(q(hit.sinkLabel)).append(", ");
      json.append("\"sink_method\": ").append(q(hit.sinkMethod)).append(", ");
      json.append("\"sink_stmt\": ").append(hit.sinkStmt).append(", ");
      json.append("\"path\": [");
      for (int i = 0; i < path.size(); i++) {
        if (i > 0) {
          json.append(", ");
        }
        json.append(q(path.get(i)));
      }
      json.append("]}");
    }
    json.append("\n  ]\n}\n");
    System.out.print(json);
    System.out.flush();
  }

  // -- helpers ---------------------------------------------------------------

  private static boolean isLibrary(SootClass clazz) {
    try {
      return clazz.isLibraryClass();
    } catch (Exception e) {
      return true;
    }
  }

  private static Path firstAndroidJar(Path platforms) {
    try (java.util.stream.Stream<Path> dirs = Files.list(platforms)) {
      Optional<Path> any =
          dirs.filter(d -> d.getFileName().toString().startsWith("android-"))
              .map(d -> d.resolve("android.jar"))
              .filter(p -> p.toFile().isFile())
              .findFirst();
      return any.orElse(null);
    } catch (Exception e) {
      return null;
    }
  }

  /**
   * BFS over the CHA call graph: any method-level path from the source
   * method to the sink method. The dataflow itself was solver-verified; this
   * path explains HOW the taint could travel - it is reporting, not proof.
   */
  private static List<String> methodPath(CallGraph cg, String from, String to) {
    List<String> out = new ArrayList<>();
    if (from.equals(to)) {
      out.add(from);
      return out;
    }
    try {
      MethodSignature source = parseSig(from);
      MethodSignature sink = parseSig(to);
      if (source == null || sink == null) {
        return out;
      }
      Deque<MethodSignature> queue = new ArrayDeque<>();
      Map<MethodSignature, MethodSignature> parent = new HashMap<>();
      queue.add(source);
      Set<MethodSignature> seen = new HashSet<>();
      seen.add(source);
      boolean found = false;
      int budget = 20000; // BFS node budget - reporting aid, not the analysis
      while (!queue.isEmpty() && budget-- > 0) {
        MethodSignature cur = queue.poll();
        if (cur.equals(sink)) {
          found = true;
          break;
        }
        for (CallGraph.Call call : cg.callsFrom(cur)) {
          MethodSignature nxt = call.targetMethodSignature();
          if (seen.add(nxt)) {
            parent.put(nxt, cur);
            queue.add(nxt);
          }
        }
      }
      if (found) {
        Deque<String> chain = new ArrayDeque<>();
        MethodSignature cur = sink;
        chain.addFirst(cur.toString());
        while (!cur.equals(source)) {
          MethodSignature p = parent.get(cur);
          if (p == null) {
            break;
          }
          chain.addFirst(p.toString());
          cur = p;
        }
        out.addAll(chain);
      } else {
        out.add(from);
        out.add(to);
      }
    } catch (Exception e) {
      out.add(from);
      out.add(to);
    }
    return out;
  }

  private static final sootup.java.core.JavaIdentifierFactory IDS =
      new sootup.java.core.JavaIdentifierFactory();
  private static MethodSignature parseSig(String s) {
    try {
      return IDS.parseMethodSignature(s);
    } catch (Exception e) {
      return null;
    }
  }

  /** JSON string literal escaping (kept tiny: the contract is plain text). */
  private static String q(String s) {
    if (s == null) {
      return "\"\"";
    }
    StringBuilder b = new StringBuilder(s.length() + 8);
    b.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"':
          b.append("\\\"");
          break;
        case '\\':
          b.append("\\\\");
          break;
        case '\n':
          b.append("\\n");
          break;
        case '\r':
          b.append("\\r");
          break;
        case '\t':
          b.append("\\t");
          break;
        default:
          if (c < 0x20) {
            b.append(String.format("\\u%04x", (int) c));
          } else {
            b.append(c);
          }
      }
    }
    b.append('"');
    return b.toString();
  }

  /** Parses the manifest out of the APK - kept for the pre-1.4 fallback. */
  @SuppressWarnings("unused")
  private static InputStream manifestOf(Path apk) throws Exception {
    try (ZipFile zip = new ZipFile(apk.toFile())) {
      ZipEntry entry = zip.getEntry("AndroidManifest.xml");
      return (entry != null) ? zip.getInputStream(entry) : null;
    }
  }

  private TaintRunner() {}
}
