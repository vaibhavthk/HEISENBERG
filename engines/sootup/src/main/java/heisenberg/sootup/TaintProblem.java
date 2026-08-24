package heisenberg.sootup;

/*
 * HEISENBERG SootUp runner - the IFDS source->sink taint problem.
 *
 * A forward interprocedural taint analysis on Jimple:
 *
 *  DOMAIN    one fact per (tainted local, taint origin). The origin records
 *            the source API and the method+stmt where the taint was born,
 *            so every sink hit carries a re-checkable origin.
 *  SOURCES    the value-returning APIs of SourceSinkTable.SOURCES. The taint
 *            is created on the assigned local when the result of such a call
 *            is stored (`x = source()`).
 *  SINKS     the APIs of SourceSinkTable.SINKS. A hit is recorded when a
 *            tainted local is used as an argument (or receiver) of a sink
 *            call, in the SAME method or in a callee that received the
 *            taint through a parameter.
 *  SANITISERS a call into a sanitiser class/method KILLS the taint of the
 *            values it receives - a sanitised path never reaches tier 3.
 *
 * Precision honestly stated: facts are local variables (no heap/field
 * tracking, no alias tracking), the call graph is CHA. This is the SAME
 * precision class as the behaviour engines, but with a solver-verified
 * dataflow between the source statement and the sink statement.
 */

import heros.FlowFunction;
import heros.FlowFunctions;
import heros.template.DefaultIFDSTabulationProblem;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import sootup.analysis.interprocedural.icfg.JimpleBasedInterproceduralCFG;
import sootup.core.jimple.common.Local;
import sootup.core.jimple.common.LValue;
import sootup.core.jimple.common.Value;
import sootup.core.jimple.common.expr.AbstractInstanceInvokeExpr;
import sootup.core.jimple.common.expr.AbstractInvokeExpr;
import sootup.core.jimple.common.stmt.AbstractDefinitionStmt;
import sootup.core.jimple.common.stmt.JAssignStmt;
import sootup.core.jimple.common.stmt.JInvokeStmt;
import sootup.core.model.SootMethod;
import sootup.core.signatures.MethodSignature;
import sootup.core.jimple.common.stmt.Stmt;

final class TaintProblem
    extends DefaultIFDSTabulationProblem<
        Stmt, TaintProblem.TaintFact, SootMethod, JimpleBasedInterproceduralCFG> {

  /** The taint domain: a tainted local + where the taint was born. */
  static final class TaintFact {
    final String local; // local variable name in the CURRENT body
    final String origin; // stable origin id: "<source sig>@<container method>#<stmt idx>"
    final String sourceApi; // human label of the source API
    final String sourceMethod; // method containing the source site
    final int sourceStmt; // statement index of the source site

    TaintFact(String local, String origin, String sourceApi, String sourceMethod, int sourceStmt) {
      this.local = local;
      this.origin = origin;
      this.sourceApi = sourceApi;
      this.sourceMethod = sourceMethod;
      this.sourceStmt = sourceStmt;
    }

    @Override
    public boolean equals(Object o) {
      if (!(o instanceof TaintFact)) {
        return false;
      }
      TaintFact f = (TaintFact) o;
      return f.local.equals(local) && f.origin.equals(origin);
    }

    @Override
    public int hashCode() {
      return 31 * local.hashCode() + origin.hashCode();
    }
  }

  /** One recorded sink hit - the evidence the harvest layer cites. */
  static final class SinkHit {
    final String origin;
    final String sourceApi;
    final String sourceMethod;
    final int sourceStmt;
    final String sinkApi; // full method signature of the sink API
    final String sinkLabel; // human label of the sink kind
    final String sinkMethod; // method containing the sink call
    final int sinkStmt; // statement index of the sink call

    SinkHit(
        String origin,
        String sourceApi,
        String sourceMethod,
        int sourceStmt,
        String sinkApi,
        String sinkLabel,
        String sinkMethod,
        int sinkStmt) {
      this.origin = origin;
      this.sourceApi = sourceApi;
      this.sourceMethod = sourceMethod;
      this.sourceStmt = sourceStmt;
      this.sinkApi = sinkApi;
      this.sinkLabel = sinkLabel;
      this.sinkMethod = sinkMethod;
      this.sinkStmt = sinkStmt;
    }
  }

  /** Sink hits are recorded as flow functions see them; the runner dedupes. */
  interface SinkCollector {
    void record(SinkHit hit);
  }

  private final SinkCollector collector;
  private final MethodSites sites;
  private final TaintFact ZERO = new TaintFact("<zero>", "<zero>", "<zero>", "<zero>", -1);

  TaintProblem(JimpleBasedInterproceduralCFG icfg, MethodSites sites, SinkCollector collector) {
    super(icfg);
    this.sites = sites;
    this.collector = collector;
  }

  @Override
  protected FlowFunctions<Stmt, TaintFact, SootMethod> createFlowFunctionsFactory() {
    return new FlowFunctions<Stmt, TaintFact, SootMethod>() {

      // -- intraprocedural: local-to-local transfer --------------------------

      @Override
      public FlowFunction<TaintFact> getNormalFlowFunction(Stmt curr, Stmt succ) {
        if (curr instanceof JAssignStmt && !isCallStmt(curr)) {
          JAssignStmt def = (JAssignStmt) curr;
          final String left = localName(def.getLeftOp());
          final String rightText = def.getRightOp().toString();
          final Value rightOp = def.getRightOp();
          if (left == null) {
            return identity();
          }
          return new FlowFunction<TaintFact>() {
            @Override
            public Set<TaintFact> computeTargets(TaintFact d) {
              Set<TaintFact> out = new LinkedHashSet<>(2);
              if (d.equals(ZERO)) {
                out.add(d);
                return out;
              }
              if (left.equals(d.local)) {
                // re-assignment kills the taint unless the RHS still reads it
                if (rightText.contains(d.local)) {
                  out.add(d);
                }
              } else {
                out.add(d);
                if (usesLocal(rightOp, d.local)) {
                  // x = <expr reading y> with y tainted -> x inherits the taint
                  out.add(
                      new TaintFact(left, d.origin, d.sourceApi, d.sourceMethod, d.sourceStmt));
                }
              }
              return out;
            }
          };
        }
        return identity();
      }

      // -- entering a callee: tainted args -> tainted params ------------------

      @Override
      public FlowFunction<TaintFact> getCallFlowFunction(Stmt callStmt, SootMethod callee) {
        final AbstractInvokeExpr expr = invokeOf(callStmt);
        final List<Local> params = new ArrayList<>();
        if (callee.hasBody()) {
          params.addAll(callee.getBody().getParameterLocals());
        }
        return new FlowFunction<TaintFact>() {
          @Override
          public Set<TaintFact> computeTargets(TaintFact d) {
            if (d.equals(ZERO) || expr == null) {
              // the zero value never enters a callee: only real taints do
              return Collections.emptySet();
            }
            Set<TaintFact> out = new LinkedHashSet<>(2);
            for (int i = 0; i < expr.getArgCount() && i < params.size(); i++) {
              if (usesLocal(expr.getArg(i), d.local)) {
                out.add(
                    new TaintFact(
                        params.get(i).getName(), d.origin, d.sourceApi, d.sourceMethod, d.sourceStmt));
              }
            }
            return out;
          }
        };
      }

      // -- leaving a callee: params back to caller args, return value out ----

      @Override
      public FlowFunction<TaintFact> getReturnFlowFunction(
          Stmt callSite, SootMethod calleeMethod, Stmt exitStmt, Stmt returnSite) {
        final AbstractInvokeExpr callerExpr = invokeOf(callSite);
        final List<Local> params = new ArrayList<>();
        if (calleeMethod.hasBody()) {
          params.addAll(calleeMethod.getBody().getParameterLocals());
        }
        final boolean returning =
            exitStmt instanceof sootup.core.jimple.common.stmt.JReturnStmt;
        final String returnedLocal =
            returning
                ? localName(
                    ((sootup.core.jimple.common.stmt.JReturnStmt) exitStmt).getOp())
                : null;
        return new FlowFunction<TaintFact>() {
          @Override
          public Set<TaintFact> computeTargets(TaintFact d) {
            if (d.equals(ZERO)) {
              // zero never returns out of a callee: only real taints do
              return Collections.emptySet();
            }
            Set<TaintFact> out = new LinkedHashSet<>(2);
            // (a) param taint back onto the caller's argument local is NOT
            // mapped: it multiplies facts without adding real leak paths -
            // the callee's own returns carry the taint out instead.
            // (b) a tainted returned value lands on the caller's assignment
            if (returnedLocal != null && returnedLocal.equals(d.local)) {
              if (callSite instanceof JAssignStmt) {
                String target = localName(((JAssignStmt) callSite).getLeftOp());
                if (target != null) {
                  out.add(
                      new TaintFact(target, d.origin, d.sourceApi, d.sourceMethod, d.sourceStmt));
                }
              }
            }
            return out;
          }
        };
      }

      // -- passing over a call: sources born, sinks detected, sanitisers kill -

      @Override
      public FlowFunction<TaintFact> getCallToReturnFlowFunction(Stmt callSite, Stmt returnSite) {
        final AbstractInvokeExpr expr = invokeOf(callSite);
        final MethodSignature calleeSig = (expr != null) ? expr.getMethodSignature() : null;
        final String container = sites.methodOf(callSite);
        final int stmtIdx = sites.indexOf(callSite);
        return new FlowFunction<TaintFact>() {
          @Override
          public Set<TaintFact> computeTargets(TaintFact d) {
            if (expr == null || calleeSig == null) {
              return Collections.singleton(d);
            }
            String className = calleeSig.getDeclClassType().getFullyQualifiedName();
            String methodName = calleeSig.getName();
            Set<TaintFact> out = new LinkedHashSet<>(3);

            // (1) sanitiser boundary: a value USED BY this call dies here
            if (SourceSinkTable.sanitiser(className, methodName)) {
              if (d.equals(ZERO)) {
                out.add(d);
                return out;
              }
              if (!taintedArgOrReceiver(expr, d)) {
                out.add(d); // facts on locals this call never reads survive
              }
              return out;
            }

            // (2) source creation: `x = <source>()` taints x
            if (d.equals(ZERO)) {
              if (callSite instanceof JAssignStmt) {
                Entry src = SourceSinkTable.source(className, methodName);
                if (src != null) {
                  String target = localName(((JAssignStmt) callSite).getLeftOp());
                  if (target != null) {
                    String origin = signatureOf(calleeSig) + "@" + container + "#" + stmtIdx;
                    out.add(new TaintFact(target, origin, src.label, container, stmtIdx));
                  }
                }
              }
              // the zero value is CONSUMED here: the seed ends in a born taint
              // (or dies when the source result is not stored). Zero never
              // wanders further - memory stays bounded to taint-relevant paths.
              return out;
            }

            // (3) sink detection: a tainted ARG or RECEIVER reaches a sink
            if (!d.equals(ZERO)) {
              Entry sink = SourceSinkTable.sink(className, methodName);
              if (sink != null && taintedArgOrReceiver(expr, d)) {
                collector.record(
                    new SinkHit(
                        d.origin,
                        d.sourceApi,
                        d.sourceMethod,
                        d.sourceStmt,
                        signatureOf(calleeSig),
                        sink.label,
                        container,
                        stmtIdx));
              }

              // (4) taint travels THROUGH library calls: a call that READS a
              // tainted value taints its own result (StringBuilder.append
              // chains, String.concat, ...) and, for a constructor call, the
              // freshly-built receiver (new URL(<tainted>) taints the URL).
              if (taintedArgOrReceiver(expr, d)) {
                if (callSite instanceof JAssignStmt) {
                  String target = localName(((JAssignStmt) callSite).getLeftOp());
                  if (target != null) {
                    out.add(
                        new TaintFact(target, d.origin, d.sourceApi, d.sourceMethod, d.sourceStmt));
                  }
                } else if ("<init>".equals(methodName)
                    && expr instanceof AbstractInstanceInvokeExpr) {
                  String receiver = localName(((AbstractInstanceInvokeExpr) expr).getBase());
                  if (receiver != null) {
                    out.add(
                        new TaintFact(
                            receiver, d.origin, d.sourceApi, d.sourceMethod, d.sourceStmt));
                  }
                }
              }
            }

            out.add(d);
            return out;
          }
        };
      }

      private boolean taintedArgOrReceiver(AbstractInvokeExpr expr, TaintFact d) {
        for (int i = 0; i < expr.getArgCount(); i++) {
          if (usesLocal(expr.getArg(i), d.local)) {
            return true;
          }
        }
        if (expr instanceof AbstractInstanceInvokeExpr) {
          String base = localName(((AbstractInstanceInvokeExpr) expr).getBase());
          return base != null && base.equals(d.local);
        }
        return false;
      }
    };
  }

  @Override
  protected TaintFact createZeroValue() {
    return ZERO;
  }

  @Override
  public boolean autoAddZero() {
    // OFF: the zero value must NOT wander the whole reachable graph (that
    // materialises every CFG and explodes memory on real apps). Zero exists
    // ONLY as the seed identity at each source statement, where it is
    // consumed into a born taint. Real taint facts - and only they - enter
    // callees through getCallFlowFunction.
    return false;
  }

  @Override
  public Map<Stmt, java.util.Set<TaintFact>> initialSeeds() {
    Map<Stmt, java.util.Set<TaintFact>> seeds = new java.util.LinkedHashMap<>();
    for (Stmt stmt : sites.sourceStmts) {
      seeds.computeIfAbsent(stmt, k -> new java.util.HashSet<>()).add(ZERO);
    }
    return seeds;
  }

  // -- helpers ---------------------------------------------------------------

  private FlowFunction<TaintFact> identity() {
    return new FlowFunction<TaintFact>() {
      @Override
      public Set<TaintFact> computeTargets(TaintFact d) {
        return Collections.singleton(d);
      }
    };
  }

  private static boolean isCallStmt(Stmt s) {
    return invokeOf(s) != null;
  }

  /** The invoke expression of a statement, for both invoke forms. */
  static AbstractInvokeExpr invokeOf(Stmt s) {
    if (s instanceof JInvokeStmt) {
      return ((JInvokeStmt) s).getInvokeExpr().orElse(null);
    }
    if (s instanceof JAssignStmt) {
      Value right = ((JAssignStmt) s).getRightOp();
      if (right instanceof AbstractInvokeExpr) {
        return (AbstractInvokeExpr) right;
      }
    }
    return null;
  }

  private static String localName(Value v) {
    return (v instanceof Local) ? ((Local) v).getName() : null;
  }

  /** True when the value READS the named local (directly or nested in an expr). */
  static boolean usesLocal(Value v, String local) {
    if (v == null) {
      return false;
    }
    if (v instanceof Local) {
      return ((Local) v).getName().equals(local);
    }
    for (Value used : v.getUses()) {
      if (used instanceof Local && ((Local) used).getName().equals(local)) {
        return true;
      }
    }
    return false;
  }

  private static String localName(LValue v) {
    return (v instanceof Local) ? ((Local) v).getName() : null;
  }

  static String signatureOf(MethodSignature sig) {
    return sig.toString();
  }

  /** The pre-scan result: where sources live + statement indices. */
  static final class MethodSites {
    final List<Stmt> sourceStmts = new ArrayList<>();
    final Map<Stmt, Integer> stmtIndex = new IdentityHashMap<>();
    final Map<Stmt, String> stmtMethod = new IdentityHashMap<>();

    void addSource(Stmt s) {
      sourceStmts.add(s);
    }

    void index(Stmt s, int idx, String method) {
      stmtIndex.put(s, idx);
      stmtMethod.put(s, method);
    }

    int indexOf(Stmt s) {
      Integer i = stmtIndex.get(s);
      return (i == null) ? -1 : i;
    }

    String methodOf(Stmt s) {
      return stmtMethod.getOrDefault(s, "<unknown>");
    }
  }
}
