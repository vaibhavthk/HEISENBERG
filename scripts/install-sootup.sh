#!/usr/bin/env bash
# HEISENBERG SootUp engine installer (scripts/install-sootup.sh).
#
# Builds engines/sootup (the IFDS source->sink taint runner over SootUp 4.0.0,
# LGPL-2.1, subprocess-only) and installs it as an engine:
#
#   ~/.heisenberg/engines/sootup/            (or $HEISENBERG_SOOTUP_HOME)
#     +- lib/sootup-taint-runner.jar + dependency jars
#     +- platforms/android-34/android.jar
#     +- sootup.version
#
# Requirements: java 21+, mvn 3.9+, curl. No network use beyond the two
# downloads (SootUp via Maven Central, one android.jar from Sable's
# android-platforms mirror).
#
# The Python adapter (heisenberg/engines/sootup_engine.py) only needs
# `java` on PATH plus this install; HEISENBERG_SOOTUP_XMX overrides the
# JVM heap cap (default 2000m).

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNNER_SRC="$REPO_ROOT/engines/sootup"
HOME_DIR="${HEISENBERG_SOOTUP_HOME:-$HOME/.heisenberg/engines/sootup}"
ANDROID_API="${HEISENBERG_SOOTUP_ANDROID_API:-34}"

command -v java >/dev/null 2>&1 || { echo "java (21+) not found on PATH" >&2; exit 1; }
command -v mvn >/dev/null 2>&1 || { echo "mvn (3.9+) not found on PATH" >&2; exit 1; }

echo "==> building the taint runner (maven, offline-friendly)"
cd "$RUNNER_SRC"
mvn -q -B package -DskipTests
mvn -q -B dependency:copy-dependencies -DoutputDirectory=target/lib

echo "==> installing into $HOME_DIR"
mkdir -p "$HOME_DIR/lib" "$HOME_DIR/platforms/android-$ANDROID_API"
cp target/lib/*.jar "$HOME_DIR/lib/"
cp target/sootup-taint-runner.jar "$HOME_DIR/lib/"
echo "4.0.0" > "$HOME_DIR/sootup.version"

JAR="$HOME_DIR/platforms/android-$ANDROID_API/android.jar"
if [ ! -s "$JAR" ]; then
  echo "==> downloading android-$ANDROID_API platform jar (Sable mirror, ~25 MB)"
  curl -fsSL --retry 3 -o "$JAR" \
    "https://raw.githubusercontent.com/Sable/android-platforms/master/android-$ANDROID_API/android.jar"
fi

echo "==> smoke test"
java -cp "$HOME_DIR/lib/*" heisenberg.sootup.TaintRunner --apk /dev/null --platforms "$HOME_DIR/platforms" --watchdog 5 >/dev/null 2>&1 \
  && echo "    (usage exit expected - runner contract is live)" || true

echo "==> done: heisenberg doctor now reports sootup"
