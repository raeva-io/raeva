#!/bin/sh
# Lock a Maven test build with raeva, run its tests with the network off,
# then change a dependency version and watch raeva stop the build.
#
# Needs raeva 0.7, git, curl, a JDK, and Maven 3.9 (3.9.1 or later) or 3.10
# on PATH. Everything goes into a new directory: a fresh HOME, so Maven's
# ~/.m2 and raeva's store start empty, and a clone of the KTH maven-hermeto-demo
# project at a pinned commit. On Linux, `unshare -rn` runs raeva without a
# network. Where unshare is missing or not allowed (macOS, or a Linux that
# restricts user namespaces), the script asks you to turn the network off
# after the online sync, before the offline steps.
#
#   sh offline-demo.sh            # in a new temporary directory
#   DEMO_DIR=/some/empty/dir sh offline-demo.sh
#
# Set DEMO_SETTINGS to a settings.xml to copy into the fresh HOME, for a
# network that reaches Maven Central only through a mirror, and DEMO_HOME
# to put that HOME somewhere other than $DEMO_DIR/home.
set -u

REPO=https://github.com/algomaster99/maven-hermeto-demo
REV=e679885f7d315450874d9c51f5bf382ee6c88680

DEMO_DIR=${DEMO_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/raeva-demo.XXXXXX")}
mkdir -p "$DEMO_DIR" || exit 1
export HOME="${DEMO_HOME:-$DEMO_DIR/home}"
export RAEVA_HOME="$HOME/raeva" MAVEN_OPTS="-Duser.home=$HOME" MAVEN_SKIP_RC=1
mkdir -p "$HOME/.m2" "$DEMO_DIR/logs" || exit 1
if [ -n "${DEMO_SETTINGS:-}" ]; then cp "$DEMO_SETTINGS" "$HOME/.m2/settings.xml" || exit 1; fi

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
cmd() { printf '$ %s\n' "$*"; }
pause() { sleep "${DEMO_PAUSE:-1}"; }

if unshare -rn true 2>/dev/null; then
    offline() { unshare -rn "$@"; }
    OFF='unshare -rn'
else
    offline() { "$@"; }
    OFF=''
fi

say "1. Clone the demo project at a pinned commit"
cmd "git clone $REPO"
cmd "git checkout $REV"
git clone -q "$REPO" "$DEMO_DIR/src" && git -C "$DEMO_DIR/src" checkout -q "$REV" || exit 1
cd "$DEMO_DIR/src/01-project" || exit 1
cmd "grep -A2 junit-jupiter pom.xml"
grep -A2 '<artifactId>junit-jupiter</artifactId>' pom.xml | sed 's/^[[:space:]]*//'
pause

say "2. Lock the test build (online)"
cmd "raeva sync --build test"
raeva sync --build test > "$DEMO_DIR/logs/sync.log" 2>&1
rc=$?
tail -n 3 "$DEMO_DIR/logs/sync.log"
echo "exit $rc"
[ "$rc" -eq 0 ] || exit "$rc"
cmd "cat raeva.toml"
cat raeva.toml
cmd "grep -A1 'role = \"test-provider\"' raeva.lock"
grep -A1 'role = "test-provider"' raeva.lock
pause

say "3. No jar in ~/.m2: Maven gets only what raeva.lock pins"
cmd "find ~/.m2 -name '*.jar' | wc -l"
find "$HOME/.m2" -name '*.jar' | wc -l | tr -d ' '
pause

say "4. Turn the network off"
if [ -n "$OFF" ]; then
    cmd "$OFF curl -sS https://repo.maven.apache.org/maven2/"
    offline curl -sS -m 5 -o /dev/null https://repo.maven.apache.org/maven2/ 2>&1
else
    printf 'unshare -rn is not available here. Turn the network off now (Wi-Fi off,\n'
    printf 'cable out), then press Enter. Turn it back on when the script ends.\n'
    read -r _ || exit 1
fi
pause

say "5. Run the tests offline from the lock"
cmd "${OFF:+$OFF }raeva mvn -B -ntp test"
offline raeva mvn -B -ntp test > "$DEMO_DIR/logs/test.log" 2>&1
rc=$?
grep -E '^Running |Tests run:|BUILD' "$DEMO_DIR/logs/test.log" | grep -v ' -- in '
echo "exit $rc"
cmd "find ~/.m2 -name '*.jar' | wc -l"
find "$HOME/.m2" -name '*.jar' | wc -l | tr -d ' '
pause

say "6. Change the JUnit version in pom.xml from 6.1.3 to 6.1.2"
sed 's|<version>6.1.3</version>|<version>6.1.2</version>|' pom.xml > pom.xml.new && mv pom.xml.new pom.xml
cmd "grep -A2 junit-jupiter pom.xml"
grep -A2 '<artifactId>junit-jupiter</artifactId>' pom.xml | sed 's/^[[:space:]]*//'
cmd "${OFF:+$OFF }raeva mvn -B -ntp test"
offline raeva mvn -B -ntp test > "$DEMO_DIR/logs/stale.log" 2>&1
rc=$?
grep -E '^error|^Running ' "$DEMO_DIR/logs/stale.log" | fold -s -w 100
echo "exit $rc"
grep -q '^Running ' "$DEMO_DIR/logs/stale.log" || echo "(Maven did not start)"

say "Done. Full logs: $DEMO_DIR/logs"
