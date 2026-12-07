#!/bin/sh
# Compare a Maven release with one of its line that raeva matches, on the
# fixtures that show where Maven's behaviour depends on the release:
#
#   test-fixtures/maven-releases/qualify.sh <scratch> <reference-home> <new-home> <settings.xml> <raeva>
#
# The homes are unpacked apache-maven-3.9.x or 3.10.x distributions, such
# as 3.9.16, the newest raeva follows, and a new 3.9.17; settings.xml
# reaches the plugins the fixtures run (a mirror of Central, say). From the repository root it runs
# plugins.py on both, maven-modes/differential.py on the new release
# against the expectations of its line, and parity.py on every maven-parity
# case on both, then prints what differs. Last, probes.py runs its probes
# of behaviours patch releases changed (lifecycle mappings, rootDirectory,
# os overrides, repeated profile ids) on both and prints what each gave,
# and compares the plugin versions each Maven executes for its extension
# fixtures with those the raeva binary <raeva> locks.
# Exit 1 when anything differs: each difference is a behaviour to bisect,
# then model or refuse.
set -eu
if [ $# -ne 5 ]; then
    echo "usage: $0 <scratch> <reference-home> <new-home> <settings.xml> <raeva>" >&2
    exit 2
fi
absolute() { (CDPATH='' cd -P -- "$(dirname -- "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename -- "$1")"); }
mkdir -p "$1"
scratch=$(absolute "$1")
reference=$(absolute "$2")
new=$(absolute "$3")
settings=$(absolute "$4")
raeva=$(absolute "$5")
here=$(dirname "$0")
version() { basename "$1"/lib/maven-core-*.jar .jar | sed 's/^maven-core-//'; }
status=0

python3 -I "$here/plugins.py" "$scratch/plugins" "$reference" "$new" || status=1

tail="$scratch/modes-plugins"
if [ ! -d "$tail" ]; then
    mkdir -p "$scratch/seed"
    printf '%s\n' '<project><modelVersion>4.0.0</modelVersion><groupId>seed</groupId>' \
        '<artifactId>seed</artifactId><version>1</version><packaging>pom</packaging></project>' \
        > "$scratch/seed/pom.xml"
    (cd "$scratch/seed" && MAVEN_SKIP_RC=1 HOME="$scratch/seed" "$new/bin/mvn" -B -q \
        -Duser.home="$scratch/seed" -Dmaven.repo.local="$tail" -s "$settings" \
        org.apache.maven.plugins:maven-dependency-plugin:3.8.1:list)
fi
python3 -I "$here/../maven-modes/differential.py" "$scratch/modes" \
    --maven "$(version "$new")=$new/bin/mvn" --tail "$tail" --settings "$settings" \
    > "$scratch/modes.txt" || status=1
grep -v '^ok' "$scratch/modes.txt" || true

for home in "$reference" "$new"; do
    python3 -I "$here/parity.py" run "$scratch/parity" "$home" \
        --settings "$settings" > /dev/null
done
python3 -I "$here/parity.py" diff "$scratch/parity" \
    "$(version "$reference")" "$(version "$new")" > "$scratch/parity.txt" || status=1
grep -v '^diff ' "$scratch/parity.txt" || true

python3 -I "$here/probes.py" "$scratch/probes" "$reference" "$new" --settings "$settings" \
    --raeva "$raeva" || status=1
exit $status
