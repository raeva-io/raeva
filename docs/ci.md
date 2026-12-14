# Checking the lock in CI

On GitHub Actions, use [setup-raeva](https://github.com/raeva-io/setup-raeva).
It installs a pinned raeva, caches the store, and with `check: true` runs
`raeva sync --frozen`, which reads the checkout's Maven settings and
credentials as a Maven build does
([Check a pull request](#check-a-pull-request)).
Its `examples/gitlab-ci.yml` and `examples/Jenkinsfile` show the same check
on GitLab CI and Jenkins. This page lists what any other CI job needs.

### Start with one GitHub Actions step

Commit `raeva.lock` and `raeva.toml` and set the repository variable
`RAEVA_VERSION` to the exact published CLI version that wrote your lock.
Add this step after checkout and JDK setup. Keep your current Maven job.

```yaml
- uses: raeva-io/setup-raeva@afdd31652c05831b5a105ce8f8ee3d8597e92a94 # v1.0.6
  with:
    version: ${{ vars.RAEVA_VERSION }}
    cache: false
    check: true
```

If your runner already has the matching binary, run `raeva sync --frozen`
instead. Pass the same settings, profiles and properties that your build
uses. A green check covers the lock. Keep running your tests.

### Preview a Jenkins build

Start at the directory containing the reactor's top-level `pom.xml`.
If Jenkins supplies a Maven settings file, use the same file and profiles
as the build. For example, with a settings file bound to `MAVEN_SETTINGS`
and an active `ci` profile, run this shell step outside `withMaven`.

```sh
raeva -s "$MAVEN_SETTINGS" -Pci try --platforms linux-x86_64
```

This previews the project dependencies without running plugins or
changing project files. Omit `--platforms` to use the agent's platform.
Once you have reviewed and committed the lock, use the same inputs for
the check and the build.

```sh
raeva -s "$MAVEN_SETTINGS" -Pci sync --frozen
mvn -B -s "$MAVEN_SETTINGS" -Pci verify
```

## Install a pinned release

Pin the raeva version: a lock written by a newer raeva can use a schema
that an older one refuses. Use the same raeva version in every job and on
developer machines: local, relock and check. Pin the archive's SHA-256 too, taken once from the
release's `sha256.sum`, so a replaced release asset fails the job. Set both
as CI variables; this Linux shell step stops at the first failure:

```sh
set -eu
: "${RAEVA_VERSION:?set RAEVA_VERSION to the exact published release that wrote your lock}"
: "${RAEVA_SHA256:?set RAEVA_SHA256 to the archive's SHA-256 from sha256.sum}"
RAEVA_ARCHIVE=raeva-x86_64-unknown-linux-musl.tar.gz
curl --proto '=https' --tlsv1.2 -fsSL -o raeva.tar.gz \
  "https://github.com/raeva-io/raeva/releases/download/v$RAEVA_VERSION/$RAEVA_ARCHIVE"
echo "$RAEVA_SHA256  raeva.tar.gz" | sha256sum -c -
mkdir -p "$HOME/.local/bin"
tar -xzf raeva.tar.gz -C "$HOME/.local/bin" --strip-components=1 --wildcards '*/raeva'
export PATH="$HOME/.local/bin:$PATH"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$HOME/.local/bin" >> "$GITHUB_PATH"; fi
raeva --version
```

`export PATH` lasts for this shell. On GitHub Actions the `GITHUB_PATH`
line puts the directory on the `PATH` of the job's later steps; elsewhere,
use the CI system's path setting or call `$HOME/.local/bin/raeva`.

The musl archive is linked statically, so it runs on x86_64 Linux with glibc
or musl, of any version. On aarch64, take `aarch64-unknown-linux-musl`
([Installation](installation.md)).

## Build offline from the lock

With the build's plugins locked (`raeva sync --build test` once, then
commit `raeva.toml` and `raeva.lock`), one step checks the lock and runs
the build offline:

```sh
raeva mvn -B test
```

It fails before Maven starts, with the exit codes of `raeva sync --frozen`,
when the lock is stale, holds no plugin tables, or was resolved for
another Maven than the launcher runs. Once Maven starts, the step exits
with Maven's status. The `-D`, `-P` and `-s` options among the Maven
arguments, as in `raeva mvn -s ci-settings.xml -Pci -B verify`, go to
both the check and Maven; raeva's own options, such as `-q`, go before
`mvn`. See
[Build offline](offline-builds.md#build-offline-with-the-maven-your-project-uses).

Commit the Maven Wrapper, or pin the Maven the workflow installs.
`raeva sync --build` locks the build for the Maven the launcher runs: the
release `.mvn/wrapper/maven-wrapper.properties` names, or without a
wrapper the `mvn` on `PATH`. On a hosted runner that is the image's Maven,
which moves when the image is updated, and `raeva mvn` then exits 7 until
someone runs `raeva sync --build test` again and commits the result. The
wrapper's release changes only in a commit, which needs the same
([Relock dependency bot pull requests](#relock-dependency-bot-pull-requests)).

## Lock every platform CI runs on

`raeva sync` locks the platform it runs on. When developers write the lock on
a Mac and CI runs Linux, lock both:

```sh
raeva sync --platforms linux-x86_64,macos-aarch64
```

Later syncs keep the platforms the lock records. The names are
`linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`,
`windows-x86_64`, and `windows-aarch64`.

If you add a platform later, its ranges can select releases published
since the first sync. A frozen check replays each section independently.
A normal `export-m2` uses the current platform and JDK. To export sections
with different version lists, give each one a separate `--m2-path` and
select it with `--platforms` and `--jdk`.

A job that checks one platform on a clean runner, `raeva sync --frozen
--platforms linux-x86_64`, also fetches a file the lock pins for linux from
a repository only another platform's POMs declare, as when the linux row
takes the POM windows read there, and holds it to its pin. A repository
only another platform's resolution learns, such as one a remote parent
declares in a Windows profile, is not resolved: the run stops (exit 3,
`OTHER_PLATFORM_ORIGIN`). Check such a lock with `raeva sync --frozen`
without `--platforms`. A plain `raeva sync --platforms` fetches and stops
the same way.

With `[plugins] record`, the recording is made for the section of the OS,
architecture and JDK that runs the sync: the build runs on the host's JDK, so
each JDK `[lock] jdks` lists gets its own, and recording on one keeps the
others' of the same build. `--platforms` does not record other systems, and `raeva sync
--frozen` refuses a lock with no recording for the section it runs on. Run an
online `raeva sync` with the same `-D` and `-P` options on each OS,
architecture and JDK that runs `--frozen`, and commit the result. `raeva doctor`
warns when the lock records only the platform it runs on, and, with
`[plugins] record`, when a section the lock records has no recording.
On Jenkins, run raeva outside a `withMaven` block, or unset
`JAVA_TOOL_OPTIONS` for it: `withMaven` adds `-D` options there that key
the recording, so `--frozen` inside the block refuses a lock recorded elsewhere.

## Name the JDK

POM profiles can activate by JDK version, so raeva needs the JDK the build
uses. It takes the one `mvn` would run, from `JAVA_HOME` or else `PATH`. On
a host with none, such as a bot's, and no `JAVA_VERSION`, `raeva sync` fails
(exit 3) where the JDK version decides what is locked. When
CI builds on several JDKs, list them in `raeva.toml` and run `raeva sync`;
`--frozen` then passes on each:

```toml
[lock]
jdks = ["17", "21"]
```

When `[lock] jdks` is set and the lock records this OS and architecture,
`raeva doctor` warns `HOST_JDK_NOT_LOCKED` if no listed JDK matches the one
it finds or its version is unknown. See
[The JDK version](configuration.md#the-jdk-version).

raeva reads the `-D`, `-P` and `-s` options of `MAVEN_ARGS` and
`.mvn/maven.config`, and the `-D` options of `MAVEN_OPTS` and the other
JVM option variables, as `mvn` does, after the mavenrc files ran. Pass
raeva the same `-s` as `mvn` on its command line. A `-gs` in
`MAVEN_ARGS` or `.mvn/maven.config` fails the sync (exit 3)
([Maven options](configuration.md#maven-options)).

A project or dependency profile can test `env.CI`, or another variable
the CI system sets, and change the lock, as liquibase's
`remote-repositories` profile adds a repository when `CI` is `true`.
raeva treats a variable that `[security] allow_env_substitution` does not
list as unset. Where the variable is set to a value that cannot turn the
profile on, or off, such as `CI=false` for `<value>true</value>`, raeva
goes on as if it were unset and writes or accepts the lock written
without it, byte for byte. A value that would turn it on or off, or any
value where the profile tests only that the variable is set, fails
`raeva sync`, `sync --frozen` and `export-m2` on CI (exit 3), also on a
lock written without the variable, until it is listed. List it in the
`config.toml` under `RAEVA_HOME` on every machine that syncs, so raeva
reads its value, and write the lock with the value CI sets, as `CI=true
raeva sync`; a lock written without it differs, and `--frozen` on CI
refuses it (exit 7).

This holds for a profile that matters to resolution: one that adds
dependencies or repositories, or sets a property they read. The parents
of Maven's own plugins, such as `org.apache.maven:maven-parent` from
version 44 on, test whether `CI` is set in profiles that only set
`spotless.action`; raeva neither fails nor warns over those. Where a set
variable's value goes on as unset, raeva warns `ENV_VAR_HIDDEN`, naming
the variable and the POM that reads it.

## Java4Shell

CVE-2026-114938 (Java4Shell, disclosed 2026-11-17) is memory corruption in
HotSpot's Base64 decoder on x86-64 CPUs with AVX-512 VBMI, in OpenJDK
17.0.6 and later. A Java program that opens a TLS connection to a
malicious server can be compromised, and Maven fetching from a repository
is such a program. What raeva does about it:

- raeva downloads in Rust, not in a JVM, and checks each locked file
  against the checksum `raeva.lock` records.
- After `raeva export-m2`, `mvn -o` opens no repository connection. Tests
  and plugins in the build can still open connections of their own.
- raeva starts Java in three places. `raeva sync --build` and `raeva mvn`
  run `<launcher> --version`, where a Maven Wrapper that has not
  downloaded its distribution downloads it
  ([`raeva sync --build`](offline-builds.md#raeva-sync---build));
  `raeva mvn` then runs Maven with `-o`; and an online `raeva sync` runs
  the build `[plugins] record` names, which downloads from repositories.
  For that build, where mavenrc files exist, `/bin/sh` sources them once,
  as the launcher would, then raeva reads back what they left, and the
  shell sources the launcher with `MAVEN_SKIP_RC` set as a shell variable,
  so the build runs with what raeva read. Only Maven's own `bin/mvn` and a
  Maven Wrapper script that sources the files itself can be started so.
  Another launcher, such as the Wrapper's only-script `mvnw` or Homebrew's
  `mvn`, which runs a `mvn` of its own, runs with `MAVEN_SKIP_RC=1`
  exported, which that `mvn` and the build's JVM then see; the recording fails
  with exit 3 where the files set a variable that `mvn` reads without
  exporting it, change a `MVNW_` variable or `MAVEN_USER_HOME`, or where
  `allow_env_substitution` names `MAVEN_SKIP_RC`. A launcher that names
  the files but not `MAVEN_SKIP_RC` fails it too (set `MAVEN_SKIP_RC=1`
  for both raeva and `mvn`). The recording fails with exit 3, before the build
  starts, where the files give a variable, or write a file raeva read (an
  option file, `.mvn/jvm.config`, `.mvn/maven.config` or a settings
  file), another value each time they run, such as a JVM option: the
  build must run with the values raeva resolved with and keyed the recording
  by. Export the value in the environment instead, or run both raeva and
  `mvn` with `MAVEN_SKIP_RC=1`. An exported variable named like a secret,
  such as a `CODEARTIFACT_AUTH_TOKEN` they fetch anew, is the exception: a
  POM cannot read it unless `allow_env_substitution` names it, and then it
  is not exempt. On Windows, where `mvn.cmd` sources `mavenrc_pre` again,
  it fails the recording too. What the files print while the recorded build
  sources them is dropped, as when raeva sources them. On Windows `mvn.cmd`
  sources `mavenrc_pre` again itself, so raeva runs it twice to compare;
  the recording also fails where raeva adds the option below and the files
  change or mention `JDK_JAVA_OPTIONS`.
  When the `release` file of the JDK `mvn` runs names version 11 or later,
  is not OpenJ9's, and no JVM option variable or `.mvn/jvm.config` holds
  `IgnoreUnrecognizedXXColonOptions`, raeva adds
  `-XX:-UseBASE64Intrinsics` to that build's `JDK_JAVA_OPTIONS` after the
  mavenrc files ran. The java launcher of JDK 9 and later reads it, also
  in each JVM the build forks, such as Surefire's, and prints `NOTE:
  Picked up JDK_JAVA_OPTIONS`; a JDK 8 does not read it. The JVM reads its
  command line and `_JAVA_OPTIONS` after it, so the sync fails with exit 3
  when `.mvn/jvm.config`, `MAVEN_OPTS`, `MAVEN_DEBUG_OPTS` or
  `_JAVA_OPTIONS` turn the intrinsic back on, or name an argument file
  that sets it. When the build fails and its output says the JVM does not
  know `UseBASE64Intrinsics` and could not be created, as a JDK 9 or 10
  says, raeva notes it and runs the build once more without the option.
- `raeva doctor` warns `HOST_JDK_JAVA4SHELL` when the CPU is x86-64 with
  avx512f, avx512bw, avx512vbmi and bmi2, and the JDK is 17.0.6 or later,
  not OpenJ9, with a `JAVA_VERSION_DATE` before 2026-11-17 in its `release`
  file.
  Without that date the row is `info`. It is `info` too when the options
  of the JVM `mvn` starts already turn the intrinsic off, with
  `-XX:-UseBASE64Intrinsics` or `-XX:UseAVX=` 0, 1 or 2. doctor reads
  `.mvn/jvm.config`, `MAVEN_OPTS`, `MAVEN_DEBUG_OPTS` and `_JAVA_OPTIONS`
  in that order, the order the JVM gets them, and the last option that
  sets a flag wins. It does not read an argument file they name with `@`
  or `-XX:VMOptionsFile=`, so the row can be `info` where such a file
  turns the intrinsic back on. Quotes can make an option part of a value in
  `_JAVA_OPTIONS`, and on Windows in any of them, so there an option that
  turns the intrinsic off counts only in text without quotes. The row then
  says that only the JVM `mvn` starts has
  it off: a JVM the build forks, such as Surefire's, does not read these
  options, except `_JAVA_OPTIONS`. doctor reads the variables as the
  mavenrc files leave them. The row
  says the JDK may be affected: a distribution can backport the update
  without changing `JAVA_VERSION_DATE`. A JDK dated later gets no row,
  which does not mean it is fixed. It does not detect Oracle's Java SE 8
  Performance Pack, which the advisory also lists.

For your own builds, update the JDK, or on JDK 11 and later add
`-XX:-UseBASE64Intrinsics` to `MAVEN_OPTS` or `.mvn/jvm.config`.

## Cache the store

Downloads go to the store under `RAEVA_HOME`, which every project that
uses that home shares. A locked file is reused by its digest. A fresh
resolution reuses the evidence of a stored file only for the same declared
repository and serving endpoint, mirrors included, and with that
repository's checksum unless `--allow-missing-checksums` is set; a download without a lock pin or a
repository checksum needs that option or a local file repository. To cache
the store between jobs, set
`RAEVA_HOME` to a directory the CI system caches, and cache
`$RAEVA_HOME/store` and `$RAEVA_HOME/metadata.db`. Key the cache on the
raeva version, the OS and the architecture, then `raeva.lock`, and keep any
fallback restore within the same version, OS and architecture prefix: a
raeva refuses a database that a newer one upgraded. A job with a warm store
downloads no artifact the store already holds. `raeva sync --frozen
--offline` resolves from the store and `metadata.db` alone, and fails naming
the file when they lack a POM or a version listing the resolution reads. The
support POMs raeva.lock pins, a remote parent among them, and the POMs of its
plugin tables come from the store also when `metadata.db` lost them; the
POMs of the artifact rows and version listings do not.
Save the cache after an online `raeva sync --frozen`: with `[plugins] lock
= true`, a plain `raeva sync` that keeps `raeva.lock` does not download
what the plugin check of `raeva sync --frozen` reads, such as a plugin
group's `maven-metadata.xml`.
A plain `raeva sync` in a job resolves the lock once as `--frozen` does
before it keeps it: the record that lets it skip that names the raeva
binary as installed, which a job that installs raeva does not share with
the job that saved the cache
([Frozen checks](offline-builds.md#frozen-checks)).
With inputs unchanged, `raeva sync --frozen`, and the check `raeva mvn`
makes, take a 404 that `metadata.db` kept, however old, so a job with a
restored cache can pass where a job with a fresh home reaches an earlier
repository that now serves a locked file and fails if its bytes differ
from the pin ([Recorded repositories](#recorded-repositories)). To notice
such a change, run a [scheduled check](#check-the-repositories-on-a-schedule).
The store also records which projects used it and when, for `raeva store
gc`. Those records include each project's directory path, so a cache of the
whole store carries them to whoever restores it. A seed does not carry them.

## Seed the store and the Maven repository

A cache restores whatever was saved under its key, and the key alone does not
show that the files are the ones the lock pins. `raeva seed` carries the
locked files between jobs and checks them when they come back:

```sh
raeva seed key                 # the cache key for this lock and configuration
raeva seed save "$SEED_DIR"    # after a passing raeva sync --frozen
raeva seed restore "$SEED_DIR" # in a later job, before raeva sync --frozen
```

`raeva seed save` copies every file `raeva.lock` pins, on every platform it
records, from the store into a new directory, with the repository that
served each one. The jars of the Maven release `[maven_release]` records
have no repository there: the frozen check reads them from the store by
their pins alone, and the seed carries them where the store holds them,
which it must unless raeva carries that release's data. Where raeva does
and the store lacks them, no check reads them: the seed leaves them out,
and `seed save` and `seed restore` say so. The same holds for a POM
raeva.lock marks `lost`, which no check compares: a repository may stop
serving it, and a seed leaves out one the store does not hold. It also copies the metadata cache rows a resolution reads:
POMs, version listings, and the files repositories answered they lack. It
checks the configuration and options of the dependencies as `raeva sync
--frozen` does, but not the `[plugins]` settings, which only `raeva sync
--frozen` checks, and takes each file from the repositories that check takes it from, so run it
with the `-P` and `-D` options of the frozen check. A repository only an
imported BOM declares serves the BOM's parents and imports alone, as in that
check. It
fails with exit 7 when the store lacks a pinned file; run `raeva sync
--frozen` first, with a `RAEVA_HOME` of the job's own, since the seed takes
every row of that home's cache. A row whose repository URL holds a
credential stays behind. A mirror whose URL holds one is saved as
`mirror:<id>/`, with each character of the id other than an ASCII letter,
digit, `.`, `_` or `-` written as `%XX`, when no other such mirror shares
its id. A file that came only through such a mirror without an id of its
own fails the save; give the mirror one in settings.xml. The restoring job's
configuration gives the URL of its mirror of that id, which must also hold
a secret; without one, the row stays behind. An endpoint that is neither the repository's URL
nor a configured mirror's, such as one an earlier token spelled, stays out.
A repository whose URL `raeva.lock` cannot record, such as one that does
not parse, which only a mirror serves, is named `unrecorded:` there, as in
the store and the metadata cache, never by its text.

`raeva seed restore` checks the configuration and options as `raeva sync
--frozen` does, and each file, and each cached POM the lock pins, against
its pin. It refuses with exit 7 a seed whose bytes differ, that
lacks a pinned file, whose rows do not match their digests, or whose key
is not valid or was made for another lock or configuration, by another
raeva release or on another platform. A seed refused for its key is
refused before the store takes anything. For the other refusals the store
may already hold the files that matched their pins, but until all of the
seed passes, the store records no repository as serving a file, so no run
uses a refused seed's files without downloading them. The cache takes no
row either, unless a
file's repository is one only a resolution of the seed's POMs trusts: the
rows go in for that resolution first, and stay if the seed is refused.
Such rows only steer later resolutions, as a cache of `metadata.db` would. The files that
matched their pins stay in the store, which keeps every file by its SHA-256:
they are the bytes the lock pins, and the download of such a file stores
nothing new. On the unchanged lock, the restored home can run
`raeva sync --frozen` and `raeva export-m2` without contacting a remote
repository. Keep any `file:` repository that supplies POMs available to
the job. Frozen sync reads those POMs directly, even with `--offline`.
If the directory is missing, `raeva lock verify` can pass on the restored
files while frozen sync exits 5.

A version listing, or the POM of a version the resolution rejected, has no
pin. The restore takes it as the default-branch job that saved the seed
cached it, into the home's `metadata.db` unless the home holds that row
already. Every later run in that home reads it until it expires as it
would have there, or as its update policy allows from the restore if that
is sooner, and an offline run after that too. A row taken without its
checksum file, because a lock pin verified it, is the exception: a run in
which no pin covers it fetches it again online with its checksum file, and
offline refuses it until then. A `daily` row expires at the
first local midnight after the job fetched it, in the zone of the run that
reads it, as Maven decides `daily`. A verified release
POM's row does not expire. In `raeva sync --frozen`, such a row only
steers a resolution whose result must still equal `raeva.lock`, with each
range offered only the versions the lock records, so a wrong row that changes
the result fails the check, and one that does not passes it. A later sync of a changed project in
that home takes the rows as they are, so restore seeds into a
`RAEVA_HOME` of the job's own. A cache of `metadata.db` carries the same
rows with no check at all.

The key covers the seed format, the raeva version, the OS and architecture,
the lock's `config_hash`, every pin in the lock, and the repositories, plugin repositories and mirrors that serve the
files, a mirror whose URL holds a secret by the name the seed gives it. Restore a seed by its exact key only, never by a prefix. A job that
seeds the Maven repository too:

1. Restore the cache entry named by `raeva seed key` into `$SEED_DIR`. On a
   hit, run `raeva seed restore "$SEED_DIR"`. If it exits 7, go on to step
   2: the online `--frozen` downloads what the seed lacked.
2. Run `raeva sync --frozen`.
3. Run `raeva export-m2 --m2-path "$DEPS"` and build with
   `-Dmaven.repo.local="$EMPTY" -Dmaven.repo.local.tail="$DEPS,$PLUGINS"`.
4. On a miss in a push to the default branch, run `raeva seed save
   "$SEED_DIR"` and save the cache entry under the key. Pull requests, forks
   among them, only restore.

Without `[plugins] lock = true`, the lock pins no Maven plugins or their
dependencies. It pins the module’s core and build extension jars when the
module needs a custom dependency type. Without `[plugins] record`, it
pins nothing they download while they run. Keep them in their own cache, `$PLUGINS`
above, keyed on the build files and saved only from the default branch.
Nothing checks those files against a pin. With it, the seed carries the
plugin files, under the repositories the plugin tables read them from, and
the restore checks them and the plugin POMs' cached rows against their
pins.

With `[plugins] lock = true`, the job is shorter: on a hit, `raeva seed
restore "$SEED_DIR"`, then `raeva mvn -B test` for steps 2 and 3, and on
a miss in a push to the default branch, `raeva seed save "$SEED_DIR"`
after it.

A POM edit that keeps every pin keeps the key. `raeva sync --frozen` then
resolves the edited POMs from the restored rows and asks the repositories
only for what they lack; on Commons IO, a pull request that added a
property sent no request. Rows expire when they did in
the job that saved them; `raeva sync --frozen` reads no version listing
for a dependency's range, so only a plain sync after a repository's update policy has passed asks
for them again. Maven reads
`maven-metadata.xml` from the repositories for version ranges and
SNAPSHOTs; to build such a graph from locked files only, see setup-raeva's
`examples/enforce.yml`.

## Merge the lock

Use Git's default merge driver. Edits to different modules usually merge
cleanly. If `raeva.lock` conflicts, resolve the POM and configuration
conflicts first. Leave the lock conflict in place so Raeva can read both
sides from Git's index. From the project root, run

```sh
raeva sync && raeva sync --frozen
```

Review the changes Raeva prints against `HEAD`. If both commands passed
and the changes match the merged POMs, run `git add raeva.lock` and
continue the merge.

Sync keeps the pins from both sides. A release file whose bytes changed
fails the sync (exit 7), as do two sides that pin different bytes for
one file. Find out which bytes are right, keep that side's lock (`git checkout
--ours raeva.lock` or `--theirs`) and sync again, or run `raeva sync
--update` to lock the bytes the repositories serve now. If a side cannot be
read, the sync refuses until you resolve the conflict or take one side.
Other commands refuse a lock in a merge conflict and say the same. While git
merges the file, the sync reads both sides whole from git's index. Without
it, the sync reads them from the markers, and a row a conflict cuts in two
pins nothing, since git may have taken its lines from both branches. Do not
mark `raeva.lock` `-merge` or `binary` in `.gitattributes`: git then leaves
no conflict to merge.

## Review lock changes in pull requests

A `REPOSITORY_FALLBACK` or `AUTH_FALLBACK` warning does not fail
`--frozen`; read it before merging a lock that a resolving sync wrote.

`raeva sync --frozen` resolves the project again and fails if the result
differs from the lock: its modules, coordinates, scopes and edges, its
repositories and profiles, and its pins. An edit that resolves to the same
dependencies, such as a bump of the reactor's own version, passes. So a pull
request that edits only `raeva.lock` fails when it drops a dependency,
changes a version or a scope, or adds an edge. Every file it downloads must
match its pin. The check keeps the lock's choices, also after a POM edit:
each version range takes a version the lock records for its artifact in
the repositories it reads, and each `LATEST`, `RELEASE` and plugin
declared without a version the version the lock records for it. None
reads a version listing, but a range in a build extension's realm that
none of the realm's jars answers; so a version published since or
delisted moves nothing, and a SNAPSHOT keeps its locked build.
That includes a range that Maven reads without choosing a version, one
that loses to a nearer declaration and one in the POM of a version that
loses, whose versions the lock records in `evicted_ranges`. A use the lock
records no choice for fails and names the use. The POMs of nodes that lost
mediation are pinned as `lost` and never compared
([Frozen checks](offline-builds.md#frozen-checks) says why, and what a
build extension's realm reads).
It also fails, as do `raeva lock verify`, `raeva mvn`, `export-m2`,
`export-checksums`, `sbom` and `vuln`, on a lock that reads the same
but is not the text raeva writes for it, such as one with a comment,
another order or other spacing, so the text a reviewer reads is what
raeva checked. CRLF line endings and a leading byte order mark, which a
Windows editor may add, pass. `raeva sync` rewrites such a lock.

The check proves that the lock's choices agree with what this machine holds
and that every pinned file has the pinned bytes. It does not ask a
repository again about an answer raeva kept, such as a 404.

### Recorded repositories

The lock records, for each file, the repositories it came from. The frozen
check compares them with those a resolution reads the file from now, by
what they name: a POM listed apart under the repository the resolution
reads the file from is the same origin, and so are other origins that make
the same set with the row's `repo_url`. Where they differ, the check passes
or fails (exit 7) as follows:

| The file | Recorded under a repository searched earlier | Searched later | Not declared | Other bytes than the pin | An origin added beside |
|---|---|---|---|---|---|
| Dependency release, or a timestamped SNAPSHOT build | passes | passes | fails | fails | fails |
| Dependency `-SNAPSHOT` file | fails | fails | fails | fails | fails |
| Plugin release with a SHA-256 pin | passes | passes | fails | fails | fails |
| Release file or parent POM that the modules and a plugin both read | passes | passes | fails | fails | fails |
| Plugin SNAPSHOT, or a plugin file without a SHA-256 pin | fails | fails | fails | fails | fails |
| Version list a range in a plugin's dependencies read | fails | fails | fails | fails | fails |

"Passes" needs the pin to agree and the repository to be declared for the
platform. For a file a plugin reads it also needs each plugin that reads the
file to search one of the recorded repositories, each of them to allow
releases, and a POM recorded apart to reach the same plugins a resolution's
would, those that read another classifier of its version included. A
plugin's parent or BOM that shares its coordinates with a file stays where
a resolution reads it, or, beside a file that pins the same POM, under the
repositories the lock records that file's POM from: anywhere else the export
would give the POM to a plugin that reads the file there. Central's two names, `https://repo1.maven.org/maven2/` and
the `https://repo.maven.apache.org/maven2/` plugins search, are one
repository where both carry the same id. An origin added beside the others
fails because one build reads a file once, from the first repository it
searches that serves it; for a plugin it passes where another plugin that
reads the file searches it first. For a file or parent the modules read
too, the modules' own repositories are the dependencies' rule, and only
those the plugins add beside them must each come first for some plugin, and
each plugin that reads the file's POM must search one of the repositories
the export labels it with; where the plugins read the file without its
POM, the lock may not add one. A range in a plugin's dependencies keeps the
repositories that listed its versions: the export lists them there for
every plugin, and the lock does not record which plugin read which list.

These rules are what lets two homes that differ only in their mirrors, or
in whether a declared repository answered, pass each other's locks. Behind
a `*` mirror the lock records each file under the first repository
searched; behind a mirror of `central` only, with that repository refusing
connections or answering 404, it records Central, and a refused connection
warns `REPOSITORY_FALLBACK`. The locks then differ only in the repositories
they record (`repo_url`, `pom_repo_urls`, `shared_origins`,
`shared_pom_origins`, and the version lists of plugin ranges), and each
passes `sync --frozen` in the other home unless a plugin range read its
list from another repository.

A home that kept a 404 and a fresh one give the same
answer, but for other bytes: a home that holds the pinned file and kept the
404 does not download it again and passes, where a fresh one fails the
download on the checksum. Run `raeva sync --update` then: a plain `raeva
sync` keeps a lock whose inputs match. To see who changed a recorded
repository, compare two revisions of the lock with `raeva lock diff
--check` ([Check a pull request](#check-a-pull-request)): it names a file
whose `repo_url` moved or that traded one recorded repository for another,
which the frozen check passes where the pin holds.

A lock edited alone can still choose another version inside a range, with
that version's pins, as an earlier `raeva sync --update` could have
written. Read a lock change that comes without a POM change:

```sh
git show origin/main:raeva.lock > base.lock
raeva lock diff base.lock raeva.lock
```

To collapse the lock in GitHub diffs, mark it as generated. GitHub then hides
its changes until you expand them:

```sh
printf 'raeva.lock linguist-generated=true\n' >> .gitattributes
```

### Check the repositories on a schedule

A scheduled job that resolves the lock again against what the repositories
serve now, past every kept answer, and compares the result with the
committed lock fails when a release file would come from another
repository or with other bytes. Run it without restoring the store cache,
as a store that holds a release file takes it again without downloading
it, and give `raeva sync` the `-P`, `-D` and `-s` options the lock was
written with, or it locks another graph:

```yaml
name: Lock drift
on:
  schedule:
    - cron: "0 6 * * 1"
jobs:
  lock-drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Install raeva as above.
      - name: Resolve again and compare with the committed lock
        run: |
          cp raeva.lock "$RUNNER_TEMP/committed.lock"
          # With the -P, -D and -s options the lock was written with.
          raeva sync --update
          raeva lock diff --check "$RUNNER_TEMP/committed.lock" raeva.lock
```

The job commits nothing. `--update` also moves what a version range,
`LATEST`, `RELEASE` or a SNAPSHOT chooses: the diff lists such a move, and
the check fails on its rules alone ([Check a pull
request](#check-a-pull-request)), which leave out new bytes of a plain
SNAPSHOT.

## Check package versions

Choose the exact versions you want every module to use. After checking
that the lock is current, run a check against the local lock.

```sh
raeva sync --frozen
raeva lock check-versions org.slf4j:slf4j-api:2.0.16 org.slf4j:slf4j-simple:2.0.16
```

Unused packages pass. A module that resolves both the target and another
version fails. The comparison is exact, so a newer version also counts as a
mismatch. A locked plugin can fail this check even when the application
uses the target. Use `raeva lock find slf4j` to see each use or `--base`
to allow existing mismatches.

During a rollout, compare with the lock from your base branch. Make sure
that commit is available locally. This example assumes `origin/main`.

```sh
base=$(mktemp) || exit 2
trap 'rm -f "$base"' EXIT
git show origin/main:raeva.lock > "$base" || exit 2
raeva lock check-versions --base "$base" org.slf4j:slf4j-api:2.0.16
```

A relative `--base` path starts at the project root (`-C`). Raeva checks
project dependencies separately from build tools such as plugins. For
example, if a plugin uses an old version of SLF4J, a pull request that
moves the application off its target still fails.

Existing mismatches stay visible. Each module can upgrade in stages on
each platform and JDK. An off-target version can change to another
off-target version on the same classpath. Once that classpath matches, a
later departure fails. New modules and platforms are checked from the start.

To manage the list centrally, set a version on a package in the Cloud
watchlist. Set `RAEVA_CLOUD_URL`, `RAEVA_CLOUD_ORG` and an inventory read
token in `RAEVA_CLOUD_TOKEN` for the job. Replace the target arguments with
`--cloud` to read the team's current list. The lock stays on the runner.
Use explicit version arguments in jobs without Cloud access.

```sh
raeva lock check-versions --cloud
```

Exit 1 means at least one target failed. Higher statuses mean the check
could not run. A team list without version targets is an error. See the
[JSON result](json-output.md#raeva-lock-check-versions) for automation.

## Check a pull request

`raeva lock diff --check` catches changed release bytes and repository
switches before merge. It compares the pull request's `raeva.lock` with the
base branch's, reads no network and no store, and edits nothing. It fails
(exit 1, `LOCK_CHECK_FAILED`) on any of these rules, over every file the new
lock pins on every platform it records, a platform only the new lock has
included: dependency files and their POMs, parents and imported BOMs, the
plugin tables' files, recorded files, extension jars, and the project's
system-scoped files.

- `changed-release-bytes`: a release file the base lock pins has another
  digest under the same path in a repository, which the coordinate (group,
  artifact, version, classifier, extension) names, or a system file another
  digest. Each algorithm both locks record is compared, SHA-1 too, and a
  pin that gains or drops an algorithm fails as unknown. A file whose
  version ends in `SNAPSHOT`, whose name a repository can deploy again, is
  exempt; a timestamped snapshot build names one file and is not, nor is a
  system file.
- `new-origin`: a file comes from a repository origin that no file of the
  base lock came from.
- `changed-origin`: a row both locks hold, on the same platform where the
  base lock has it, comes from another origin first: its `repo_url` is not
  the `repo_url` the base lock gives that row, also where the base lock
  lists it among the row's other origins, it drops an origin the base lock
  records for it and gains another, or it gains an origin no file of the
  base lock came from. A row that keeps its `repo_url` and its origins and
  gains one the base lock records for another file passes: a repository the
  project already uses now also serves it to a module. A row's `repo_url`
  is the first of its origins in the order `raeva.toml`, `config.toml` and
  `settings.xml` configure repositories, then by name, not the one a
  module read first. Where the gained origin comes first, the row names it
  as its `repo_url` and fails, as the lock cannot tell that from a switch. A
  companion POM with `pom_repo_urls` of its own fails unless the base lock
  records each of them for that POM. A file a plugin takes from an origin
  the base lock does not record for that file fails where the base lock
  records a plugin origin for it beside the row's own; otherwise the
  origin is the plugin's first for the file, which is no switch. So where
  a module also reads a file and no plugin took it from an origin of its
  own, a plugin that now takes it from an origin the base lock records for
  another file passes, as a row that gains a known origin does; a file
  only plugins read is a row of its own, and its move to another origin
  fails as any change of a row's `repo_url` does. A SNAPSHOT row
  that resolves to a newer build is the same row. A row new to the base
  lock is compared with what the same platform of the base lock records
  for the same file, or, where that platform has no such file, with what
  any platform records for it.

Maven Central has two names, `https://repo1.maven.org/maven2/`, raeva's
default, and `https://repo.maven.apache.org/maven2/`, Maven's built-in
`central`, which plugins are read from; a module that starts to read a
parent the plugins already read records it under the other name. The rules
compare the two as one origin, so a file that moves between them passes,
and the check says so when the locks record both. A row or plugin that
trades one of them for another origin, or another origin for one of them,
has still moved. Only these two URLs are Central, with the scheme and host
in any case and port 443 written or not: `http`, another port, path or host
is an origin of its own. Violations list the origins as each lock records
them.

A file's origins are every repository the lock records it under: a
parent's or BOM's `other_repo_urls` and the origins plugins read it
through (`plugins.shared_pom_origins`) too, and a `version-check` set's
files as any plugin's. A `range_versions` or `evicted_ranges` row names
the repository whose list named versions and pins no file, so no rule
reads it; `lock diff` shows it changed (`range_listing`), and the file
the range took is checked as any other.

Give the check the base branch's `raeva.lock` and `raeva.toml`, both from
the same trusted commit. The policy (see [Policy](configuration.md#policy))
comes from that `raeva.toml`, never from the working tree's, so a pull
request that switches the rules off in its own `raeva.toml` is still
checked against the base's. The command applies whatever file `--policy`
names; that it is the base's is up to the job, as below. The job fetches
the base branch as it is when the job runs, not the base commit the pull
request event names, so a re-run reads an entry merged there since. On
GitHub Actions:

```yaml
name: Lock check
on: pull_request
jobs:
  lock-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Install raeva as above.
      # The JDK the build job uses; see below for when none is needed.
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: "21"
      - name: Take the base branch's lock, policy and VEX file
        id: base
        run: |
          set -eu
          : "${GITHUB_BASE_REF:?not a pull_request run}"
          base="$RUNNER_TEMP/base"
          mkdir -p "$base"
          git fetch --no-tags --depth=1 origin "+refs/heads/$GITHUB_BASE_REF:refs/raeva/base"
          rev=$(git rev-parse --verify "refs/raeva/base^{commit}")
          echo "Base branch $GITHUB_BASE_REF at $rev"
          # Assigned first, so that a failing git stops the step.
          lock=$(git ls-tree --name-only "$rev" -- raeva.lock)
          toml=$(git ls-tree --name-only "$rev" -- raeva.toml)
          vex=$(git ls-tree --name-only "$rev" -- vex.json)
          if [ -z "$lock" ]; then
            echo "The base branch has no raeva.lock: this pull request adds raeva."
            echo "found=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          git show "$rev:raeva.lock" > "$base/raeva.lock"
          if [ -n "$toml" ]; then
            git show "$rev:raeva.toml" > "$base/raeva.toml"
          else
            : > "$base/raeva.toml"
          fi
          if [ -n "$vex" ]; then
            git show "$rev:vex.json" > "$base/vex.json"
          fi
          echo "found=true" >> "$GITHUB_OUTPUT"
      - name: Check the lock
        if: steps.base.outputs.found == 'true'
        run: >
          raeva lock diff --check --policy "$RUNNER_TEMP/base/raeva.toml"
          "$RUNNER_TEMP/base/raeva.lock" raeva.lock 2>&1
      # Runs also when the lock check fails, so both results show.
      - name: Check for new vulnerabilities
        if: always() && steps.base.outputs.found == 'true'
        working-directory: ${{ runner.temp }}/base
        run: |
          set -eu
          set -- --baseline "$RUNNER_TEMP/base/raeva.lock" --fail-on high
          if [ -f vex.json ]; then set -- "$@" --vex vex.json; fi
          raeva -C "$GITHUB_WORKSPACE" vuln "$@" 2>&1
```

`2>&1` puts the error and its suggestions after the report in the log:
GitHub reads stdout and stderr apart and can mix their lines. The
vulnerability step runs in the directory of the base branch's files, so
the commands it prints name `vex.json`, as at the root of the repository,
and `-C` with the path of the runner's checkout of the pull request.

`raeva lock diff --check` reads only the two locks and the policy file, and
needs no JDK. `raeva vuln --baseline` first checks, as `raeva sync
--frozen` does, that `raeva.lock` is current for the pull request's POMs,
which asks the Maven repositories for what they changed, and exits 7 on a
stale lock without scanning; then it asks OSV. That check reads the JDK
version wherever a POM, the project's or a dependency's, turns on a
profile by it, as some of spring-petclinic's dependencies do, so the job
sets up the JDK the build job uses. Without one, where it resolves again,
it stops with exit 3 and `error: vulnerability scan failed:
the resolution depends on the JDK version, and neither ... names it`
(`JDK_VERSION_UNNAMED` in `--json`), and a runner's own JDK can read a
recorded condition otherwise than the build's. A project whose POMs
and dependencies read no JDK version, or that lists its JDKs in `[lock]
jdks`, needs none.

On a bot pull request that changed a POM, before the relock commit, the
lock check passes, as the lock is still the base's, and the vulnerability
step exits 7: the lock is stale. Once the relock commit is pushed, the
lock check compares the new lock with the base's, and the scan reports
the findings the new lock adds. Self-hosted Renovate commits the lock with
the POMs, so its pull requests have only the second state.

The check prints the usual `lock diff` lines, then one block per
violation: the rule, the coordinate, the file, the new lock's SHA-256 of it
for an origin rule, the modules and plugin sets that read it on each
platform, the old and new digests or origins, each origin with the
repository id the lock records for it, the origins a changed digest came
from, and the parent or BOM whose bump moved the package to that file
where the diff names one. `--json` gives the same as `data.check`
([JSON output](json-output.md#raeva-lock-diff)), with each violation's
`purl`, the key `raeva vuln` and the diff's `changes` use too. A cause is
named for a package whose version the bump moved; a package the moved
version brought in anew names none.

After the blocks the check prints the `[policy]` entries that would accept
the violations, merged, and what each accepts; each violation's
`hint` holds its own. Where some violations have no entry, the line above
the entries says how many they accept, as in `To accept 1 of them`. Every entry goes into the base branch's raeva.toml,
as the check reads the policy only from the `--policy` file, and the last
line of the output says which file that was. So the entry has to be merged
to the base branch first, in a change of its own that a reviewer approves;
a re-run of the pull request's check then passes, as the job reads the
base branch as it is when it runs:

- `new-origin`: `allow_origins = ["<origin>"]`, the origin as the lock
  records it. It admits every file from that origin, in this and later
  pull requests, not only the one named. Where the origin is the empty one,
  or prints masked or like another, the hint gives no value.
- `changed-release-bytes`: a `[[policy.repinned]]` entry with the
  violation's coordinate and the new SHA-256, and a `reason` to fill in. It
  accepts that digest for that file only. A system file that several
  dependencies name gets one entry for each, as such an entry holds for
  its coordinate alone. It also settles an `unknown`
  outcome. A file the new lock pins without a SHA-256 has no entry.
- `changed-origin`: no entry accepts one file's move; `allow_origins` does
  not either, even for the origin the file moved to. Either the file comes
  from its old origin again, by the repository order of the POM or
  settings, or `off = ["changed-origin"]` switches the rule off for every
  file. The hint names the old origin, unless it prints like the new one;
  then `unshown_difference` is true and the hint says so. A row that moved to an origin no file came from fails `new-origin`
  as well, and needs both steps.

For the pull request that added a dependency from Clojars, after the
`lock diff` lines:

```text
Lock check
  new-origin: hiccup:hiccup:1.0.5:jar
    file hiccup/hiccup/1.0.5/hiccup-1.0.5.jar
    sha256 0fd4a7e47461dbdae720b684b197164ebb693bb6358c8e1467ffa787076c07fc
    on linux-x86_64: pom.xml
    on macos-aarch64: pom.xml
    on windows-x86_64: pom.xml
    old none
    new https://repo.clojars.org/ (id clojars)
  new-origin: hiccup:hiccup:1.0.5:pom
    pom hiccup/hiccup/1.0.5/hiccup-1.0.5.pom
    sha256 386059d4fe2b5f2297ea9791c2596718333a79000882c39fc99a974843c0e552
    ...
  2 violations
  To accept them, merge this into the base branch's raeva.toml:
    [policy]
    allow_origins = ["https://repo.clojars.org/"]
  new-origin: allow_origins admits every file from https://repo.clojars.org/, not only this one
  Maven Central's names https://repo1.maven.org/maven2/ and https://repo.maven.apache.org/maven2/ count as one origin
error: lock check failed: 2 violations of the policy

  Suggestions:
    - The check reads [policy] from /home/runner/work/_temp/base/raeva.toml alone, which CI takes from the base branch, never from the pull request: an entry takes effect once it is merged there
```

A reviewer who accepts Clojars as a source for the project opens a change
to the base branch that adds the `allow_origins` line to raeva.toml, gets
it reviewed and merged, and re-runs the pull request's check: the lock
check then passes. The vulnerability step still fails on new findings,
whatever the policy says. A reviewer who does not accept Clojars takes
hiccup from Central or drops it. A re-run compares the pull request as it
was merged with the old base, so if the base branch's `raeva.lock` changed
since, update the branch instead.

A `pull_request` run takes its workflow file from the pull request, which
can change it. Make the lock check a required status check and have code
owners review changes under `.github/workflows/`, or run it from
`pull_request_target`, which runs the base branch's workflow: there, check
out the base commit and read the pull request's lock as data with
`git show "$HEAD_SHA:raeva.lock" > pr.lock`, and never build or run the
pull request's code in that job.

`raeva sync --frozen` reads the checkout's Maven configuration as Maven
does, including a settings file that `-s` in `.mvn/maven.config` names and
each `${env.NAME}` in that file. It sends the credentials that file gives
to the repositories the checkout's POMs name. So run a frozen check of a
checkout you do not trust, such as a pull request from a fork, without
secrets in its environment, as you would run its Maven build.

With `[plugins] record`, a pull request that changes `raeva.toml` or the
plugins leaves the lock without a current recording, so the next online
`raeva sync` of it runs the project's Maven build: the pull request's
build code, with the plugins of the project and its parent POMs, in that
job with its settings and credentials. That build follows Maven's rules,
not raeva's ([Locked plugins](offline-builds.md#locked-plugins)).
`raeva sync --frozen` never runs it.

`raeva vuln --baseline` is a separate check: it exits 1 for findings, 2
for a failure no other code describes, 3 for a lock, baseline or VEX file
it cannot read or a JDK version it needs that nothing names, 4 when OSV or
a Maven repository cannot be reached, 5 when the pull request's POMs no
longer resolve, and 7 for a lock that is not current. It fails only on
findings the base lock lacks, and says so: `found 3 new known
vulnerabilities at high severity or above, which the baseline does not
have`. Its JSON counts those under `summary.new_findings` and every finding
under `summary.all_findings`, and names for each vulnerable dependency
whether a module declares it (`direct`), its `scopes`, and a shortest path
to it from a dependency each module declares (`via`), read from the lock's
graph. The lock check needs no network; the vulnerability scan asks OSV,
and the Maven repositories when the POMs changed, so a network failure
there (exit 4) says nothing about the lock.

After the table, a failing check prints for each new finding at or above
`--fail-on`, and each module it is in, the `raeva vuln triage` command that
records it as reviewed: a `not_affected` statement in `vex.json`, with a
justification to choose ([VEX](vulnerabilities-and-sboms.md#vex)). JSON
gives them as `hint.commands` of the finding. The check reads statements
only from its `--vex` file, which the job above takes from the base branch,
never from the pull request. The command adds the statement to the
`vex.json` of the directory it runs in; where the base branch has none,
the command carries `--author NAME` and creates the file. It also scans
the project, so it needs the pull request's `raeva.lock`, which holds the
dependency the finding is about. A reviewer who accepts a finding therefore runs it in a checkout
of the base branch, puts the path of a checkout of the pull request after
`-C` in place of the runner's, and fills in `JUSTIFICATION` (and `NAME`). In a checkout of the
pull request in `app`, with the base branch `main`, which has a `vex.json`:

```sh
git fetch origin main
git worktree add -b accept-ghsa-jgxc ../accept origin/main
cd ../accept
raeva -C ../app vuln triage GHSA-jgxc-8mwq-9xqw --component pkg:maven/org.clojure/clojure@1.2.1 --module pom.xml --justification vulnerable_code_not_in_execute_path --vex vex.json
git add vex.json
git commit -m "Accept GHSA-jgxc-8mwq-9xqw in pom.xml"
```

The reviewer pushes `accept-ghsa-jgxc`, which changes `vex.json` alone,
and merges it into the base branch in a change of its own; once every new
finding is accepted, a re-run of the pull request's check passes. The
statement holds for every version of the module and for that version of
the dependency only. Until the pull request it was written for merges, the
check of a pull request without the finding warns that the statement
matched nothing (`VEX_STATEMENT_UNUSED`); it still applies, so keep it.

What the check compares is the origins the locks record: the URL each
repository is declared with, or, for a `file:` repository in or beside the
project, its path from the directory of `raeva.lock`, such as `./repo/` or
`../shared/`, also when the POM declares it by an absolute `file:` URL
([Repositories in or beside the project](offline-builds.md#repositories-in-or-beside-the-project));
never a mirror's URL, which `raeva.lock` does not hold, and never a repository
id, which is only a label. A mirror that starts to serve other bytes for a
repository is caught by `changed-release-bytes`, not by an origin rule. A
mirrored repository whose URL the lock cannot record is recorded as the
empty origin, shown as `(no recorded origin)`; one lock holds at most one
such repository, but two locks may hold different ones under it, which the
check cannot tell apart. Origins are compared as recorded, with a
trailing `/` added and, for an `http` or `https` URL, the scheme and host
in lower case and the port as a number without the scheme's default, so
`https://Repo.example:443/m2/` and `https://repo.example/m2/` are one
origin, and `https://repo.example/a/./m2/` and `https://repo.example/a/m2/`
are two. They are shown redacted; where an origin a block lists prints as
another origin of the locks does, each is its own violation, and the block
says the origins differ in a part that is not shown. `raeva lock diff`
compares origins the same way.

A rule that cannot decide from the locks fails with `outcome: "unknown"`
rather than passing: a SHA-1 one lock records beside the SHA-256 and the
other lacks, say, which only the bytes could settle.

The first pull request, the one that adds `raeva.lock`, has no base lock;
the recipe above skips the check for it, and only when the base branch it
fetched lists no `raeva.lock`. The check itself never takes a missing
base lock for a first one: a missing, empty or invalid base lock, or a
missing or invalid `--policy` file, is an error (exit 3), never a pass. A
lock that records no platform pins nothing, and every lock `raeva sync`
writes records one, a project without dependencies included: such a base
or new lock fails with `LOCKFILE_INVALID` (exit 3); against such a base,
compare with a revision or path whose lock records the platforms. An
empty `--policy` file, as the recipe writes for a base without
`raeva.toml`, is the default policy: every rule, no exception.
A schema 11 base from Raeva 0.7.0 can be compared with a schema 12
lock. Other unsupported base schemas fail with `LOCK_CHECK_SCHEMA`
(exit 3).

## Upgrade from 0.7.0

Upgrade the CLI and the lock in the same pull request. Keep dependency
updates in a separate change so you can see what the upgrade itself
moved. Save the old CLI and commit the old lock before starting. Keep
[CI caches](#cache-the-store) separate by CLI version so you can reuse
the previous cache if you roll back.

From the directory containing the committed lock, run these commands
with Raeva 0.8 and the settings, profiles and JDK your build uses.

```sh
set -eu
base=$(mktemp)
trap 'rm -f "$base"' EXIT
git show HEAD:./raeva.lock > "$base"
raeva sync
raeva lock diff "$base"
raeva sync --frozen
```

A plain sync keeps the checksums the old lock pins, resolves the graph
again and writes schema 12. It runs the configured build if you use
`[plugins] record`. Inspect any version or scope change, especially for
ranges and SNAPSHOTs. Extra support POMs can be expected even when
the classpath stays the same. Maven can use a rejected version's POM
to decide which other dependencies reach the classpath.

Keep the [pull request checks](#check-a-pull-request) enabled.
`lock diff --check`, `lock check-versions --base` and `vuln --baseline`
accept schema 11 **only as the base**. The `OLDER_LOCK_BASELINE` warning
means the comparison covers what 0.7.0 recorded. It cannot establish the
old contents of a POM missing from that lock or infer a core extension
role it didn't record. The new lock still has to pass the usual checks.

Run the project's normal build. If the lock includes plugins, also try
`raeva mvn -B test` or your usual Maven goals. Commit the reviewed lock,
update the CLI pin in each CI job and rebuild any saved seed. To roll
back, restore the previous lock, CLI and CI pins together. Neither
`sync --frozen` nor `raeva mvn` rewrites an old lock.

## Relock dependency bot pull requests

A bot that updates a POM leaves `raeva.lock` as it was, so `raeva sync
--frozen` fails on its pull request until `raeva sync` runs on the branch and
the lock is committed. Group the Maven updates, so that one pull request
carries them and fewer locks conflict once one merges.

With `[plugins] record`, an online `raeva sync` in a relock job runs the
project's Maven build when the pull request changes the plugins ([Check
a pull request](#check-a-pull-request)), so that job needs Maven and a
JDK.

To review the relocked pull request, compare its lock with the base
branch's, as above. A parent or BOM bump comes first, as the parent or BOM
with both versions, then the packages whose versions its dependency
management supplied. Here a bump of `spring-boot-starter-parent` from 4.1.0
to 4.1.2 in spring-petclinic, shortened:

```text
  BOM org.springframework:spring-framework-bom 7.0.8 -> 7.0.10 (property spring-framework.version)
    spring-aop              7.0.8 -> 7.0.10
    spring-beans            7.0.8 -> 7.0.10
  parent org.springframework.boot:spring-boot-dependencies 4.1.0 -> 4.1.2 (direct)
    hibernate-core          7.4.1.Final -> 7.4.13.Final
    spring-boot             4.1.0 -> 4.1.2
  hibernate-models  1.1.1 -> 1.1.2
      via spring-boot-starter-data-jpa -> spring-boot-data-jpa -> spring-boot-hibernate -> hibernate-core
```

The line names the property when the BOM's import version is written as
one property, or for a parent from a repository that sets the property a
version is written as, such as `parent org.apache.maven:maven-parent 49 ->
50 (property version.maven-plugin-tools)`, and says `direct` for a parent's
own dependencyManagement,
`imported` for a BOM otherwise, and `ambiguous` when the two locks name two
bumped sources for a package. The parent named is the one whose
dependencyManagement holds the versions, here the parent of
`spring-boot-starter-parent`. A parent or BOM that is a module of the
project is named the same way, and as `changed` with its version when that
stayed, such as `BOM org.example:platform-bom 1.4.0-SNAPSHOT changed
(imported)`. A package listed after the causes moved for another reason,
such as a new version of a package that depends on it.
[JSON output](json-output.md) has the rules and the `causes` field.

**Dependabot** runs no commands. On GitHub, setup-raeva's
`examples/relock.yml` runs `raeva sync` on Dependabot pull requests and
pushes the lock as a second commit with `[dependabot skip]` in its message,
so Dependabot keeps rebasing its branch and the workflow writes the lock
again after each rebase. Its README lists the tokens it can push with. Group
the updates in `.github/dependabot.yml`, all but the Maven Wrapper's:

```yaml
version: 2
updates:
  - package-ecosystem: maven
    directory: /
    schedule:
      interval: weekly
    groups:
      maven:
        patterns: ["*"]
        exclude-patterns: ["org.apache.maven:apache-maven"]
```

Dependabot also updates the Maven release in
`.mvn/wrapper/maven-wrapper.properties`, as `org.apache.maven:apache-maven`,
and may rewrite `mvnw` and `mvnw.cmd` with it: review their line endings,
and an `http:` licence URL that a check such as nohttp refuses. The relock
workflow does not run on that pull request, as its `paths:` filter leaves
the properties file out. With
`[plugins] lock = true`, `raeva mvn` exits 7 on the pull request, naming
both releases, until someone runs `raeva sync --build test`, with the
phases CI builds, on its branch and commits `raeva.toml` and `raeva.lock`;
a plain `raeva sync` would keep the old release and warn
`WRAPPER_MAVEN_NOT_LOCKED`. In the group, that update would hold the
others back until then.

**Self-hosted Renovate** can update the POMs and the lock in the same
commit. Install Raeva 0.8 or newer on the bot's `PATH`. Use
`raeva sync --no-build` to refresh a lock without launching Maven or the
project's wrapper. This still reads the project's configuration, can
probe the JDK and downloads dependencies. Run it on a trusted checkout.

If the project sets `[plugins] record`, the command stops before
changing the lock. Run `raeva sync` in a job trusted to execute the
build on each recorded platform and JDK.

Allow this exact command in Renovate's global admin configuration.

```json
{
  "allowedCommands": ["^raeva sync --no-build$"]
}
```

In the repository's `renovate.json`:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["config:recommended"],
  "packageRules": [{ "matchManagers": ["maven"], "groupName": "maven" }],
  "postUpgradeTasks": {
    "commands": ["raeva sync --no-build"],
    "fileFilters": ["raeva.lock"],
    "executionMode": "branch"
  }
}
```

Run from the directory containing `raeva.lock`. The optional
`packageRules` entry groups Maven updates into one branch. Renovate
uses a separate manager for the Maven Wrapper. Handle those updates
separately. When the Maven version changes, run `raeva sync --build test`
with your usual build phases on a trusted runner and commit both
`raeva.toml` and `raeva.lock`. A plain sync keeps the previous Maven
version and warns `WRAPPER_MAVEN_NOT_LOCKED`.

Renovate gives the command only `HOME`, `PATH`, `LANG`, `LC_ALL` and `CI`. raeva
then evaluates POM profiles for the `java` on `PATH`, which may not be the JDK
CI builds with, so a project whose profiles activate by JDK lists its JDKs in
`[lock] jdks`. Without them, on a host with no `java` on `PATH`, `raeva sync`
fails (exit 3) where the JDK version decides what is locked
([The JDK version](configuration.md#the-jdk-version)). `RAEVA_HOME`
defaults to a directory under that `HOME`; unless it persists between runs,
each run downloads the locked files again. A variable that `settings.xml`
reads as `${env.NAME}`, such as a private registry's token, reaches the
command only through Renovate's `env` option, which the admin
configuration's `allowedEnv` must admit; otherwise put a `settings.xml`
that works without it in `.m2` under the home of the user Renovate runs as.
raeva, like Maven, takes that home from `user.home`, the user's passwd
entry, not from `HOME` ([Configuration](configuration.md)); where the two
differ, pass `MAVEN_OPTS=-Duser.home=...` through `env` as well.

**Hosted Renovate** (the Mend app) runs no commands of yours. Use the relock
workflow, accept `renovate[bot]` in its relock job's `if:`, and list the lock
commit's author in `renovate.json`, so Renovate keeps rebasing a branch that
carries it:

```json
{
  "gitIgnoredAuthors": ["41898282+github-actions[bot]@users.noreply.github.com"]
}
```

Check the configuration with `renovate-config-validator --strict` from
the Renovate release you run.

## Read from a raeva Cloud registry

Raeva Cloud is a hosted private Maven registry for `raeva`, Maven, and
Gradle, open by invitation at [raeva.io](https://raeva.io).
`raeva` needs no special support for it. It does not proxy Maven Central,
so add it as a repository next to Central, not as a mirror of `central` or
`*`, and give its read token to a `settings.xml` `<server>` with the
repository's id ([Authentication](authentication.md)). The registry
ignores the username, but `raeva` refuses an empty one, so use the
literal `token`:

```xml
<server>
  <id>raeva</id>
  <username>token</username>
  <password>${env.RAEVA_TOKEN}</password>
</server>
```

`raeva doctor` checks the token by asking the registry for a release POM
`raeva.lock` pins from it. Before the lock pins one, doctor asks for
Maven Central metadata, which the registry does not hold, and shows it as
`inconclusive`; then confirm the token with `raeva sync`, in a fresh
`RAEVA_HOME`, on a project that depends on a file you published there: a
sync with a warm store may not ask the registry. On
GitHub Actions, start from setup-raeva's
[`examples/private.yml`](https://github.com/raeva-io/setup-raeva/blob/main/examples/private.yml).

## Send the inventory to raeva Cloud

Optional. raeva needs no account, and no other command writes to raeva
Cloud. `raeva lock push` sends what `raeva.lock` resolved to an org's
dependency inventory, so the org can ask which projects, modules and
commits use a package, such as log4j-core 2.x. It checks nothing and
changes nothing locally, not even that `raeva.lock` is the commit's: run it
in the checkout of `--commit`, after `raeva sync --frozen`, on the default
branch only:

```yaml
- run: raeva sync --frozen
- if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)
  env:
    RAEVA_CLOUD_URL: https://cloud.example
    RAEVA_CLOUD_ORG: acme
    RAEVA_CLOUD_TOKEN: ${{ secrets.RAEVA_CLOUD_TOKEN }}
    DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
  run: >-
    raeva lock push --project payments --commit "$GITHUB_SHA"
    --branch "$GITHUB_REF_NAME" --default-branch "$DEFAULT_BRANCH"
```

The default branch goes through the environment, not into the script,
so the shell never reads the name as code.

Raeva Cloud is open by invitation at [raeva.io](https://raeva.io). Use
the Cloud address and org id from your invitation for `RAEVA_CLOUD_URL`
and `RAEVA_CLOUD_ORG`. In the Cloud console, open **Inventory → Connect a
project** to copy a job for your repository. With write access, choose
**Create CI token** and save the one-time value as a CI secret. Use
**Team → My CI tokens** to check its expiry or revoke it. On servers
without the console, follow the API instructions in your invitation.

The token comes only from `RAEVA_CLOUD_TOKEN`: an API token of the org
with the `write:inventory` scope, best bound to the org. raeva never
writes it to a file or prints it, and refuses one shorter than 16
characters or with a character other than visible ASCII. The URL and org
come from `--url` and `--org`, else `RAEVA_CLOUD_URL` and
`RAEVA_CLOUD_ORG`, else the `[cloud]` table of `raeva.toml`, else that of
the user `config.toml` ([Configuration](configuration.md)). The token goes
only where you name raeva Cloud outside the checkout: a URL from
`raeva.toml` alone, whose origin (scheme, host and port) the user
`config.toml` does not name, is refused before anything is sent (exit 3),
so a cloned repository cannot send your token to a host of its choosing.
Set `RAEVA_CLOUD_URL` beside the token in CI, as above. The URL must use
`https`; `http` only to this machine. A push goes through the proxy raeva's other
requests to that URL would use, except to this machine (`localhost` or a
loopback address), which it reaches without a proxy. `--offline`, or offline mode in
`settings.xml`, refuses a push (exit 2). A push is safe to repeat:
Cloud stores one snapshot per project, commit and lock digest, so the
network retries of `[network]` apply, and a 408 is retried like a busy
answer, after at least its `Retry-After`. A push may take 150 seconds, or
`[network] timeout` when that is longer, so that Cloud's own push timeout,
120 seconds by default, answers first (a Cloud set to more needs a longer
`[network] timeout`); with the default 3 retries, a push whose
every attempt runs out of time gives up after about ten minutes, later
only when Cloud's `Retry-After` asks for it. The body is always sent with its
`Content-Length`.

`--project` is a name the team chooses (1 to 64 of `a-z`, `0-9`, `.`, `_`
and `-`, starting with a letter or digit), `--commit` the full commit id. The commit's committer time orders
the pushes of a branch, so a retried older job does not roll the inventory
back; raeva reads it with `git show` in the project directory, or takes
`--committed-at` (RFC 3339, years 1970 to 9999, sent in UTC to the
microsecond). Where raeva reads the time, an id that names another object,
such as an annotated tag, is refused with the id of the commit it names;
with `--committed-at`, raeva does not read the repository and sends the id
as given. Cloud refuses a committer time more than 5 minutes ahead of
its clock, which comes from the clock of the machine that made the
commit; raeva does not retry that refusal, and the same push is stored
once Cloud's clock is within 5 minutes of the time. `--branch` names the branch;
without it the push is history only. `--default-branch` names the
repository's default branch, whose latest push is the project's current
state in Cloud; Cloud keeps the name from the push with the latest
committer time and ignores it in a repeat. Both take the same names, and
an empty one is refused.

`--dry-run` prints the document and sends nothing. It needs no token, URL
or org, and works offline; it still reads `raeva.lock` and, without
`--committed-at`, the commit's time from git. The document holds exactly:
`format`, `project`, `commit`, `committed_at`, `branch`, `default_branch`, the SHA-256 of
`raeva.lock` (`lock_sha256`), `raeva_version`, and for each platform and
JDK the lock records, each module's POM path, coordinates and packaging,
and each package's group, artifact, version, type, classifier, kind
(`dependency`, `module`, `system`, or a plugin role such as `plugin`),
scope, whether the module declares it, its SHA-256 as the lock pins it, and
the ids of the repositories that served it. Module paths are sent as the
lock records them, so a sibling module outside the reactor directory reads
`../model/pom.xml`. The plugin tables' files are sent for each module that
builds with them. A module records extension jars as `build-extension`
for build plugins and POM extensions and as `core-extension` for
`.mvn/extensions.xml`. A jar shared between roles appears under both.
Recorded files have no module and stay local. Repository URLs, credentials, POMs and the
environment are not sent; a repository id is sent as declared, so an id
that is spelled like a URL is sent as such. Cloud counts bytes where the
lock counts characters, so raeva refuses before sending, naming the
value, a type or scope longer than 255 bytes, a repository id that is
empty or longer than 255 bytes, more than 16 repository ids for one
package, a module path longer than 512 bytes, a platform longer than 64, or
a lock without a platform; `--dry-run` refuses them too. Maven's empty
scope is sent as the lock spells it, `?`.
`--json` prints Cloud's answer: the snapshot's `id`, whether it was
`created`, whether it is `current` on the branch, and its `url`.

## Read the inventory

Use a read-only token with the `read:inventory` scope (or `read`, `admin` or
`*`) with `raeva cloud projects`, `raeva cloud find` or `raeva cloud versions`.
The URL, org and token
use the same `--url`/`--org`, `RAEVA_CLOUD_URL`/`RAEVA_CLOUD_ORG` and user
configuration rules as `lock push`; the token is still read only from
`RAEVA_CLOUD_TOKEN` and is never stored. These commands work outside a
checkout when the URL and org come from the environment or user config, and
`--offline` refuses before a request is sent.

```sh
raeva cloud projects
raeva cloud find log4j
raeva cloud find org.apache.logging.log4j:log4j-core:2.17.1
raeva cloud find org.apache.logging.log4j:log4j-core --history --limit 500
raeva cloud versions org.apache.logging.log4j:log4j-core --target 2.17.1
```

Start with part of a package name. Cloud searches group and artifact ids
regardless of case. Use `GROUP:ARTIFACT` for an exact package, add `:VERSION`
for an exact version or use `--project payments` to narrow the search. By default, `cloud find` checks the most recent lock on
each project's default branch. It names projects with no such lock.
Projects that have never pushed a lock do not appear. With an exact
coordinate, use `--history` to search all snapshots or `--commit` to
check a particular commit.

To plan an upgrade, run `cloud versions GROUP:ARTIFACT`. It shows one
row per project and version in the latest default-branch locks. Add
`--target VERSION` to count projects on this page that still use another
version, including projects that already use the target in some modules.
You can compare with a proposed version before any project adopts it.
For a count across pages, collect distinct project names from all rows
whose version differs from your target.

A search with no matches succeeds. For an automated check, inspect
`matches`, `coverage` and `truncated` in the
[JSON output](json-output.md#raeva-cloud-find). Use `--limit` to show
fewer results (1 to 1000, default 1000) and `--cursor` to continue.
On older servers an exact version search can return an empty page with
a `next_cursor`. Follow it until there is no cursor left.
