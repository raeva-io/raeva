# Offline builds and the Maven reactor

## Build offline with the Maven your project uses

```sh
raeva sync --build test   # also lock the plugins every lifecycle phase binds, Surefire's provider included
raeva mvn test            # check the lock, run the project's Maven offline from it
```

Commit `raeva.toml` and `raeva.lock` after the first command. In CI, the
second command is the whole build step: it fails before Maven starts when
the lock is stale.

A project with the Maven Wrapper (`./mvnw`) needs the wrapper's Maven
distribution on disk before the network goes away. The wrapper downloads
it on its first run into `~/.m2/wrapper/dists`, or the `wrapper/dists` of
`MAVEN_USER_HOME` where that is set; without it,
`raeva mvn` exits 3 before Maven starts, as `./mvnw -o` fails too. Run
`./mvnw --version` once while online, and keep that directory where the
offline build runs, such as in the CI cache.

### `raeva sync --build`

`raeva sync --build <phase or goal>...` is a `raeva sync` that first writes
into `raeva.toml` what locking that build takes, creating the file if there
is none:

- `[plugins] lock = true`, which locks the plugins the POMs declare and
  those the lifecycle phases bind;
- each plugin goal, such as `spotless:check` or
  `org.example:demo-maven-plugin:1.0:run@one`, added to `[plugins] goals`;
- `[lock] maven`, the Maven that the project's launcher runs;
- with `--record`, `[plugins] record`, the phases and goals given, in
  order ([Locked plugins](#locked-plugins)).

Name the phases you run in `raeva sync --build <phases>`. Today a lock
without a recording holds the same declared and lifecycle-bound plugins
for `test` as for `verify`, and a later release may narrow it to the
phases named. If a build misses a forked goal's plugin or a file a plugin
fetches from a Maven repository while it runs, sync again with
`--record`, which covers only the phases it ran.

The launcher is the one `raeva mvn` runs: `[plugins] mvn`, else the Maven
Wrapper `./mvnw` at the project root (`mvnw.cmd` on Windows), else `mvn` on
`PATH`. On Unix a `mvnw` without the execute bit runs through `/bin/sh`,
for this probe, the recorded build and `raeva mvn`. raeva runs
`<launcher> --version`, which runs no build, and reads
the `Apache Maven` version and `Maven home:` lines. A wrapper that has not
downloaded its distribution yet downloads it then, also under `--offline`.
raeva also reads the `maven-core` and `maven-model-builder` jars under
that home. `[lock] maven` becomes the exact release they are of, such as
`"3.9.16"` ([Maven line and release](configuration.md#maven-line-and-release)),
and the sync resolves the plugin tables from those jars, so
`[maven_release]` in `raeva.lock` records that Maven. This holds for the
first run too, when `raeva.toml` names no Maven or another line, as with a
Maven 3.10 on a project raeva would otherwise resolve as 3.9. Every later
sync reads `[lock] maven` and runs no launcher. After an update of the
Maven Wrapper, run `raeva sync --build` again: a plain sync keeps the
plugin tables of `[lock] maven`, and warns `WRAPPER_MAVEN_NOT_LOCKED` where
`./mvnw` runs the build and `maven-wrapper.properties` names another
release. A Maven raeva does not lock
builds for, such as 3.8 or 4.0, is refused (exit 3), and so is a home whose
jars are of another release than `--version` prints. raeva checks that
release inside `maven-core` only, and takes the `maven-model-builder` jar
whose file name carries the same version without looking at the release
inside it. It reads the `Maven home:` line without the spaces around it
and as UTF-8, so for a home whose path starts or ends with a space or is
not UTF-8 it looks at another path, and fails (exit 3) where that path
holds no Maven. When the release changes, raeva says so.

The edit keeps comments, key order, every other setting and the file's
permissions, and does not write a file whose values are already right, so
a second identical run changes neither file. A `raeva.toml` that is a
link, has another name (a hard link), or is not a regular file is not
edited (exit 3). A `[plugins]` table that sets `goals`, `record` or `mvn`
without `lock = true`, which no other command loads, gets it first, so
`raeva sync --build` completes such a file. When the sync fails or is
stopped before the closing check below, `raeva.toml` and `raeva.lock` are
put back as they were, a file the sync created removed, each unless
something else changed it, or put a link or any other kind of file in place
of `raeva.toml`, meanwhile: the next `raeva sync --frozen` exits as it did
before. From the closing check on, both stay, since the
`raeva.lock` the sync wrote is made for the edit, also when that check
fails or Ctrl-C stops it.

The sync ends with the check `raeva sync --frozen` makes of the
`raeva.lock` it wrote, which `raeva mvn` then takes (see `raeva mvn` step
3 below). When that check refuses the lock, a raeva defect or a build whose
inputs change as it runs, the sync warns `FROZEN_CHECK_FAILED` with the
check's first line and keeps its exit status.

`--build` takes phases and goals only. A Maven option is refused (exit 2):
give `-P`, `-D` and `-s` to raeva itself, as in
`raeva sync -Pci --build test`, or list profiles in `raeva.toml`. A word
that is neither a phase of Maven's `clean`, `default` or `site` lifecycle
nor a goal is refused too. `--build` with `--frozen` is refused (exit 2),
as `--frozen` never writes a file. With `--offline` it resolves the
plugins from the home and the file repositories, as an offline sync does.
`--record` needs `--build`, and is refused with `--offline` (exit 2), as
the recorded build runs online, a Maven build under Maven's rules
([Locked plugins](#locked-plugins)). It runs the build even when `raeva.lock`
already holds a current recording of it, so run it again after a change
the recording's key does not cover, such as a formatter's configuration.

A plain `raeva sync` whose `raeva.toml` does not lock the plugins ends with
`Dependencies locked. To lock the build's plugins too, so that 'raeva mvn
test' builds offline, run raeva sync --build test.`, except under `--quiet`
and `--json`. A `raeva sync --build` that writes `raeva.lock` ends with
`Commit raeva.toml and raeva.lock. CI checks them with 'raeva mvn <its -P,
-D and -s options, phases and goals>'.` Every `raeva sync --build`, and a
`raeva mvn` whose build passed, then says `raeva.lock pins <N> files, <M>
of them plugin files; <K> repository requests made by raeva`. The count
is of the requests raeva sent, not of those Maven or a plugin made.

### `raeva mvn`

`raeva mvn <maven args>`:

1. Refuses a project whose `raeva.toml` does not set `[plugins] lock = true`
   (exit 7).
2. Runs the launcher's `--version` and reads the jars of the `Maven home:`
   it prints. A launcher of another Maven than the `[maven_release]` of
   `raeva.lock`, another release or the same release with other jars, is
   refused (exit 7) before anything else runs, naming the launcher, what
   chose it, its version and home, the release the lock records and what
   selects it, and the `raeva sync --build` command that locks the build
   for the launcher's Maven. A launcher whose `--version` fails fails
   (exit 3, `CONFIG`), as raeva cannot tell which Maven runs; exit 1 is
   left to a failed build. So does one that reports the lock's release
   from a home raeva cannot read or that holds the jars of another
   release; one that reports another release is refused as above (exit
   7), whatever its home holds. A lock that is
   missing, invalid or records no release is reported first, before the
   launcher runs.
3. Checks `raeva.lock` as `raeva sync --frozen` does, with the plugin
   tables' data from that Maven's own jars, with the same diagnostics and
   exit codes, restoring pinned files missing from the store (offline, one
   missing fails as `--frozen --offline` does). A lock that is missing or
   out of date gets one hint. Where `raeva.lock` locks the plugins for the
   Maven the launcher runs, which `[lock] maven` or the wrapper names
   exactly, and `[plugins] goals` lists each goal given, it is `raeva sync <the -D, -P and -s
   options given>`, which updates the plugin tables too; otherwise it is
   `raeva sync <those options> --build <the phases and goals given>`.
   Either names each `-D` without its value. A check that passed
   a failing repository still warns `REPOSITORY_FALLBACK`, saying that the
   check is made again on each run while that repository fails, as such a
   check is not recorded. Without the network,
   a check that needs a POM `raeva.lock` does not pin, as after a version
   change in `pom.xml`, fails as out of date (exit 7) and names that POM,
   rather than as a network error. Where this raeva home already made that
   check in full of `raeva.lock` as it reads, with the same inputs, raeva
   build, Maven release, `-D`, `-P` and `-s` options, settings and
   configuration files, mirrors, credentials, proxies and JDK, nothing is
   resolved again: the checks that need no resolution, as a plain
   `raeva sync` that keeps a lock makes them, and the restore of the
   pinned files still run. That check is `raeva sync --frozen`'s, a
   `raeva mvn`'s, `raeva lock verify`'s, the one `raeva sync --build`
   makes of the lock its recorded build wrote, or the resolution of a
   plain `raeva sync` that resolved every plugin table of the lock it
   wrote; one that kept plugin tables is none, nor is `raeva sync
   --update`, which reads past the cache a check reads. A row of the metadata cache
   written since that check ended, by any process, such as a version
   listing, or fallen due since, makes the next check a full one, and a
   check while another process wrote a row is not recorded, nor is one
   that went on from a repository to the next on an answer the cache does
   not keep and the settings do not decide: any answer but a 404 or a 401
   or 403 the cache keeps, such as a 5xx, a 410, an answer too large, a
   refused redirect or address, a refusal after a redirect to another
   origin, or a failed connection; nor one that read on without snapshot
   metadata it could not parse. A blocked mirror or plain HTTP
   repository, a repository filter and a disabled release or snapshot
   policy repeat, and do not stop the record. Writes are
   counted, not timed, so a `raeva mvn` right after the check takes it.
   Rows fall due by their repositories' update policy, so the first
   `raeva mvn` after a `daily` row falls due checks in full. A project
   that names a repository in a directory is checked in full every time,
   and so is a lock a check with `--allow-missing-checksums` passed.
   `raeva sync --frozen` always resolves.
4. Exports the lock, by copying each file, never by linking into the
   store, to a new local repository in a directory of its own under the
   raeva cache directory, outside the checkout. Concurrent `raeva mvn` runs
   of one checkout each get their own; Maven's `target/` is still shared.
5. Runs the launcher in the project directory with `-o`, the
   `active_profiles` and `inactive_profiles` of `raeva.toml`, `-s` with the
   settings file the check read when the Maven arguments give none, the
   Maven arguments as written, and after their options, before a `--`,
   `-Dmaven.repo.local=<that repository>`, empty
   `maven.repo.local.tail`, `maven.repo.local.head`,
   `aether.offline.protocols`, `aether.offline.hosts` and
   `aether.offline.repositories`, and `aether.enhancedLocalRepository.split`
   and `aether.lrm.enhanced.split` set to `false`, which Maven takes over
   any other value, such as one a settings.xml profile sets. A profile whose
   activation reads `maven.repo.local` can therefore turn on in the build
   and not in the check, which read no such value; activate it with a
   property of your own instead. Where raeva.lock has sections by JDK
   (`[lock] jdks`) and the launcher's `--version` names the JDK it runs
   Maven on, the export takes that JDK's section, whichever JDK raeva reads;
   a JDK raeva.lock has no section for is refused with exit 7, naming both
   JDKs. Without JDK sections, a launcher JDK under which a `<jdk>`
   activation the dependency resolution read holds otherwise is refused
   alike; where only one of the plugin tables flips, a build that then
   misses plugin files says so, naming both JDKs.
   Maven reads
   stdin itself; raeva passes its stdout and stderr through as they come,
   and, on a terminal, adds `-Dstyle.color=always` unless the Maven
   arguments choose a colour, batch mode (`-B`) or a log
   file (`-l`), or `MAVEN_OPTS`, `MAVEN_ARGS` or `NO_COLOR` choose. The
   mavenrc files run as `mvn` runs them.
6. Removes the repository once Maven exits, after reading what is left of
   its output for up to two seconds, as a process a plugin started may
   hold it open. Ctrl-C reaches Maven too, and
   raeva waits for it to exit; raeva passes SIGTERM and SIGHUP on to Maven
   and waits as well. They go to the launcher's own process, which `mvn` and
   `mvnw` replace with Maven's; a launcher script of your own that starts
   Maven as a child, rather than with `exec`, can exit first, and raeva
   then removes the repository while Maven still runs. A repository
   raeva could not remove, as after SIGKILL, stays
   in the cache directory as `mvn-*` until a later `raeva mvn` finds that
   no process, the Maven of that run included, holds it, and removes it.

Every argument after `mvn` is Maven's. raeva reads the `-D`, `-P` and
`-s` options among them as Maven reads them, in any spelling Maven takes,
checks `raeva.lock` with them in step 3, and passes them to Maven once,
where they were written. `.mvn/maven.config` and `MAVEN_ARGS` are read by
raeva as for `raeva sync`, and by Maven itself. Every other option, such
as `-B`, `-ntp`, `-q`, `-T`, `-pl`, `-am`, `-U`, `-o`, `-e`, `-X`, `-l`
or `-t`, goes to Maven only. Refused (exit 2), before anything runs:

- `-f` (`--file`), which builds another POM than the lock is checked
  for: run raeva with `-C <the project directory>`;
- `-gs`, a global settings file, which raeva does not read: pass it with
  `-s` if the build needs it;
- `-itr`, which changes the repositories Maven resolves from: put it in
  `.mvn/maven.config`, where raeva reads it;
- `-llr`, a local repository as Maven 2 wrote it, unlike the one raeva
  makes of the locked files;
- a `-D` that sets `maven.repo.local` or a `maven.repo.local.tail` or
  `maven.repo.local.head` property, as raeva sets the local repository;
- a `-D` that would have the offline build read files `raeva.lock` does
  not pin: an `aether.offline.*` property, with which Maven downloads in
  an offline build; an `aether.enhancedLocalRepository.*`, `aether.lrm.*`
  or `aether.chainedLocalRepository.*` property, with which it looks for
  files elsewhere in the local repository; `user.dir` or
  `maven.multiModuleProjectDirectory`, which build another directory;
  `maven.ext.class.path`, which loads files into Maven itself (declare
  the extension in `.mvn/extensions.xml`, whose files a sync locks); and
  `maven.home` or `maven.conf`, which name another installation's files.
  These are refused in `MAVEN_ARGS`, `.mvn/maven.config`,
  `.mvn/jvm.config`, `MAVEN_OPTS` and the JVM's other option variables
  too, and the error names where the option was set. A local repository
  set there is not refused: the one raeva sets wins;
- an option Maven 3.9 and 3.10 do not know, an option without the value
  it takes, and a quote no later argument closes, which Maven would
  close with the arguments raeva adds.

raeva's own options, such as `-q`, `--json`, `-C`, `--offline` and `-v`,
go before `mvn`: `raeva mvn -q test` is a quiet Maven, while
`raeva -q mvn test` is a quiet raeva. A `-D`, `-P` or `-s` before `mvn`,
as in `raeva -DskipTests mvn package`, is refused (exit 2) with a hint to
write it after `mvn`. So the lock and the build read the same options.

The options make the lock out of date (exit 7) only where they change
what raeva resolves, the dependency graphs, the plugin tables or the
repositories, and the error names the option or profile that did, so an
unread `-Dtest=FooTest` or `-DskipTests`, or a `-Pfast` whose profile only
sets such properties, runs Maven. A recording is not keyed by options at all: what a plugin then
misses fails the offline build, and `raeva mvn` gives the `--record`
command with the options to record it again.

Just before Maven starts, raeva prints `Running <launcher> (Maven
<version>) offline on a local repository of the files raeva.lock pins` on
stderr (not under `--quiet`). From then on raeva exits with Maven's exit
status, or on Unix 128 plus the signal that stopped it, and prints no
`error:` line of its own. On Windows a Ctrl-C makes it 130, whatever
`cmd.exe` reports for the launcher's batch file after its "Terminate
batch job" question. A failure before that line exits with raeva's
codes ([Exit codes](json-output.md#exit-codes)) and ends with an `error:`
line. Under `--json`, Maven's stdout goes to stderr with its stderr, and
stdout holds the envelope ([JSON output](json-output.md#raeva-mvn)).

When the build fails, raeva reads Maven's output, in the words Maven 3.9
and 3.10 and their plugins use, for what the offline build missed: an
artifact that `has not been downloaded from it before`, Resolver's
`The following artifacts could not be resolved` list (which the
remote-resources plugin also prints), Surefire 2's `Missing:` list, a
plugin Maven could not choose a version of, and a plugin's own
`Could not download` from a host that is not a Maven repository, and a
host pip or npm failed to reach. It also
names the first goal that failed. raeva then ends with a warning:

- for artifacts `raeva.lock` does not pin that a failed goal asked for,
  the `raeva sync <-D and -P options> --build <phases and goals> --record`
  command that records the build;
- for artifacts it does not pin without such a goal, the
  `raeva sync ... --build ...` command that locks the build's plugins;
- for artifacts it does pin, among them a SNAPSHOT whose base version's
  directory holds a pinned file, that Maven looked for them in another
  form, which locking or recording again does not change;
- for a plugin without a version Maven cannot choose offline, to give
  it a version in the POM;
- for a download from another host, that the build needs network beyond
  Maven repositories, which raeva does not lock, and no command.

raeva's messages name options, never their values, which may hold a
secret.

The rest of this page describes what the lock holds and the manual recipe
`raeva mvn` replaces.

## Scope

Raeva locks and exports the dependency classpath: `compile`, `runtime`,
`test`, and `provided` artifacts reached from `pom.xml`, plus their parent
POMs and imported BOMs. `system` files inside the project are locked by
digest and not exported (see [`system` dependencies](#system-dependencies)).

Build plugins, their dependencies, build extensions, and artifacts a plugin
resolves from its own configuration (such as `annotationProcessorPaths`)
are locked and exported only when `[plugins] lock = true` in `raeva.toml`
asks for them, and what plugins download while they run only with
`[plugins] record`; see
[Locked plugins](#locked-plugins). A module that resolves a dependency
type Maven's core does not define pins the core and build extension jars it reads either
way, but they are exported only with them. Without them, fill a second local
repository with one online Maven run and pass it as a read-only tail. Run
these at the project root:

```sh
offline="$(mktemp -d "${TMPDIR:-/tmp}/raeva-offline.XXXXXX")"
raeva export-m2 --m2-path "$offline/deps"
mvn "-Dmaven.repo.local=$offline/plugins" -DskipTests package
mvn -o "-Dmaven.repo.local=$offline/deps" "-Dmaven.repo.local.tail=$offline/plugins" -DskipTests package
```

In PowerShell:

```powershell
$offline = Join-Path ([IO.Path]::GetTempPath()) ("raeva-offline-" + [guid]::NewGuid().ToString("N"))
raeva export-m2 --m2-path "$offline/deps"
mvn "-Dmaven.repo.local=$offline/plugins" -DskipTests package
mvn -o "-Dmaven.repo.local=$offline/deps" "-Dmaven.repo.local.tail=$offline/plugins" -DskipTests package
```

Keep both repositories outside the checkout. Build checks such as Apache
RAT and Spring's nohttp scan every file in it, `.gitignore` or not, and
`mvn clean` deletes `target/`. `TMPDIR`, or `TEMP` on Windows, must not
point into the checkout either. For repeated builds, `offline` can name a
lasting directory outside the checkout instead, kept for that checkout
alone: the export rewrites its version lists to the lock, so two projects
or two concurrent builds must not share one. On GitHub Actions, use
`offline="$(mktemp -d "$RUNNER_TEMP/raeva-offline.XXXXXX")"` and run the
commands in one step.
Use the same phase for both runs, and in both the profiles and
`settings.xml` that `raeva sync` used; pass `raeva export-m2` the same `-s`
and `-P` too, since it reads the mirrors and repositories from them. Maven
resolves only the plugins that phase needs. Skip tests in both runs or in
neither: Surefire resolves its test provider only when tests run, so a
warm-up run with `-DskipTests` leaves an offline run with tests without it.
A plugin that keeps a cache in the local repository finds none in the
export: give the offline run pgpverify-maven-plugin's key cache from the
warm-up, as `"-Dpgpverify.keycache=$offline/plugins/pgpkeys-cache"`. A
plugin that downloads a tool during the build, such as a JDK for a
toolchain that the machine does not have, fails offline.

The online run resolves the dependencies too, from the repositories as they
are that day, and leaves them and their version lists in the plugin
repository. The offline run reads the tail for any file the export lacks,
and for the version list of any repository id under which the export has
no `maven-metadata-<id>.xml`. A version range, SNAPSHOT, `RELEASE` or
`LATEST` would then resolve from the tail's list, to a version `raeva.lock`
does not pin. So the export writes a list under every id the build can
read, for each locked artifact and each SNAPSHOT version: the locked
versions under the repository that served them, and a list naming nothing
under the other ids and under `local`. The ids are those `raeva.lock`
records, also as the configured mirrors relabel them, the configured
repositories and mirrors, the repositories and plugin repositories of every
`settings.xml` profile, the repositories and plugin repositories of the
project's POMs and of the parents they inherit from, remote ones included, in
every profile, active or not, and `central`.

This holds while Maven reads no repository that raeva does not use:

- a repository that a dependency's POM declares, which Maven searches and
  raeva skips unless `security.allow_transitive_repositories` or
  `security.transitive_repository_allowlist` admits it (`raeva sync --json`
  lists `TRANSITIVE_REPO_DROPPED`);
- a repository or mirror that only the Maven runs' profiles or settings
  add.

Maven lists a version range in the POM of a dependency before it mediates,
also when that dependency then loses to a nearer version of it, and fails
with "No versions available" when no list names a version in the range.
Each module's `evicted_ranges` lines record the ranges its resolution
listed whose highest version its graph does not hold, with the versions
each repository's list named, one line per repository. Maven reads such a
range in the lists of the repositories the node reads. For each repository
the export combines the versions needed by each module. It lists the
version the module holds in the range and each higher version whose POM
the lock pins. If the module holds none in the range, the export lists
every version in it with a pinned POM. For example, Maven can read both
`2` and `3` from `[2,4)` before a nearer dependency wins. Hiding the POM
for `2` can change another dependency's scope or add a test dependency
that the online build left out. If the range
would still be empty under that repository's ids, it lists the lowest
version the repository named in the range.

Maven's breadth-first collector caches a range constraint for later
requests for an exact version only if the range yields several versions.
For example, a POM that requested `[2,4)` may lose after Maven has already
read versions `2` and `3`. A later request for `2` still carries that
constraint and can rule out `1`. Listing only `2` would let `mvn -o` pick
`1` and ask for a jar the lock does not hold. In Maven 3.10 mode, or when
the lock records an explicit collector setting, the export also lists
the highest version that repository offered above the held version
and each intervening version whose POM is exported. For example, if
Maven keeps `1` from `[1,3]`, the dependencies in the POM for `2` may
still affect which other packages win. The lock records the setting's
name without its value, so this covers Maven 3.9 with the breadth-first
collector too.

Versions listed only for a losing range set neither `latest` nor
`release`. They add no jars. A version listed without a POM can trigger
`EXPORT_LOSING_RANGE_VERSIONS`. Maven warns about the missing POM and can
continue when that version loses. Every range on that artifact that reads that
repository reads the same list. So a winning range whose own lists name no
higher version in the range resolves to that version, which no module
holds, and fails. Into the shared local repository the export lists
nothing, and the warning says so.

In Maven 3.9 mode raeva also reads the whole tree below each losing
version, as Maven 3.9 does, so it records the ranges there and fails where
Maven fails on one. With `-Daether.dependencyCollector.impl=bf`, Maven 3.9
collects breadth first and reads nothing below a loser, and neither does
raeva.

One case still makes the offline run fail rather than build another
version: a plugin dependency with a range, `RELEASE` or `LATEST` on an
artifact the lock takes from a repository other than the plugin
repository. A locked artifact that the build also loads as a plugin or
extension without a version, with no `<release>` the lock records, makes
the export refuse, from any repository (see
[Offline Maven builds](#offline-maven-builds)).

### Locked plugins

With `[plugins] lock = true` in `raeva.toml`, `raeva sync` also locks what
the selected Maven release reads to run the
build: the plugins the POMs and the packaging's lifecycle bind,
their dependencies, the test providers for Surefire and Failsafe 2.19–2.22 and 3.x, the
annotation processor paths, build extensions and `.mvn/extensions.xml`,
with every POM Maven reads to collect them. A processor path the reactor
builds brings in its POM's dependencies, collected as the compiler
plugin's version collects them: from 3.11 without the module's dependency
management, so their versions can differ from the module's own. They go in the plugin tables
of `raeva.lock`, which record the inputs they were resolved from.
A plugin dependency of `<scope>system</scope>` is a file the build reads
from its `systemPath`, which `raeva.lock` does not pin: `raeva sync` and
`raeva mvn` warn (`SYSTEM_SCOPE`), naming the plugin, the dependency and
the path, for each one a module POM declares, as other bytes there go
unnoticed.

A goal's prefix lookup also loads a plugin that only `<pluginManagement>`
declares when its artifactId holds the prefix; `raeva sync` does not lock
that one where its descriptor has another prefix: `mvn -o` warns that it
cannot read it and goes on.

A plugin the POMs do not pin takes the version the release's default
lifecycle bindings name, and the super POM manages a few more, so the
tables follow one exact release: for `raeva sync --build` and `raeva mvn`
the one the launcher's home holds, otherwise the one `[lock] maven` or the
wrapper's `distributionUrl` names (see
[Maven line and release](configuration.md#maven-line-and-release)), else the
one `raeva.lock` records for the selected line, else 3.9.16 or 3.10.2,
whose data `raeva` carries. For a build on Maven 3.10.3, use that launcher
with `raeva sync --build` or pin `[lock] maven = "3.10.3"`. Selecting
just `"3.10"` on a fresh project without a wrapper can give a different
dependency graph. For another release `raeva sync` reads the
data from the release's own jars, `org.apache.maven:maven-core` and
`org.apache.maven:maven-model-builder`, which it fetches from the plugin
repositories into the store, checksummed like any artifact: the default
bindings (`META-INF/plexus/default-bindings.xml` and the `clean` and
`site` lifecycles in 3.9, the lifecycle providers'
`plugin-versions.properties` in 3.10), the super POM's
`<pluginManagement>`, and `maven.build.version`. Of the super POM's
`<pluginManagement>` raeva reads each plugin's coordinates and version,
which is all the super POMs of Maven's own releases set there; a
repackaged Maven whose super POM also gives a managed plugin dependencies
is locked without them. A 3.9 release binds the goals its own
`default-bindings.xml` maps, in Maven's order, and its `clean` and `site`
lifecycles must bind as raeva's model of 3.9 does, or the sync fails
rather than lock a guess. A 3.10 release binds its goals in Java code
raeva does not read: raeva takes only the plugin versions from it and
binds the goals as its model of 3.10 does, so a repackaged 3.10 that binds
other goals is locked as Maven's own 3.10 binds them. The sync fails when
`plugin-versions.properties` lacks the version of a plugin that model
binds.

`raeva.lock` records the release in `[maven_release]`, with the SHA-256 of
both jars, which a Maven distribution ships unchanged on every OS. `raeva
sync --frozen` refuses tables resolved for another release than the
project now selects, naming both and what selected the new one, and
tables resolved from other jars of that release than the ones it now
reads. `raeva lock verify` does not compare releases: it checks the
store's copies of the recorded jars of a release whose data raeva does not
carry, and with `--download` warns `FROZEN_RESOLUTION_FAILED` where
`raeva sync --frozen` would refuse the tables. Later runs find the
jars in the store by those checksums, so `raeva --offline sync --frozen`,
`export-m2` and `doctor` need no repository. Where the record names other
jars of 3.9.16 or 3.10.2 than those raeva carries, as a repackaged Maven
that `raeva sync --build` ran may hold, the commands follow the record
while the store holds its jars; elsewhere `--frozen` refuses them, saying
that it reads the data raeva carries of the released jars. `raeva mvn`
with the Maven the lock was made with passes and puts its jars in the
store; `raeva sync` makes the lock again for the released jars. A lock
without plugin tables records no release.
`raeva sync --frozen` refuses tables that a resolution of the same inputs
does not give. After a POM edit alone it passes them while the versions
they record still give the same sets, and a plain `raeva sync` then keeps
those versions ([What moves a locked version](#what-moves-a-locked-version)).
A plain `raeva sync` keeps the tables without resolving
them only while each repository their rows name is one the configuration
or the project's own POMs declare and each row records the one SHA-256 a
resolution writes; otherwise, as for a remote parent's plugin repository
or a lock edited by hand, it resolves the plugins again. It first checks
the tables as `--frozen` does when raeva.lock is not the file this raeva
home last wrote or checked, such as one edited by hand or written on
another machine, and resolves them again if the check fails. Offline,
that check reads the plugin metadata as `--frozen` does, so
`raeva --offline sync` of such a lock needs it in the home: run
`raeva lock verify --download` or an online `raeva sync` first to fill it.
No request and no credential goes to a repository only `raeva.lock` names.
A plain `raeva sync` that keeps the `raeva.lock` this home
last wrote or checked does not download what that check reads, such as a
plugin group's
`maven-metadata.xml`: to make a home ready for
`raeva --offline sync --frozen`, run `raeva sync --frozen` online once, or
restore a seed. `raeva export-m2` writes their files next to the
dependencies. `goals` adds the plugins of goals given on the command line,
such as `spotless:check`. A goal named by its prefix is looked up as the
selected release does. Maven 3.9.12 to 3.9.15 read the group metadata
first, of the project's plugin groups, the `settings.xml` `<pluginGroups>`
and Maven's default groups in that order, and the project's plugins after.
Up to 3.9.11 the project's plugins come first and the project's plugin
groups are not searched; from 3.9.16, and in 3.10, the project's plugins
come first, those whose artifactId holds the prefix ahead
([Configuration](configuration.md#maven-line-and-release)). The tables
record the `<pluginGroups>` among their inputs, also where no goal is named
by its prefix: a group in one developer's `settings.xml` and not in
another's makes `--frozen` and `raeva mvn` refuse the tables (exit 7) for
one of them, and the refusal names this host's groups. Without
`[plugins] lock = true`, a sync drops the tables.

What a plugin fetches while it runs, such as a formatter, a site skin or a
distribution zip, is in no model. A recording pins it.
`raeva sync <-D and -P options> --build <phases and goals> --record`
writes `[plugins] record`, those phases and goals in order, and runs that
build once, online, from an export of the tables of the platform it
records, then
pins each file Maven or a build it forks downloaded, after fetching it again and comparing the
bytes. A forked build, such as maven-invoker-plugin's, downloads into a
local repository of its own, and raeva tells where that repository starts
from a POM the build downloaded into it, of the file's own version or
another. A file in such a repository where the build downloaded no POM
at all is not recorded, and the offline build fails on it. `mvn` names
its launcher.
A plain online `raeva sync`, with
`--build` or `--update` too, runs the build whenever `raeva.toml` has
`[plugins] record` and `raeva.lock` holds no current recording of it for
this OS and architecture, as after a change to `raeva.toml` or to the
plugins; `--record` runs it every time. The recorded build is a Maven
build under Maven's rules: it runs the plugins of the project and its
parent POMs online with your settings, and Maven decides which
repositories it contacts and where credentials go. The trust and
credential rules of [Repositories and
mirrors](configuration.md#repositories-and-mirrors) and
[Authentication](authentication.md#precedence) cover what raeva itself
fetches. Where the sync withheld a credential or gave a repository a
fetched POM's trust, it warns `RECORDED_BUILD_FOLLOWS_MAVEN` before the
build starts (with `--json`, in the envelope after it). A file the export already holds is not recorded again, also when the
build downloads it anew through a repository its `_remote.repositories`
does not name, as `dependency:copy` does for a plugin's dependency it reads
through a project repository: raeva.lock keeps the repositories the
resolution read it from, so the export does not name that repository's id
and `mvn -o` refuses the file as present but unavailable. A file's
coordinate comes from its path: the extension is the part after the last
dot, or the last two after `tar`, so `a-1-jdk1.8.jar` has the classifier
`jdk1.8` and `a-1-bin.tar.gz` the classifier `bin`.
A SNAPSHOT dependency of a plugin or build extension is pinned in the plugin
tables at its build, as a project dependency is, and a SNAPSHOT parent or
BOM of a plugin too: `--frozen` keeps that build, and a sync that is due or
`--update` takes a newer one, as for a dependency. A SNAPSHOT plugin or
build extension itself is refused (exit 5), also through a relocation, as
are a plain `-SNAPSHOT` file with no build in the plugin tables and a
SNAPSHOT file only the recorded build downloads: have the plugin that
downloads it use a release, or leave its goal or phase out of
`[plugins] record` and run that part online. A newer build of a SNAPSHOT
dependency raeva.lock pins is left out: the export keeps the pinned one.
The recording goes in the section of the machine's OS, architecture
and JDK, and serves that section only: with `[lock] jdks`, record on each
listed JDK, with the launcher running Maven on that JDK too (a sync whose
launcher names another refuses to record). A recording on one JDK keeps
the others' of the same build, and drops those of an older `[plugins]
record` or `mvn`, which that JDK then records again. `--frozen` refuses a
lock whose section for the machine it runs on has no recording of that
build and launcher, and never runs it; `raeva mvn` refuses one whose
section for the JDK the launcher runs Maven on has none, naming the sync
that records it.

Inside a git work tree, the build runs in a clean copy of it: the files
`git ls-files --cached --others --exclude-standard` lists, so ignored
files, such as `target/` and the tools an earlier build left there, are
not in it, and the build downloads what a build in a fresh clone
downloads. The copy is removed afterwards, so the checkout keeps none of
the build's output. Where a stop ends raeva before it removes the copy,
the next `raeva sync` or `raeva mvn` removes it. Outside a git work tree the build runs in the project
directory, with a note. Before the build
starts, the sync prints one line with the launcher, the phases and goals,
the number of `-P` and `-D` options it adds, and whether it added
`-XX:-UseBASE64Intrinsics` to `JDK_JAVA_OPTIONS` ([Java4Shell](ci.md#java4shell)),
not the options, which may hold a secret; `--quiet` and `--json` leave it
out. raeva does not show or keep the build's output: it reads it only to
match a few fixed patterns, and drops it. A build that fails stops the
sync (exit 1), which puts back the `raeva.lock` it found, recording
included, or removes the one it created, unless something else changed it
meanwhile, and says so, as it does when Ctrl-C, SIGTERM or SIGHUP stops that
build or the sync fails after it wrote `raeva.lock`: the next
`raeva sync --frozen` exits as it did before. The
error gives the exit status; the plugin, goal and module of Maven's
`Failed to execute goal` line where they are a plugin `raeva.lock` pins,
a goal its descriptor lists and a module of the reactor; and whether a
line of the output, in the words Maven 3.9 and 3.10 use, showed that a
JVM could not start, a plugin could not be resolved, a POM could not be
read, or a repository refused access (401 or 403) or rate-limited Maven
(429). If Raeva can download the plugins but Maven fails during recording,
check your mirror. Maven ignores `config.toml`. Put the mirror in Maven's
`settings.xml` and use `raeva -s path/to/settings.xml sync --build test --record`
with your usual goals. This gives both programs the same Maven settings.

To see the output, run the build yourself. raeva adds `-B`; `-s`
with the settings file it read; its `-D` options, which the error names
without their values; its `-P` options and the `active_profiles` and
`inactive_profiles` ids; `-Dmaven.repo.local` with a new local repository of the
files `raeva.lock` pins, and empty `maven.repo.local.tail` and
`maven.repo.local.head`; `MAVEN_SKIP_RC` where it ran the mavenrc files
first (on Windows `mvn` runs them itself); and
`-XX:-UseBASE64Intrinsics` in `JDK_JAVA_OPTIONS` where the build got it. A recording of other settings stays in
`raeva.lock` until the online sync that records again replaces it, and
holds the files it pinned to their bytes, unless that sync is `--update`;
a sync on another OS or architecture drops it. The recorded build gets the `-P` and `-D` options of the
command line, `MAVEN_ARGS` and `.mvn/maven.config`, the ones the static
lock and `raeva mvn` read, and the `active_profiles` and
`inactive_profiles` ids, as the resolution read them, and no
`maven.repo.local.tail` or `maven.repo.local.head`, wherever one is set.
The recording is keyed by the phases and goals of `record`, `mvn` and the
plugins the tables hold, not by options: after `raeva sync --build test
--record`, `raeva mvn -Dtest=FooTest test` and `raeva mvn -DskipTests
package` replay it. Where other options make a plugin fetch a file the
recording did not pin, the offline build fails on it, and `raeva mvn`
gives the `--record` command with those options. The recording
is not keyed by the plugins' configuration: after a POM change to what a recorded plugin fetches,
such as its formatter version, run the `--record` command again,
or the offline build fails on the file the recording did not pin. A
`raeva.lock` with merge conflicts keeps the recording of each side the same
way. A check such as Apache RAT asks `raeva.toml` for the license
header it asks of every file in the clean copy. Commit `raeva.toml` and
`raeva.lock`; `raeva mvn` with the same options then replays the build
offline, or by hand:

```sh
raeva sync --build verify --record
offline="$(mktemp -d "${TMPDIR:-/tmp}/raeva-offline.XXXXXX")"
raeva export-m2 --m2-path "$offline/m2"
./mvnw -o "-Dmaven.repo.local=$offline/m2" verify
```

The tables are for the build the inputs describe: its goals, profiles and
settings. Run the offline build with the same ones. A plugin coordinate
that reads the host, such as `${java.version}` or `${env.X}`, and a
profile the JDK, OS or a property turns on that adds or changes a plugin
make the host's values inputs: the tables record their names, a plain
sync on a host with other values resolves the plugins again, and
`--frozen` and `raeva export-m2` refuse there. A plugin whose version comes
from the repositories' metadata reads the JDK too: from Maven 3.9.12, raeva
skips a version whose `requiredJavaVersion` the JDK does not meet, as Maven
does. Without `[lock] jdks` that is the host's JDK, whose version becomes
an input when a descriptor names a requirement. List the JDKs in `[lock] jdks` to lock each one's plugins. A test that needs the
network fails offline whatever the lock holds. `<pluginRepositories>` in
`settings.xml` profiles are read as Maven reads them: those of the active
profiles come before the POMs', with their `<server>` credentials and
mirrors, and those of the profiles `<activeProfiles>` names serve
`.mvn/extensions.xml`. The tables record them among their inputs. A POM's
plugin repositories are admitted as its repositories are: one over external
HTTP is not searched, and one whose URL may hold a secret is refused in a
project POM (exit 3) and not searched in a fetched one. Maven's `central` and
the project POMs' `<pluginRepositories>` count as repositories the project
declares, as its `<repositories>` do: a sync that fetches a locked plugin
file from one again sends its `<server>` or `[[auth]]` credential, may
reach a private address and follows its redirects by the same rules, and
`raeva sbom` and the other reports no longer resolve again only because
the plugin tables' rows come from these repositories. commons-io, spring-petclinic with its tests, netty,
maven-resolver with its integration tests, log4j2 and mybatis-3 (with
`.mvn/extensions.xml`) build this way with the network off from an empty
local repository; see [Plugin locking](design/plugin-locking.md).

### Repository ids

Maven accepts a file in the local repository for a build only when its
`_remote.repositories` names a repository id that build reads it under.
The export names the id of each repository that served the file, a
plugin's repository included when a plugin and a dependency share the file,
and every repository a module or plugin read a parent or BOM through (the
lock records those beside its `repo_url` as `other_repo_urls`, and
`sync --frozen` holds them as [Recorded
repositories](ci.md#recorded-repositories) says), the id of the mirror
that serves that repository under the configuration now, and that of the
`settings.xml` mirror Maven serves it through where a `config.toml` mirror
serves it for raeva. For a file the export already held, a repository the
recorded build downloaded it from again is not among them
([Locked plugins](#locked-plugins)).
`mvn -o` with the `settings.xml` mirror reads the mirror's id; without it,
or with a mirror only in `config.toml`, which Maven does not read, it reads
the declared id. Where several ids name one URL, the export marks a file
with each of them, though Maven marks it only with the id it read the file
under: `raeva.lock` records where a file came from by URL, not by id.

An origin `raeva.lock` records no id for, such as a `config.toml`
repository without an `id`, is labelled `central`, and the export warns
`EXPORT_REPOSITORY_ID_GUESSED`: `mvn -o` refuses those files where it
reads that repository under another id. Maven reads the ids of a project
POM's lineage in that POM's model, a profile's properties over those of its
POM and of the POMs above it but under those of the POMs below it, so the
export reads them that way, with the project POM's coordinates. An id no
file name can carry, or one with an expression they do not resolve, gets
no list, and the export warns `EXPORT_REPOSITORY_ID_UNUSABLE`: a tail's
list under it can still name a version the lock does not.

Maven also keeps one version list per repository id after mirror
selection, and the module that reads it first fixes it for the others,
whatever their URL. When one id serves an artifact's list at two URLs
that a range, `RELEASE`, `LATEST` or a plugin without a version would read
differently, Maven's choice depends on build order and thread timing, so
`raeva sync` stops (exit 5, `RESOLUTION`) and names the id, both URLs and
the artifact. Give the repositories distinct ids, or use one URL. Lists
that differ only in what the read ignores, such as a `lastUpdated` nothing
picks by, and Central's two names, are fine.

## A current lock

`raeva export-m2`, `raeva export-checksums`, `raeva sbom`, and `raeva vuln`
check `config_hash` and each recorded platform's model before using
`raeva.lock`. If a model changed, they resolve again and accept the lock
when its pins, modules and recorded profiles still match, using the same
comparison as `raeva sync --frozen`. With `--offline`, the export and SBOM
commands resolve using the local store, cache and file repositories. A missing
cached file is an error. `raeva vuln --offline` remains unsupported.
A changed lock result exits 7 (`LOCKFILE_MISMATCH`) without writing the lock
or command output files. Validation can populate the store and cache.
They also resolve again when `raeva.lock` names a repository that the
configuration and the local POMs do not declare, and with `[plugins] lock =
true` they refuse plugin tables made from other inputs, as `--frozen` does.
`raeva tree`, `raeva why`, and `raeva lock verify` use the lock as written,
except that `lock verify --download` first resolves as described below.

While the inputs match, `export-m2`, `export-checksums`, `sbom` and `vuln`
use the lock's pins and checksums as written and do not resolve again;
`raeva sync --frozen` does, and it is the check to run in CI before them. They write only what the lock pins:
`export-m2` hashes each file against its pin before it writes it,
`export-checksums` and `sbom` take every digest from the lock, and `vuln`
looks up the lock's coordinates. A lock edited by hand, such as one that
keeps a dependency the POMs no longer reach or names another version, passes
them and fails `raeva sync --frozen`.

`raeva lock verify` checks that the store holds every pinned artifact, its
POM, the parent POMs and imported BOMs the lock pins, the files of the
plugin tables, and the `maven-core` and `maven-model-builder` jars of a
`[maven_release]` whose data raeva does not carry, with the pinned bytes
(exit 7 otherwise). It hashes every
file. `raeva sync` rehashes a
stored file only when its size, timestamps, or file identity changed since
it last matched. `--download` fetches a missing or corrupt file from the
repository the lock records, when configuration or the project's POMs
declare that repository, and then from the platform's other declared
repositories, accepting only the pinned bytes. When none has the file, it
resolves the platform once to add the repositories remote POMs declare,
and tries those too. A restore in `raeva sync` does the same. Before that,
without `--offline` or `--module`, `--download` resolves every recorded
platform as `raeva sync --frozen` does. That downloads the pinned files the
resolution reaches and caches what an offline `raeva sync --frozen` reads
beyond them: version listings, the POMs of versions the lock does not pin,
and the answers of repositories that lack a file. With `--module`, it
runs that resolution when a plugin file is missing or corrupt. A file only
the plugin tables pin is fetched directly only from a repository the
configuration or the project declares; one that neither that nor the
resolution restores stays missing or corrupt. A file a dependency pins
too is repaired as the dependency's is. When that resolution
fails, for a lock that is out of date or a repository that does not answer,
the command warns with `FROZEN_RESOLUTION_FAILED` and checks the store as
written.

`raeva export-m2` and `raeva mvn` write the section of `raeva.lock` for
this machine's platform and JDK, which a Maven build here reads.
`export-m2 --platforms` and `--jdk` select other sections, and
`--plan-json` without them covers every section. An export of several
sections exits 2 when two of them write other versions, markers or goal
prefixes into one `maven-metadata-<id>.xml`, naming the two: Maven reads
that one file whichever section it builds. A plain or `--frozen`
`raeva sync` downloads every platform's files. A `--platforms` sync downloads only
the named platforms. On a CI runner with an empty store, `raeva sync
--frozen --platforms` with this machine's platform downloads less, but it
leaves the other platforms' pins unchecked, since only their bytes can
check a SHA-256 pin. `raeva export-m2 --platforms` with another platform
then stops (exit 7) at the first file it lacks. Offline, an export, or a `raeva sync --frozen` of every
platform, exits 5 (`OFFLINE_NOT_CACHED`) instead when another platform's
resolution reads a file the store holds only from a route of the platforms
checked, though its pinned bytes are there. `raeva seed save` copies every
platform's files and stops (exit 7) too, naming the platforms it lacks.
Run `raeva sync --frozen` without `--platforms` before an export or a
seed. Without `--platforms`, `raeva export-m2` needs a section for this
machine's platform and never uses another platform's instead: without one it exits 3
(`PLATFORM_MISSING`) with the `raeva sync --platforms` command that adds it.
With `[lock] jdks` set, it also refuses a JDK the list does not name, or
one whose version is unknown (exit 7), as `raeva sync --frozen` does. A locked file missing from the store stops the export
(exit 7). A remote parent in POM text with no support-POM pin stops it
(exit 3). `raeva sync --update` re-resolves and records its digest.

`raeva sync --offline` keeps using cached POMs and metadata after their
update policy expires, and does not renew them. When it keeps the lock as
written, it restores the lock from the store and local repositories, as
when it resolves, and exits 5 (`OFFLINE_NOT_CACHED`) on a pinned file
they lack. A POM a repository
answered missing stays missing, so a dependency without one resolves as
online. It takes a stored file
only as one of the dependency's repositories served it, the first in
repository order, never one that only another repository served. A SNAPSHOT that
`raeva.lock` pins resolves to its pinned build. `raeva sync --update`
fetches cached metadata and non-unique SNAPSHOT POMs again, as `mvn -U`
does. Entries stored by
`--allow-missing-checksums` are fetched again by a later run that requires
checksums, or that run refuses to go offline, unless they match their
`raeva.lock` pins.

A row whose file `--allow-missing-checksums` accepted from one of the
repositories it or its platform's plugin tables record records
`missing_checksum = true`
(`pom_missing_checksum` for its companion POM; `missing_checksum` on a
`support_poms` row), whatever another of them verified for the same bytes.
The pin still checks the bytes, so later runs need no flag for them, and
the marker stays while the pin does: a run that takes the file from the
store or by its pin keeps it. A download of a marked file from a
repository its marked row records asks that repository for its checksum
file again; another platform's row that pins the same bytes from another
repository unmarked downloads them by the pin alone. `raeva sync
--update` downloads a marked file again unless the store holds the pinned bytes as
a checksum file of that repository verified them; a checksum file that
matches the pinned bytes drops the marker once every repository the row
records for the file verified it in that run, and one that does not fails
the command (exit 9).
`raeva sync --frozen` warns `CHECKSUM_MISSING_LOCKED` for marked rows unless
`--allow-missing-checksums` is passed again, and `raeva lock diff` lists
markers that appear or go. `--frozen` does not compare the markers. It
takes a stored file by its pin and downloads an unmarked pinned file
without its checksum file, so a marker removed by hand shows only in
`raeva lock diff`; a marked file it downloads, as into an empty store,
asks for its checksum file as any download does, and one that disagrees
fails the command (exit 9).

SNAPSHOT resolution compares metadata from every eligible repository and selects
its newest `updated` value per classifier and extension; repository order breaks
ties and missing update values. Legacy metadata uses `lastUpdated`. The POM
resolves independently from the unclassified `pom` entry. When its build
differs from the artifact, the lock row records `pom_snapshot` (the same
`timestamp` and `build_number` fields as `snapshot`), so restore, verification
and export use that POM build. Metadata that lists the artifact but no `pom`
entry leaves the POM at the base `-SNAPSHOT.pom`, as in Maven, and the row
records `pom_base = true`; without that file the artifact has no dependencies.

## Where `export-m2` writes

`raeva export-m2` writes to the first of these that is set:

1. `--m2-path`
2. `-Dmaven.repo.local` given to `raeva`, as `mvn` takes it
3. `local_repository` in the user `config.toml`
4. `<localRepository>` in `~/.m2/settings.xml`, or in the file a `-s`
   on the command line or in `MAVEN_ARGS` names
5. `~/.m2/repository`

The project does not choose the destination. `local_repository` in its
`raeva.toml`, `-Dmaven.repo.local` in its `.mvn/maven.config` and
`<localRepository>` in a settings file that file names with `-s` are ignored
(`PROJECT_LOCAL_REPOSITORY_IGNORED`), so a cloned project cannot make
`export-m2` write elsewhere. `raeva.lock` does not record
`-Dmaven.repo.local`, so passing it leaves the lock current.
`${user.home}` and `${env.NAME}` expand. Any other expression stops the
export. A relative path is resolved from the current directory, so run `mvn`
there too. An empty value means `~/.m2/repository`.

### A repository of its own

For a locked `mvn -o`, export into a local repository that only this build
uses, and keep the plugins in your usual one as a read-only tail, unless
`[plugins] lock = true` exports them too. The
tail's version lists, `mvn install` output included, do not reach a locked
dependency, within the limits [Scope](#scope) describes:

```sh
deps="$(mktemp -d "${TMPDIR:-/tmp}/raeva-deps.XXXXXX")"
raeva export-m2 --m2-path "$deps"
mvn -o "-Dmaven.repo.local=$deps" "-Dmaven.repo.local.tail=$HOME/.m2/repository" package
```

As above, keep it outside the checkout and use it for this checkout alone.

The Maven local repository other builds share is `<localRepository>` from
`settings.xml`, or `~/.m2/repository`, however the destination spells it
(paths are compared after resolving links). Exporting there adds the locked
files and versions and removes nothing, so `mvn install` output and other
projects' version lists stay. `mvn -o` there can then resolve a range to a
version the lock does not name, so it is not a locked build, and
`export-m2` says so once (`EXPORT_SHARED_REPOSITORY`) and points to the
recipe in [Scope](#scope).

## What export refuses

- A coordinate whose file or directory name Windows cannot store: a device
  name such as `con` or `nul.jar`, a trailing dot or space, a reserved
  character, more than 255 UTF-16 units, or an 8.3 short name such as
  `LONGER~1`. Checked on every platform, before writing. Exit 3
  (`LOCKFILE_INVALID`).
- Planned artifacts, checksums, metadata, or repository markers that share a
  file path, or a file path that another artifact needs as a directory.
  This includes optional sources and javadoc jars. Checked before writing,
  including with `--overwrite` and `--dry-run`. Exit 3 (`LOCAL_REPOSITORY`).
- Names that differ only by letter case on a case-insensitive volume, such
  as APFS or NTFS. Exit 3 (`LOCAL_REPOSITORY`).
- On macOS or a case-insensitive volume, names equivalent under Unicode
  normalization, such as repository ids `é` and `e` followed by a
  combining acute accent. A case-insensitive volume is judged by the
  rules of both APFS and NTFS, so a pair one of them keeps apart may be
  refused. Exit 3 (`LOCAL_REPOSITORY`).
- A version range that took one of two versions that compare equal, such
  as `1.0` and `1.0-ga`, when the export lists both, as where ranges took
  each from another repository, and a version a module holds when the
  lists of the repositories its ranges read name two such spellings, a
  losing range's lists too: `mvn -o` takes between them in the order
  of every version the repositories list, which raeva.lock does not
  record. Give the artifact one version in the project, or, where
  raeva.lock was edited by hand, run `raeva sync --update`. Two values of one
  recorded `<release>` or `<latest>` are refused too, and, without `[plugins] lock = true`, the metadata of a locked
  artifact that the build also loads as a plugin or extension without a
  version, when the lock records no `<release>` for it (see [Offline Maven builds](#offline-maven-builds)). Exit 3
  (`LOCKFILE_INVALID`).
- An existing file with different bytes. Exit 1 (`EXPORT`). `--overwrite`
  replaces it. Without it, a plain `-SNAPSHOT` file is replaced in a
  repository of its own, as Maven replaces it on every update. In the shared
  local repository it is replaced only when its `.sha256` names its bytes,
  as an earlier export or a Maven download leaves it. A SNAPSHOT that
  `mvn install` wrote there is refused like a release. A directory at a
  file's path is removed only with `--overwrite`.

Export checks the destination of every artifact and POM, under the lock it
holds on the local repository (`.raeva-export.lock`, which it creates with
the directory), before it writes any file, checksum, marker or metadata,
so such a refusal leaves the repository as it was. Sources and Javadoc
jars are checked with the rest. The paths of the checksum, marker and
metadata files it generates are checked against the planned paths, but not
against what is on disk: a directory in the way of one, such as at a
`.sha256` path, fails the export while it writes, after it may have
written other files. `--dry-run` runs the same checks,
writes nothing, and counts the files it would write and the ones already
there. It reads no remote repository, so it judges the sources and Javadoc
jars the store or a `file:` repository holds and warns
`CLASSIFIER_NOT_STORED` for the others.

An export keeps `.raeva-export-unfinished` in the local repository from
before its first write until after its last. One that fails partway or is
killed leaves it, and `mvn -o` there may then read files of the new lock
with metadata of the old one. The next `export-m2` into that repository
warns, hashes each linked file rather than trust its checksum files, writes
every file, checksum, marker and metadata the current lock names, as every
export does, and removes the file. `--dry-run` only warns.
Coordinates the current lock no longer names are not visited. Export does
not sync what it writes, so after a power loss or an operating system crash
run it again even when the file is not there.

`--link hardlink` or `--link symlink` shares the store's files instead of
copying; `--link copy` replaces such links with copies, and `--link
hardlink` replaces symbolic links with hard links. A hard link that cannot
be made, as across file systems, is a copy. By default Maven 3.10 does not
read a file below its local repository's root that is a symbolic link
(`aether.lrm.enhanced.verifyRealPath`), so a Maven 3.10 lock refuses
`--link symlink` (exit 2). An export of a Maven 3.9 lock that `mvn` 3.10
builds needs copies or hard links too. A directory below the destination,
on the way to a file the export writes, that is itself a link fails the
export (exit 3, `LOCAL_REPOSITORY`), naming it: through a link to another
directory there, one coordinate's files would replace another's.
Export writes the support POMs `raeva.lock` records and the
`<parent>` chain of every exported POM. More than 10,000 stops it
(`RAEVA_EXPORT_M2_MAX_SUPPORT_POMS`).

## Maven Trusted Checksums

`raeva export-checksums` writes `.mvn/checksums/checksums.sha256` in Maven
3.9's Trusted Checksums summary format. A lock row pins its file by
SHA-256, so the file covers every pinned artifact, its POM, parents, and
BOMs, and both the timestamped copy and the `-SNAPSHOT` copy of a
snapshot. The command prints the properties that turn the check on (`--json`:
`maven_properties`):

```text
-Daether.artifactResolver.postProcessor.trustedChecksums=true
-Daether.artifactResolver.postProcessor.trustedChecksums.snapshots=true
-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256
-Daether.trustedChecksumsSource.summaryFile=true
-Daether.trustedChecksumsSource.summaryFile.basedir=<project>/.mvn/checksums
-Daether.trustedChecksumsSource.summaryFile.originAware=false
```

Maven fails a file whose digest differs and accepts a file with no line.
Without `[plugins] lock = true`, plugins and build extensions have no
line, except the core and build extension jars of a module that resolves a
dependency type Maven's core does not define, and
`trustedChecksums.failIfMissing=true` fails on the first plugin or
extension POM. A Maven extension that reads `raeva.lock` instead of this
export is designed, not built ([Maven-side
enforcement](design/maven-enforcement.md)).

A reactor build that stops before `package`, such as `mvn test-compile`,
resolves a sibling module to `target/classes`. Trusted Checksums then fail
with `Is a directory`. Run `package` or a later phase.

## Reactor projects

Run `raeva sync` at the reactor root. Raeva walks the active `<modules>` recursively,
including profile modules, and writes one `raeva.lock` there: a graph per
module and one deduplicated artifact list per platform. Reactor modules are
not downloaded or exported. In a directory that an enclosing `pom.xml` lists
by name in its own `<modules>`, with no `raeva.lock` or `raeva.toml` there,
`raeva sync` without `-C` refuses and names the root;
`raeva -C . sync` locks that module on its own.

A module may sit beside the reactor root, as `<module>../model</module>`
declares one in a build-helper layout, and is locked as Maven builds it,
while `raeva.lock`, `raeva.toml` and `.mvn` stay in the directory raeva runs
in. `raeva.lock` records each module's POM path relative to its own
directory: `pom.xml` for the root, `../model/pom.xml` for that module. Only
leading `..` parts are allowed, and nothing absolute or on another drive.
The path is recorded as it is spelled on disk, so if the lock is used on
more than one system, keep the case of every `<module>` path the same as
its directory's. Such a module must sit below the directory its `..` parts reach, not
somewhere else through a symbolic link. A local `<relativePath>` parent is
still read at most one level above the reactor root. raeva.lock records
system files only inside the directory raeva runs in, so a module beside
the root that depends on a system-scoped file of its own is refused. A
`<file>` activation of such a module is not listed among the lock's host
inputs; a sync still resolves it again and sees a profile it changes.

No command reads a file by a module path from `raeva.lock`. `--frozen`,
`tree`, `why`, `sbom`, `vuln`, `lock verify`, `lock diff`, `export-m2` and
`export-checksums` compare the lock's paths with the modules found on disk,
or only show them, so a `raeva.lock` edited to name a POM elsewhere reads
nothing there.

### Frozen checks

`raeva sync --frozen` checks configuration and the POMs against the lock,
resolves again and compares modules, coordinates, scopes, edges, recorded
active profiles, artifacts and support POMs with the lock, and with
`[plugins] lock = true` the plugin tables. SNAPSHOT update
policies and the time of the last SNAPSHOT check do not matter: frozen
keeps the pinned SNAPSHOT builds, also after a POM edit.

The check answers whether the offline repository built from the lock
makes Maven take exactly the locked files, and it reads nothing that
repository would not hold. So it reads no version listing and no
`RELEASE` or `LATEST` marker. A range is offered what that repository
lists: for each repository the range reads, the versions of its artifact
that the ranges of any module recorded from that repository
(`range_versions`), as its list spelled them, together with the versions
the export lists there for ranges that lost (`evicted_ranges`). A range
that lost also sees its original listing. A version the plugin tables
recorded there for a range of theirs is offered to a module's range, and a
module's to a plugin's, above or below the rest and beside a reactor
module's version, as Maven reads both. `export-m2` writes one list
per repository for the selected platform and JDK. All modules and plugins
in that section share it. Each section replays independently. Export
sections with different version lists into separate directories. A parent range
takes the parent it selected; `RELEASE` and `LATEST` the version their
module marked; a plugin or build extension declared without a version
its locked version. A version published since, and one a repository no
longer lists or marks, cannot move a choice, so a machine that synced
last week and a fresh CI runner read the same files and agree. A recorded
version whose files are gone fails the check, as any pinned file that is
gone does.

After a POM edit a range takes the highest version in it that the lock
records for its artifact in the repositories it reads. That is the
version it took, unless the edit gives it more to read: a module that
now reads a repository from which another module's range took a higher
version, or a new range of an artifact that another range took higher.
`mvn -o` on the exported repository takes the higher version there, so
the check exits 7 (`LOCKFILE_MISMATCH`) and prints, for the module, the
recorded version and the one the lists give. Where that version is one
the lock records for a range of the plugins, the check names the
artifact, the module and what the module recorded beside it; this holds
too where a reactor module answered the range, and where the range took
a version that relocates and now reads a lower one. A range the lock records no
version for, such as one of an artifact no range read or one edited to
leave out every recorded version, exits 7 too and names the use, and
what a resolution offered every listed version would change.

A pinned file that its repository no longer serves, because the
repository removed it or cannot be reached, exits 5 and names the file
and the repository the lock records for it, on a home that holds the
file's jar and on an empty one alike; for a POM it names the pin too. A sync cannot fetch it either,
with `--update` or without.

A warm home and a fresh one agree on what the lock pins and on every
choice it records. They differ in what they ask the repositories again:
a home does not ask again for a file whose pinned bytes it holds, so a
frozen check there passes after a repository republishes a release POM
or removes a jar the lock pins. `raeva lock verify --download` passes
there too, since it fetches only a file the store lacks or holds with
other bytes. A frozen check with an empty `RAEVA_HOME`, as on a fresh
CI runner, asks again for every file and notices: exit 7 for other
bytes, exit 5 for a file that is gone.

An extension realm handles ranges separately. Core and build extensions
use their own sets of pinned versions. For a realm the
lock records the jars alone, so such a range is offered the versions of
its `extensions` lines, from each repository it reads, or every version
listed when it took no jar into the realm. The realm's jars decide, and
the check compares them in full.

The lock also pins, as `lost`, the POMs that nodes which lost mediation
read. A frozen check ignores changes to these POMs when the result is
unchanged. If the collector read a constraint before the node lost and
removing the POM changes the chosen packages, the graph check still
fails. A plain sync refuses for one only where another module or platform
takes that version with other POM bytes: the lock pins one POM for a
version, as a local repository holds one. `export-m2` writes such a POM
only when the store holds it, its parents and the BOMs it imports, since
Maven fails on a POM whose parent or imported BOM is missing. The lock
pins no SNAPSHOT that lost. Every command refuses (exit 3,
`LOCKFILE_INVALID`) a lock that marks `lost` a POM the build takes: one
an artifact row pins, a module's parent, or a BOM a module imports for
its packages' versions. It also refuses a module's `range_versions` lines
for an artifact its packages hold, other than a reactor module, whose
highest version under a repository is neither one of theirs nor one of
the module's support POMs.

A sync reads, as Maven does, every version a range lists up to the one it
takes, and the lock keeps none of those below it unless one decides what
the build takes: a version that relocates, or under Maven 3.10 one whose
dependencies keep Maven from reading a node elsewhere in the graph. Such a
version has its own `range_versions` line, is pinned and compared like
any support POM, the check reads it, and `export-m2` lists it beside the
version the range took. A version the lock pins for another use, as an
exact dependency does, is no version a list named: neither the check nor
the export offers it to a range. A lower
version of a range that is broken, changed or newly relocated upstream
after the lock was written does not fail the check, because the build the
lock describes does not read it. `raeva sync --update` reads the listing
again.

Local POM edits, including comments, descriptions, build plugin versions
(unless `[plugins] lock = true` locks the plugins) and a new profile that is
not active, pass when they resolve to the same pins, although plain sync records new model and POM hashes. Frozen prints a
note naming changed POMs. After such an edit, a host condition only one side
consulted is not compared. Mirror changes pass when they serve the locked
bytes. A release file or support POM whose `repo_url` names another
repository that is still declared also passes while its pin is unchanged,
even when plain sync would rewrite `repo_url`. Frozen does not check that
this repository serves the file; the pin decides which bytes it accepts.
A support POM beside a row that pins no POM for the same file is the
exception: its `repo_url` decides which modules read it offline, so a
change of it is drift.
It hashes system files of every
recorded platform, including those outside the requested platform list.

A change of the reactor's own versions, as `mvn versions:set` makes it,
also passes: frozen compares each module's references to other reactor
modules by module path and ignores their versions. Every other coordinate
is compared as it resolves, so a `${project.version}` that reaches an
external dependency fails when the bump changes its pin. `vuln`, `sbom`
and the exports use the modules at the versions the POMs give now, and a
plain `raeva sync` records them. `tree` and `why` read the lock as
written, so they show the recorded versions until then.

Online frozen resolves and downloads the same platforms as plain sync:
the `--platforms` list, or every recorded platform when no list is given. When a POM edit changes any
model, frozen resolves every recorded platform and compares it,
as an unlisted `--frozen` does, where a plain partial sync would drop the
unlisted ones. A platform the lock lacks is exit 3 (`PLATFORM_MISSING`). So is
a lock without this machine's platform when no list is given, since a
build here needs that section. Each
platform uses its own repository settings and policies. Downloads check
the locked pins. Resolution drift exits 7.

A new upstream SNAPSHOT build never fails `--frozen` or the freshness
checks, with one exception: raeva.lock does not pin the build of a
SNAPSHOT of an artifact Maven's core exports, such as `maven-artifact`,
that a build extension depends on when raeva reads the extension's
handlers. A new build of it can change the extension's dependencies, and
`--frozen` then exits 7. `raeva sync --update` finds a new build, and so does a plain `raeva sync` once the repository's update
policy has expired, measured from the last sync on this machine that
asked the repositories for that platform. The store records that time in
`metadata.db`, per project and platform. An offline sync and a sync of
other `--platforms` leave it unchanged, and a platform never checked here
is due, as on a fresh clone. A non-unique `-SNAPSHOT` file replaced in
place is fetched again only by `--update`,
as Maven keeps the copy it has, or when `metadata.db` no longer holds its
POM. Either way the POM and jar are fetched together, so the lock pins
both from one build. The cached
`maven-metadata.xml` itself is shared by the projects of one `RAEVA_HOME`,
as Maven's local repository shares it, so a sync that is due can take a
copy another project fetched within the update policy. Projects with SNAPSHOT dependencies should run a
scheduled `raeva sync --update` (setup-raeva's `drift.yml`) to see new
builds. A cached, verified release POM is not fetched
again. With no cached copy, a republished release POM can fail its locked
pin during restoration, even without resolution.

`raeva sync --frozen --offline` resolves from the local store, cache and
file repositories and makes the same comparison. A changed model
resolves every recorded platform, as online. A missing cached file
is an error. It does not detect upstream drift. Once the lock is current,
it checks that the store holds every file the checked platforms pin, by
a lookup that reads no bytes, and exits 7 (`LOCKFILE_MISMATCH`) with the number
missing, which an online `raeva sync --frozen` or
`raeva lock verify --download` downloads. `raeva lock verify` hashes them.
A POM that `raeva.lock` records as missing from a remote repository counts
as missing offline only when the metadata cache holds the 404 an online
sync got for it from that repository, in this home or from a seed saved after such a sync; the lock
alone does not prove it. Otherwise the run exits 7 (`LOCKFILE_MISMATCH`)
and says to run `raeva sync --frozen` online once or restore such a seed;
a lock edited by hand does not match the project. A `file:` repository is
read directly. For a SNAPSHOT, the lock's record of its POM as missing
counts, online too, only on the repository that served its file; another
repository is asked for its own POM or SNAPSHOT metadata.
An artifact's recorded origin counts only when the configuration or the
models of its platform declare it; another platform's settings cannot
authorize that artifact. Trust comes from
the model, never from the lock. A `--platforms` run also fetches the
files the lock pins from the repositories the POMs of the platforms it
leaves out declare, since a row can take the POM another platform read;
the pins decide the bytes, and it resolves nothing through them. A file
from a repository only another platform's resolution trusts stops it
([CI](ci.md#lock-every-platform-ci-runs-on)).
A stored file serves a run only through the route that fetched it (the
repository URL, the mirror that stood in for it and the id whose
credentials the request carried), so under other mirror settings an
offline run fails (exit 5), saying the copy came through another mirror or
repository id, until one online run with those settings, as `mvn -o`
refuses a file another repository downloaded.
A home where an online `raeva sync --frozen` passed, or an online
`raeva lock verify --download` resolved without `FROZEN_RESOLUTION_FAILED`,
or that restored a seed saved after one, resolves offline on every platform
the lock records.

A plain `raeva sync` that finds `raeva.lock` current keeps it. It does so
without resolving only where this raeva home holds a record that this
raeva wrote or checked the lock for the platforms of the run. The record
is a row of `metadata.db` that names the project's directory, the lock's
inputs, the raeva binary and the SHA-256 of the lock's bytes: a lock
edited, merged or pulled since has other bytes, and a fresh clone, another
home, another machine and a raeva installed again have no such row.
Without one the sync first resolves the lock as `--frozen` does. A lock
that passes is kept and recorded. One that check finds out of date is
written again from a resolution that keeps every version the lock records,
and the sync lists what changed. Any other failure, such as a pinned file
that a repository now serves with other bytes, ends the sync as it ends
`--frozen`. So a `raeva sync --frozen` right after a `raeva sync` that
exited 0 passes, unless something the record does not cover changed since
it was made, such as the file of a `<file>` profile condition outside the
project ([Verification](verification.md)). A sync that keeps the lock on
its record downloads the files it pins without resolving again, so its
home can lack what the resolution reads beyond them, as
[Locked plugins](#locked-plugins) describes for the plugin check.

### What moves a locked version

`raeva.lock` records the version each version range, `LATEST` and
`RELEASE` took and the build of each SNAPSHOT, and with
`[plugins] lock = true` the version of each plugin and build extension
declared without one. `raeva sync --frozen` and `raeva mvn` move none of
them.

A plain `raeva sync` keeps them all while `raeva sync --frozen` passes,
whatever the repositories list by then, in a home that holds nothing and
from a `file:` repository too. That includes the sync after a POM edit
under which the recorded versions still give the same dependencies and
plugins, such as a comment, a description, or a range widened around the
version it took. `--frozen` passes such an edit with a note that names
the POM, and the plain sync after it writes the new hashes of the POMs to
`raeva.lock` and nothing else.

In these cases a plain `raeva sync` resolves the project anew. Every
range, `LATEST`, `RELEASE` and SNAPSHOT of it is then chosen from what the
repositories list in that run, not only the one beside the change, and so
is each plugin without a version, whose tables are resolved from the
modules' dependencies. Read `git diff raeva.lock` before committing.

- A POM edit that `--frozen` refuses with exit 7: a dependency added,
  removed or changed, another parent or BOM, a range that no longer admits
  the version it took.
- A SNAPSHOT whose update check is due: once a day with the default
  update policy, on every sync from a `file:` repository, and in a home
  that has not checked it yet, such as a fresh clone's or a CI runner's.
- A POM edit synced with `--platforms` for some of the platforms the lock
  records.
- A `raeva.lock` of another schema.

`raeva sync --update` does the same on request. The plugin tables alone
are resolved again, which moves a plugin without a version, when the
goals, `.mvn/extensions.xml`, the Maven release or the JDK they were
resolved for change.

One edit keeps a version where Maven takes a newer one: a module stops
giving a plugin a version while the lock holds that plugin, at that
version, for a module that gives none. `raeva.lock` does not record which
module declared a version, so the recorded one stands for both until
`raeva sync --update`.

### Lockfile schema

`raeva.lock` is schema 12
([`schemas/raeva-lock.json`](../schemas/raeva-lock.json)). Every artifact
row pins its `.pom`, and each platform pins the bytes, origin and SNAPSHOT
build of every other POM from a repository that its modules' dependency
resolution read: each parent and BOM, each version that lost mediation,
and a version a range read below the one it took where it decides what
the build takes. It also pins them for
every SNAPSHOT POM a build extension's
realm read, as described below. Each module writes its packages and
dependency edges one per line, which keeps a large reactor's lock small
and fast to read. A package line gives the scope the module declares it
with and the scope it resolves to, as written when Maven does not know the
scope, and `?` for the empty scope Maven gives a package reached only in
scopes it does not know. It names the file by its extension, which the
artifact rows and `raeva export-m2` use, and also gives the Maven type the
package was declared with when that is not the extension: `jar:tests` and
`test-jar`, or `war` and `executable-war`. `raeva tree`, `raeva why` and
the purls of `raeva sbom` and `raeva vuln` name the type, as
`mvn dependency:list` and the CycloneDX Maven plugin do. An edge line is `from to scope`, then `optional`
for an optional dependency. A module's `optional` line lists the packages
Maven resolves as optional: a dependency the module declares
`<optional>true</optional>`, in its POM or a parent, and one reached only
below such a dependency. For a custom type such as Jenkins’ `executable-war`, raeva reads
artifact handlers from the core extensions in `.mvn/extensions.xml`
and then the module’s build extensions. It inspects the jars, including
their dependencies outside Maven’s core, without running the extensions.

The module’s `extensions` lines pin the jar coordinates and SHA-256.
The optional last column is `core` for a launcher extension or `core+build`
for a jar shared with a build extension. A build-only jar keeps the
original two columns. A classifier follows the version. SNAPSHOT jars
are pinned to a build that `--frozen` and offline sync reuse. A jar whose metadata names
another build for its POM is refused (exit 3). Each SNAPSHOT parent or BOM
the realm's resolution read, which decides its jars, is pinned among the
module's `support_poms` at its build, and `--frozen` and an offline sync
take that build again; the realm's release POMs are not pinned unless
`[plugins] lock` records them. A handler that reads a class two of
those jars hold with different bytes is refused (exit 3), as raeva does
not follow the order Maven loads them in. A type Maven's core defines, such
as `war`, keeps the core's handler where an extension defines it otherwise,
though Maven may take the extension's, unless the module reads the realm
for a type the core does not define; then a dependency of that type is
refused (exit 3), as is one the plugin tables of `[plugins] lock` meet,
which read every realm. The lock records no repository for
those jars, so a plain `raeva sync` that keeps the lock resolves as `--frozen`
does when the store lacks one. A module, and the plugin
tables, record in `metadata_versions` what they took from repository
metadata that the pins alone do not give `mvn -o`: the version of a
`RELEASE`, a `LATEST` or a plugin without a version, that of a build
extension without one whose realm the module read, which another
extension's realm may hold at another version, and a range's pick
among listed versions that compare equal. Their `range_versions` lines,
`group:artifact`, version and origin, sorted, record the versions ranges
and parent ranges took and every repository whose list named them, and
for a module each version below one a range took that decides what the
build takes; the plugin tables record there every range their closures
read, a losing one too. `range_versions` is outside the `graph`
digest: `raeva sync --frozen` resolves again and refuses a lock whose
lines differ, unless only their repositories do: the module is otherwise
the same, its ranges took the same versions, every range of the target
took one version of that artifact, and each repository only the lock
names is one the resolution still searches. `evicted_ranges` lines may
differ the same way where each range offers the same versions and no
range took a version of the artifact. Behind a `*` mirror every
repository a range searches lists its version, and without one only those
that hold it do. The export writes or refuses
these as [Offline Maven builds](#offline-maven-builds) and [What export
refuses](#what-export-refuses) describe. A module's optional
`parent_ranges` tables record only remote parent range selections. Each
table has `model` (the model's locked coordinates, with a SNAPSHOT base
version), `parent` (the declared parent
coordinates, including its version range), and `selected` (the chosen
coordinates before SNAPSHOT file expansion). These selections cover that
model's parent chain in this module's repository context. Local parents
come from the working tree and need no recorded selection. They let SBOMs
rebuild inheritance from pinned POMs without consulting version metadata.
Targets share a section only when these selections also agree.
CRLF line endings, as a Windows
checkout with `core.autocrlf` leaves them, and a leading byte order mark
read the same. Commands that
read the lock refuse another schema, a missing pin, an unknown key, or an
invalid field (exit 3, `LOCKFILE_INVALID`). A plain `raeva sync` writes a
new lock instead and warns `LOCKFILE_REGENERATED`. It keeps the platforms
the old text names in `targets` and `target` entries, from both sides of a
merge conflict, and the pins of each side and of the `raeva.lock` at git
`HEAD`. A release file must still match them, as in any plain sync, and
two of them that pin other bytes for one file stop the sync (exit 7). When
a side, or a text without a conflict, has no platform or a row that does
not read, the sync refuses (exit 3). `raeva sync --update`, or deleting
`raeva.lock`, starts again from the bytes the repositories serve. A lock
of a newer schema is the exception: every command, plain sync included,
asks for the newer raeva that wrote it and leaves the file alone. `[lock] jdks` gives the JDK
sections, as in any plain sync. When git has a readable `raeva.lock` at
`HEAD`, the sync lists its changes against that one; otherwise it lists
the versions that moved against the pins it keeps (at most ten; none
under `--update`), and the warning says which. Commands read a `raeva.lock` that is a
symbolic link through the link, but a sync that must rewrite it refuses
(exit 1): replace the link with a copy of the file it names. Keep other
tools' data out of `raeva.lock`. A row with an empty `checksums` list is invalid
(exit 3, `LOCKFILE_INVALID`) and does not read, so run `raeva sync --update`
to rewrite it.

### Platforms

Each `[[platforms]]` section holds one shared resolution. Its `targets`
list names every platform that resolves to the same artifacts, module graphs,
support POM pins and plugin tables. A target is `linux-x86_64`, or `linux-x86_64@21`
when `[lock] jdks` selects a JDK. Targets with different model inputs can
still share a resolution.

Each target has a separate `[[inputs]]` record with its active `profiles`
and one `[[inputs.poms]]` table per local POM. Each POM table keeps its path
beside its digest, relative to the directory of `raeva.lock` as a module's
path is: any `..` parts first, for a module or local parent beside that
directory, and never a root, a drive, a share or a backslash, which a read
of the lock refuses (exit 3). Module digests cover normalized POM bytes, effective
coordinates, active profile ids, and resolution declarations inherited from
local parents, including the public POM properties those declarations read.
They also cover the context of every reactor BOM a module imports and every
reactor module it depends on, directly or through other reactor modules.
Unread remote models can hide reactor imports, so those records
conservatively cover local public contexts.

In three cases every module record of a target covers the whole reactor, so
any POM change invalidates all of them:

- resolution reads a reactor POM through an external one, as a dependency
  (even one that loses mediation), a parent or an import;
- the project imports a reactor BOM whose import activates other profiles
  than its own build, in the BOM or a local parent;
- resolution takes os-maven-plugin's `os.detection.classifierWithLikes`
  from the project Maven sorts first.

A version range, `RELEASE` or `LATEST` alone does not count: which reactor
modules it can choose depends only on the coordinates of the reactor modules
with its `group:artifact`, which the `graph` digest below covers, and
reading a chosen module's POM counts as above.
Metadata-only changes leave that shared context unchanged; management changes
can require resolving a conflict even if an explicit dependency version wins.
A module's table also has a `graph` digest. It covers the lock's
`config_hash`, the Maven line, the module's record, its path, coordinates
and locked row, the POM pin of each package, the pin of every other
POM its resolution read, which the row lists as `support_poms`, the
property and variable names the graph read, which the row lists as
`ambient_inputs`, the repository ids and the conditions and host values its
target read, the path and version of every reactor module whose
`group:artifact` the module, one of its packages, support POMs, parent
ranges or evicted ranges names, the module's `managed`, `parents` (the
lineage's parents from a repository, nearest first), `evicted_ranges` and
`metadata_versions` lines, and the
packages and edges of
each reactor module it depends on. A reactor module with such a `group:artifact` would have been a
candidate for the graph, so a merge that adds one, or changes its version
or its resolution, under a graph resolved without it is not trusted. A branch that
resolves upstream data again, as `raeva sync --update` does, changes the
`graph` of each module whose graph or support POMs change. Changing the
configuration or the Maven line, or adding or dropping a repository id or a
condition its target read, changes all of them, so a merge with an edit to
such a module conflicts in Git. Adding a module changes only its own rows
and records, those of the module that lists it in `<modules>`, and the
graphs that name its `group:artifact`.

`[maven_release]`, written only with plugin tables, names the Maven
release they were resolved for (`version`) and the SHA-256 of its
`maven-core` and `maven-model-builder` jars (`maven_core_sha256`,
`maven_model_builder_sha256`).

The top-level `maven` names the Maven line the lock was resolved as:
absent for Maven 3.9, and `"3.10"` when `[lock] maven` or the Maven wrapper
selects 3.10. `config_hash` and every `graph` digest cover it, so a plain
sync under another line resolves again and `--frozen` refuses the lock. A
lock whose `graph` digests do not match its rows and records is not
trusted, so a conflict resolved by taking one side of each hunk resolves
again. Git does not always merge two independent changes cleanly: artifact
rows that two branches add next to each other, or a dependency both add,
still conflict.
Local-parent digests cover normalized
bytes and the parent role. The model hash is recomputed from these records;
it is not stored alongside them. Independent edits to different modules can
merge with Git's default merge driver, including adjacent module records.
After the merge, `raeva sync --frozen` checks the combined inputs. Changes
to the shared resolution may still conflict.

`[resolution] ambient_inputs` records each consulted `user-property:NAME`
lookup, including names without a `-D` override. `config_hash` covers their
effective values from the command line, `.mvn/maven.config` and the system
properties of the JVM options; the
recorded names stand for the absence of the rest. A name the model defines
itself is recorded as `user-override:NAME`: its own value ranks above a
JVM option's, so only a `-D` on the command line or in `.mvn/maven.config`
counts for it. An unrelated `-Dci.note`
does not invalidate the lock, and neither does consulting another name
without an override. Adding, changing, or removing a consulted override
does. Each module's row lists the names its graph read, which its `graph`
digest covers. A name most modules of a large reactor read is listed once
for the target instead, and every graph's digest covers it. A lock whose
`[resolution] ambient_inputs` misses a listed name is stale, so a merge
conflict resolved to one side cannot drop a name a graph read without an
override. A sync lists only the names its resolution read and, when it
keeps one of the lock's platforms, the names that platform's graphs list.
A dependency POM gets `-D` values as system properties, below its own
properties, so a name it defines is not read. Lookups through project POMs, dependency POMs,
activations, and settings use the same tracking. The lock records names, never external property values. If an
external value introduces another lookup name, the lock keeps the public
POM expression and context needed to repeat the lookup, without the expanded
name. No separate hashes of value-bearing configuration parts are written
to the lock or cache.

When targets differ, an `[[inputs]]` record's `repo_ids` lists the lines of
`[metadata] repo_ids` that the target's resolution used, and its
`host_inputs` lists the conditions and host values of `[resolution]
ambient_inputs` that the target consulted (`[]` when it consulted none).
A record without them used every line and consulted every entry, so a
single-target lock, or one whose targets agree, lists neither. Every graph
digest of the target covers what it read, listed or not, so a merge or an
edit that changes the ids or conditions without the graphs is not trusted,
and a lock listing a line or entry no target read is refused. A sync of some targets replaces their lists and
keeps the other targets', so an id or a condition only a re-resolved target
used leaves the lock.

Locks built through the library without local input records may instead
supply an opaque `inputs.model_hash`. `raeva sync` always writes the POM
records described above.

Once `raeva.lock` exists, a plain `raeva sync`, `raeva sync --frozen` and
the commands that check freshness use exactly the platforms it records,
crossed with `[lock] jdks` when set, and never add this machine's platform.
A lock written on Linux is checked and rewritten for Linux on a Mac too,
but `raeva sync --frozen` there fails with `PLATFORM_MISSING` unless
`--platforms` names the platforms to check, since a build on the Mac needs
its own section.
This machine's platform is used only when there is no lock yet, or when
`--platforms` names it. The output names the platforms checked. A `--platforms`
sync keeps an unselected platform only when its model hash and configuration
hash still match, its shared pins equal this run's, its `system` files
are unchanged, and it holds plugin tables of the current inputs and recording when
`[plugins] lock = true`. Otherwise it is dropped with `PLATFORM_DROPPED`, which names
the command that restores it. A row this run reads without its POM, where
the kept platform read one, takes that POM with the repositories that
served it, as a sync of every platform pins it, so for a release
coordinate a `--platforms` sync or `--frozen` check gives the lock a sync
of every platform gives. A kept row without a POM beside a POM this run
reads drops the platform, since its repository may serve the POM now,
unless the previous lock pinned that POM as a support POM from the same
repository. A SNAPSHOT whose POM build differs from its jar's can still
drop the other platform.

### Offline Maven builds

With the export and the plugin repository of [Scope](#scope), the offline
run resolves from the reactor root, with or without `-pl <module> -am`. Run
in a module directory (`cd <module> && mvn -o ...`), it is not guaranteed,
because Maven then does not read the reactor root.

`export-m2` writes `_remote.repositories` with the id of every repository
that served a file to a module, and the id of the mirror the current
configuration applies to it (see [Repository ids](#repository-ids)). It
keeps the entries already there, so artifacts that two projects reach
through different repositories resolve for both. A file whose bytes it
replaces, with `--overwrite` or as a SNAPSHOT update, loses its old entries
first, since those repositories did not serve the new bytes.

For each artifact that a version range, a `RELEASE`, a `LATEST` or a
plugin without a version read, `export-m2` writes `maven-metadata-<id>.xml`
listing the versions ranges took from repository `<id>`, with the markers
the others read, and removes
the artifact's other `maven-metadata-*.xml` files, including ones an online
Maven run or `mvn install` left. A plain version reads no list, so it adds
none: Maven resolves it offline from its files, and a list naming it could
give a range on the same artifact a version that the range's repositories
did not list online. A range of one version, `[1.0]` or `[1.0,1.0]`, reads
none in Maven's resolver either, but Maven's legacy resolver, with which
plugins such as maven-remote-resources-plugin 1.5 resolve a project's
dependencies, reads it, so the lock records each repository whose list
names that version and the export lists it there. A repository without
the list, or one that refuses it, adds none; a failure that may pass, such
as HTTP 503, fails the sync (exit 4), as for any range, though Maven
itself goes on without that repository's list. Offline, a list never
fetched adds none, as a list a repository lacks reads the same offline;
`--frozen` compares the result with the lock. That list takes only
whether it names the version, so one repository id whose URLs list other
versions besides it is no split list. `--frozen` reads that list no more
than any other: it holds the repositories the lock records for the
version. Each module and the plugin tables record
in `range_versions` the versions ranges took and each repository whose list
named them: for a range read through several repositories, the highest
version each lists that the graph holds, beside a reactor version too,
with each version below it that decides what the build takes, and for a
parent range, of a module, a dependency or an imported BOM, the version it
selected. A range that lost mediation still contributes versions under
its repository's ids, including higher candidates needed to replay
cached range constraints. The `<release>` and `<latest>` markers ignore
versions listed only for losing ranges and name the greatest remaining
version, unless a `RELEASE`, a `LATEST` or a plugin without a version
read the artifact's: raeva.lock records the marker `mvn -o` reads first
for each (`metadata_versions`): a `RELEASE`'s `<release>`, a `LATEST`'s
version as `<latest>` even where it fell back to `<release>`, and the
version a plugin took as `<release>`. The export writes those markers alone
in every list of the artifact, so `mvn -o` takes the version Maven took
online even where the lock also holds a greater one, and refuses two
values of one marker. `sync --frozen` holds a marker that moved since at
the recorded version, a plugin's too. Only plugin tables record the
version a build plugin without one took, so without
`[plugins] lock = true` the export refuses to write the metadata of an
artifact such a plugin names, unless the lock records a `<release>` for
it from another read, as `mvn -o` would take the greatest locked
version for it (exit 3, `LOCKFILE_INVALID`): set `[plugins] lock = true`
and run `raeva sync`, or give the plugin a version. To find them it reads
the modules' plugin models offline, when a POM of a module's lineage
declares such a plugin; where the home cannot serve that read, it warns
`EXPORT_PLUGINS_UNCHECKED` and exports that platform without the check. In
the shared local repository it removes none and adds the locked versions
to the lists already there (see
[A repository of its own](#a-repository-of-its-own)).

A `SNAPSHOT` is exported as Maven 3.9.11 leaves one: labeled timestamped
files, unlabeled `-SNAPSHOT` copies, and `maven-metadata-<id>.xml`. It
resolves offline with or without the mirror. A build whose version Maven
reads as a release, such as JitPack's `main-0d99b1a098-1` of
`main-SNAPSHOT` (its metadata's timestamp is a commit hash) or
`1.020240101.010101-1` of `1.0SNAPSHOT`, is exported as Maven keeps it:
its labeled files in a directory of that version, no `-SNAPSHOT` copy,
and the metadata under the `SNAPSHOT` directory. Outside the shared local
repository, every other repository id's `maven-metadata-<id>.xml` in its
directory, and `maven-metadata-local.xml`, lists nothing, since `mvn -o`
reads the latest build any of them names, in the export or in a tail. A
`SNAPSHOT` parent or BOM that `raeva.lock` records by its build is exported
the same way. One it pins as its `-SNAPSHOT` file is exported as that file.
Outside the shared local repository, the metadata next to it is replaced by
lists that name no build, so `mvn -o` reads that file and not a build an
earlier run or a tail names.

## Repositories in or beside the project

A `file:` repository inside the directory holding `raeva.lock`, such as
`file://${project.basedir}/repo/`, is recorded as `./repo/`, so the lock
works on any checkout path. One outside it that shares a directory with it,
such as `file://${project.basedir}/../shared/` or `file:../shared/`, is
recorded from that directory, as `../shared/`, so the lock works wherever
the tree holding both moves. The `../` count from the project directory with
links resolved. A repository that shares only the filesystem root, a drive
or a share with the project, such as `/opt/m2`, keeps its URL, and so does
a URL written through a link that leaves it so, such as `/tmp/...` on macOS,
where the project's own path is `/private/tmp/...`. In a
directory name, `%`, `\`, `#`, `?`, whitespace and invisible characters are
percent-encoded, as in a URL, so `my repo` is recorded as `my%20repo`; a
name with `:` keeps the URL.

A relative origin is only a lookup key. It is used when a current
configuration or POM declares a repository that maps to it. A project moved
without the repository beside it fails `--frozen`: a URL that still names
the repository where it was maps to another origin from the new place
(exit 7), and one written relative to the project names a directory there
that is missing (exit 5) or holds other files (exit 7). Two declarations that map to
one origin but name different directories are exit 3
(`REPOSITORY_ORIGIN_ALIAS`).

## `system` dependencies

A `system` dependency is locked only when `<systemPath>`, after
interpolation and links, is a file inside the directory holding
`raeva.lock`. A path outside it is exit 3 (`INVALID_PROJECT_INPUT`). A
missing, blank, or relative `<systemPath>` is exit 3 (`INVALID_POM`), in a
build plugin's dependency too. raeva judges the path for each locked
platform as Maven on that OS does: on Windows a drive or UNC path is absolute
and `/opt/x.jar` is not; elsewhere only a leading `/` is. A path written
to start at the project directory, such as `${project.basedir}/lib/x.jar`,
at a directory Maven aligns to it, such as `${project.build.directory}`,
`${project.reporting.outputDirectory}` (by default
`${project.build.directory}/site`, whatever property has its name) or a
`${reporting.outputDirectory}` property, or at a property whose value
starts that way, is absolute on every platform.
The project's path on the host written out, such as
`/home/me/app/lib/x.jar`, is judged like any other, so a Windows lock
refuses it, as Maven on Windows does. A path absolute
only on another OS than the one raeva runs on names no file inside the
project, so it is exit 3 too. The
lock stores `system_path` (relative, `/` separators) and `system_sha256`.
`raeva sync --frozen` hashes the file again and exits 7 if it changed. The
dependency is included in `raeva tree`, `raeva sbom`, and `raeva vuln`.
`export-m2` skips it (`EXPORT_SYSTEM_SCOPED_SKIPPED`).

## Sources and Javadoc

`export-m2 --with-sources` and `--with-javadocs` fetch classifier jars only
from an origin the configuration names for that platform, or a local POM
declares there at a URL raeva works out without reading a fetched parent.
Any other origin warns `UNTRUSTED_CLASSIFIER_ORIGIN`. The jars are not
pinned. Each is checked against the repository checksum, and skipped with
`CLASSIFIER_CHECKSUM_MISSING` when there is none. A jar an earlier export
downloaded is reused while its stored file is intact, so `--offline`
exports it again; any other is skipped with `CLASSIFIER_NOT_STORED`.

## Reactor restrictions

- No subset sync with `-pl` or `-am`.
- `pom.xml` models only. No polyglot models, and no extensions that change
  the model.
- Build plugins are locked only with `[plugins] lock = true`, and what they
  download while they run only with `[plugins] record`.
- `settings.xml` profile properties apply to the project's own models and
  their parents, not to dependency POMs.
- Only the root `raeva.toml` applies.
- No Maven build order.
