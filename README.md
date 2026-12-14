# Raeva

Raeva is a lockfile tool for Maven: one native binary that writes
`raeva.lock` beside your `pom.xml` and can run your Maven build offline
from it.

Run **`raeva try`** beside your top-level `pom.xml` for a first look.
See how many dependencies are transitive, where modules use different
versions, and which SNAPSHOTs can change. Raeva uses your repositories
and local cache. It leaves the project files alone and skips build plugins.
To test offline coverage, use the build commands below.

**Already using 0.7.0?** [Upgrade the lock and CI together](docs/ci.md#upgrade-from-070).
You can still compare a pull request with its 0.7.0 base.

Maven keeps no lockfile: nothing records which jars a build resolved. A
version range or a SNAPSHOT can give the same `pom.xml` other jars
tomorrow, and one edited version can move transitive dependencies nobody
looked at. `raeva.lock` pins every dependency, parent POM and imported BOM
by SHA-256, and with `--build` the build's plugins too. `raeva mvn test`
checks the lock, then runs your project's own Maven offline on exactly
those files. When a POM edit, or another `-D` or `-P`, would change what
the lock records, it stops before Maven starts and says why.

![Terminal recording on jackson-databind 2.21.9: raeva sync --build test writes raeva.lock; with the network cut off, raeva mvn test runs 3962 tests to BUILD SUCCESS with 0 repository requests; back online, after one version change in pom.xml, raeva mvn test stops before Maven starts, lists the five jars that change, and exits 7](docs/assets/demo.gif)

The recording cuts pauses over 2 s to 2 s; the times raeva and Maven
print are the real ones. [demo.cast](docs/assets/demo.cast) replays it
with `asciinema play`.

```bash
curl -fsSL https://raeva.io/install.sh | sh     # or: brew install raeva-io/tap/raeva
cd your-project
raeva sync --build test     # lock the dependencies and the plugins
raeva mvn test              # check the lock, run the tests offline
```

The script installs `raeva` in `~/.local/bin`. If that directory was not
on your `PATH`, open a new terminal, or run `source $HOME/.local/bin/env`,
before running `raeva`. Windows and other installs are in
[Quick start](#quick-start).

`raeva sync --build` and `raeva mvn` need Maven 3.9 (3.9.1 or later) or
3.10, as `./mvnw` or as `mvn` on `PATH`. Ubuntu 24.04's `maven` package is
3.8.7: `mvn wrapper:wrapper -Dmaven=3.9.16` writes a Maven Wrapper that
runs Maven 3.9.16 into the project ([Maven](docs/installation.md#maven)).
If the build runs Apache RAT, it checks `raeva.toml` too: add the
project's license header to the top of `raeva.toml` as `#` comments, or
exclude `raeva.toml` in the RAT configuration.

Checked against `mvn dependency:list` on 48 open-source projects, about
1,300 modules: 46 lock with no configuration, and every module compared
has the same dependency set ([how](docs/verification.md)).

[Is raeva for my project?](docs/project-fit.md) ·
[Compared with maven-lockfile, Trusted Checksums and Gradle](docs/comparison.md) ·
[Commands](docs/commands.md)

## Quick start

Install on Linux and macOS:

```bash
curl -fsSL https://raeva.io/install.sh | sh
```

or with Homebrew:

```bash
brew install raeva-io/tap/raeva
```

On Windows, run `powershell -ExecutionPolicy ByPass -c "irm https://raeva.io/install.ps1 | iex"`.
[Installation](docs/installation.md) has the release archives and their checksums.

Run these commands at the project or reactor root. Use your usual
`./mvnw` or put `mvn` on `PATH`. This output comes from jackson-databind
2.21.9 with its Maven Wrapper.

```console
$ raeva sync --build test
Resolved 38 dependencies for linux-x86_64 in 15.6s and wrote raeva.lock
Commit raeva.toml and raeva.lock. CI checks them with 'raeva mvn test'.
raeva.lock pins 1134 files, 1063 of them plugin files; 3323 repository requests made by raeva
$ raeva mvn test
Running ./mvnw (Maven 3.9.11) offline on a local repository of the files raeva.lock pins
...
[INFO] Tests run: 3962, Failures: 0, Errors: 0, Skipped: 0
...
[INFO] BUILD SUCCESS
...
raeva.lock pins 1134 files, 1063 of them plugin files; 0 repository requests made by raeva
```

The first `raeva sync --build` makes more requests than `mvn test`.
It locks plugins for every lifecycle phase and asks for each file's
checksums. With an unchanged lock and all pinned files available, later
builds can run without repository requests. CI jobs can restore a
[seed](docs/ci.md#seed-the-store-and-the-maven-repository) to reuse those
files. Name the phases you run in `raeva sync --build <phases>`.

Commit `raeva.toml` and `raeva.lock`. If two branches conflict in the lock,
[merge the POMs first and run `raeva sync`](docs/ci.md#merge-the-lock).

In CI, `raeva mvn -B test` is the
whole build step ([Build offline from the lock](docs/ci.md#build-offline-from-the-lock)),
and a Maven Wrapper gives it the Maven release the lock records. On GitHub
Actions, [setup-raeva](https://github.com/raeva-io/setup-raeva) installs a
pinned raeva.

A `-D` or `-P` the build always needs goes in `.mvn/maven.config`, which
Maven and raeva both read, so `raeva sync` locks with it and teammates and
CI get it without typing it ([Maven options](docs/configuration.md#maven-options)).

A plain `raeva sync` keeps locked versions through POM edits that leave
the dependency graph and plugins unchanged. A dependency change or a
SNAPSHOT update check can trigger a fresh resolution of ranges, `LATEST`,
`RELEASE` and plugins without versions. Use `raeva sync --update` to refresh
them now or `raeva sync --frozen` to keep them fixed.
See [What moves a locked version](docs/offline-builds.md#what-moves-a-locked-version).

To check the lock without changing how CI builds, run `raeva sync --frozen`
beside your Maven build ([CI](docs/ci.md)). Plugins that download files
while they run need a recorded build ([Offline builds](docs/offline-builds.md#locked-plugins)).

A [script](docs/assets/offline-demo.sh) shows the same steps on the KTH
[maven-hermeto-demo](https://github.com/algomaster99/maven-hermeto-demo)
project, with its [recording](docs/assets/offline-demo.cast) (32 s; play
it with `asciinema play`).

## What raeva does not do

- It follows Maven 3.9 and 3.10 only. `raeva sync --build` locks the build
  of Maven 3.9.1 and later 3.9 releases and of 3.10, and refuses 3.9.0,
  3.8 and Maven 4 (exit 3). `raeva mvn` refuses any Maven release but the
  one the lock records (exit 7).
- Plain `mvn` does not read `raeva.lock`. Only `raeva mvn` and
  `raeva sync --frozen` check it.
- A lock covers the OS and CPU it was made on, unless you lock more with
  `--platforms linux-x86_64,macos-aarch64`.
- It locks what Maven repositories serve. npm packages, a `pip install`
  and tests that fetch URLs still need the network
  ([Is raeva for my project?](docs/project-fit.md)).
- It reads Maven builds only, not Gradle ones.
- The first `raeva sync` trusts what the repositories serve. It checks
  each file against the repository's own checksum file and pins what it
  got, so altered bytes served with a matching checksum file go into the
  lock; later runs check the files against those pins.

On 0.7.0-rc.1, the release candidate of 0.7.0, 22 of 30 real projects
built offline from the lock with the network blocked
([the sample, and why eight did not](docs/sample.md)).

## Speed

`raeva` is one native binary with no JVM. A cold `raeva sync` reads
dependency POMs ahead of its walk: on spring-petclinic, at 80 ms per
request, it takes 5.4 s where the same build without reading ahead took
11.5 s.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench-warm-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/bench-warm-light.svg">
    <img alt="Bar chart of warm resolve times in seconds, raeva against Maven 3.9.12, for six projects from 1 to 31 modules" src="docs/assets/bench-warm-light.svg">
  </picture>
</p>

<p align="center">
  <i>Resolving with a warm cache, no lock: <code>raeva sync</code> against Maven 3.9.12 <code>dependency:tree</code> on six open-source projects. Medians of nine alternating runs on one Linux host.</i>
</p>

## Commands

[Commands](docs/commands.md) lists every command, the options every
command takes, and the exit codes; `raeva <command> --help` describes each
option.

## Documentation

- [Installation](docs/installation.md), [Is raeva for my project?](docs/project-fit.md),
  [Raeva and other ways to lock a Java build](docs/comparison.md)
- [Commands, options and exit codes](docs/commands.md), [Checking the lock in CI](docs/ci.md),
  [Offline builds and the Maven reactor](docs/offline-builds.md)
- [Configuration](docs/configuration.md), [Authentication](docs/authentication.md),
  [Vulnerability scans and SBOMs](docs/vulnerabilities-and-sboms.md),
  [JSON output, error codes, and warnings](docs/json-output.md)
- [Verified against real projects](docs/verification.md): agreement with
  Maven on 48 open-source projects
- [Offline builds on a sample of 30 projects](docs/sample.md)
- [Changelog](CHANGELOG.md)

Raeva Cloud, a hosted private Maven registry, is open by invitation at
[raeva.io](https://raeva.io); [CI](docs/ci.md#read-from-a-raeva-cloud-registry)
shows how to read from it, and how `raeva lock push`, a preview, sends what
the lock resolved to its [inventory](docs/ci.md#send-the-inventory-to-raeva-cloud).

## License

MIT OR Apache-2.0
