# Raeva

> This branch is the 0.7.0 release candidate, 0.7.0-rc.1. Install it with
> `curl -fsSL https://raeva.io/install.sh | RAEVA_VERSION=0.7.0-rc.1 sh`
> (Windows: see [Quick start](#quick-start)), and in setup-raeva pin
> `version: 0.7.0-rc.1`. For the released version, read the
> [0.6.1 README](https://github.com/raeva-io/raeva/blob/v0.6.1/README.md).

Lock your Maven dependencies and build plugins with `raeva sync --build test`, then run the tests offline with `raeva mvn test`.

`raeva.lock` pins every dependency, parent POM and imported BOM, and with
`--build` the build's plugins and Surefire's test provider, by SHA-256.
`raeva mvn` checks the lock and runs your project's own Maven offline on
the files it pins, and stops before Maven starts when the lock is out of
date. On a development build of 0.7, 21 of 30 real projects built offline
from the lock with the network blocked
([the sample, and why nine did not](docs/sample.md)).
A [script](docs/assets/offline-demo.sh) shows this on the KTH
[maven-hermeto-demo](https://github.com/algomaster99/maven-hermeto-demo)
project, with its [recording](docs/assets/offline-demo.cast) (32 s; play
it with `asciinema play`).

What raeva does not do:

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

## Quick start

Install the candidate on Linux and macOS (Homebrew still installs 0.6.1):

```bash
curl -fsSL https://raeva.io/install.sh | RAEVA_VERSION=0.7.0-rc.1 sh
```

On Windows, run `powershell -ExecutionPolicy ByPass -c "irm https://github.com/raeva-io/raeva/releases/download/v0.7.0-rc.1/raeva-installer.ps1 | iex"`.
[Installation](docs/installation.md) has the release archives and their checksums.

At the project root, or the root of a multi-module reactor, with the Maven
you build with as `./mvnw` or as `mvn` on `PATH`. On the demo project:

```console
$ raeva sync --build test
mvn runs Maven 3.9.12, so [lock] maven in raeva.toml becomes "3.9.12"
Resolving dependencies...
Downloading artifacts...
Resolving plugins...
Resolved 9 dependencies for linux-x86_64 in 21.9s and wrote raeva.lock
Commit raeva.toml and raeva.lock. CI checks them with 'raeva mvn test'.
raeva.lock pins 683 files, 673 of them plugin files; 2334 repository requests made by raeva
$ raeva mvn test
Running mvn (Maven 3.9.12) offline on a local repository of the files raeva.lock pins
...
[INFO] BUILD SUCCESS
...
raeva.lock pins 683 files, 673 of them plugin files; 0 repository requests made by raeva
```

The first `raeva sync --build` asks the repository for much more than
`mvn` does, because it locks what every lifecycle phase binds, not only
what `test` runs, and asks for the checksum files beside each file. Later
runs, and CI jobs that restore a
[seed](docs/ci.md#seed-the-store-and-the-maven-repository), ask for
nothing. Name the phases you run in `raeva sync --build <phases>`.

Commit `raeva.toml` and `raeva.lock`. In CI, `raeva mvn -B test` is the
whole build step ([Build offline from the lock](docs/ci.md#build-offline-from-the-lock)),
and a Maven Wrapper gives it the Maven release the lock records. On GitHub
Actions, [setup-raeva](https://github.com/raeva-io/setup-raeva) installs a
pinned raeva. A build that checks license headers, such as Apache RAT,
needs one in `raeva.toml` too.

To check the lock without changing how CI builds, run `raeva sync --frozen`
beside your Maven build ([CI](docs/ci.md)). Plugins that download files
while they run need a recorded build ([Offline builds](docs/offline-builds.md#locked-plugins)).

## Speed

`raeva` is one native binary with no JVM. A cold `raeva sync` reads
dependency POMs ahead of its walk: on spring-petclinic, at 80 ms per
request, it takes 5.4 s where the previous build took 11.5 s.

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

Raeva Cloud, a hosted private Maven registry, is in private beta at
[raeva.io](https://raeva.io); [CI](docs/ci.md#read-from-a-raeva-cloud-registry)
shows how to read from it, and how `raeva lock push`, a preview, sends what
the lock resolved to its [inventory](docs/ci.md#send-the-inventory-to-raeva-cloud).

## License

MIT OR Apache-2.0
