# Raeva and other ways to lock a Java build

Several tools pin what a Java build downloads. They differ in what they
pin, when they check it, and whether a plain build enforces it. This page
compares raeva with Maven's own offline mode and with four of them, from
each one's own documentation as of December 2026. An empty cell is a
question that documentation does not answer.

| | What it pins | What it checks | Offline build | How it runs | Plain build enforces it |
| --- | --- | --- | --- | --- | --- |
| raeva | Dependencies, parents and imported BOMs by SHA-256; with `--build`, plugins, their dependencies, extensions and Surefire's test provider; with `--record`, what plugins download while they run | Resolves again and fails when the graph or a file's SHA-256 differs from `raeva.lock` | `raeva mvn` runs Maven with `-o` on a new local repository of the pinned files | A separate native binary; nothing in the POM | No: only `raeva mvn` and `raeva sync --frozen` check it |
| [Maven's offline mode](https://maven.apache.org/plugins/maven-dependency-plugin/go-offline-mojo.html) | Nothing: `dependency:go-offline` resolves the project's dependencies, plugins and reports and their dependencies into the local repository | | `mvn -o` builds from that local repository; the KTH [demo](https://github.com/algomaster99/maven-hermeto-demo) shows `mvn -o test` failing on Surefire's JUnit Platform provider, which is not in the POM's dependency graph | Built into Maven, with maven-dependency-plugin | There is no lock |
| [maven-lockfile](https://github.com/chains-project/maven-lockfile) | One `lockfile.json` per module: the dependency tree with transitive dependencies, and by default plugins, extensions, parent POMs and BOMs, SHA-256 by default; the experimental `hermetic` option adds artifacts resolved during the build, such as Surefire's provider | `validate` fails when what `generate` recorded changed, such as a dependency's version or checksum | With [Hermeto](https://github.com/hermetoproject/hermeto) (its Maven support is marked experimental) prefetching what the lockfile captured, checksums verified, then `mvn -o`, as the KTH [demo](https://github.com/algomaster99/maven-hermeto-demo) shows | A Maven plugin you run by its coordinates, a GitHub Action, and a core extension for `hermetic` | Its README runs `validate` as a goal of its own or in its GitHub Action |
| [dependency-lock-maven-plugin](https://github.com/vandmo/dependency-lock-maven-plugin) | Dependencies with transitive ones; with `lockBuild`, parents, plugins and extensions | `check` fails the build when the dependencies differ from the lock file; integrity checking is on by default | | A Maven plugin: `lock` from the command line, `check` from the POM | Yes, with `check` bound to a phase, as its README binds it to `validate` |
| [Trusted Checksums](https://maven.apache.org/resolver/expected-checksums.html) (Maven Resolver) | Checksums of the artifacts Resolver resolves; Maven still chooses the versions | Every resolved artifact against its trusted checksum (SHA-512 in the page's recipe); `failIfMissing` makes a missing checksum fail, and the page states no default | | Resolver properties and `--strict-checksums` in `.mvn/maven.config`, Maven 3.9 | Yes, once the properties are in `.mvn/maven.config` |
| [Gradle locking](https://docs.gradle.org/current/userguide/dependency_locking.html) and [verification](https://docs.gradle.org/current/userguide/securing_dependencies.html) | Resolved versions per configuration in `gradle.lockfile`; the build script classpath when you lock it too | Checksums (MD5, SHA-1, SHA-256 or SHA-512; the docs call only SHA-256 and SHA-512 secure) and optionally PGP signatures of artifacts, POM and other metadata files, and plugins; not artifacts the build itself produces | `--offline` builds from Gradle's dependency cache and fails when a module is missing | Built into Gradle | Locking once you activate it in the build script; verification once `gradle/verification-metadata.xml` exists |

## What each one does well

**Maven's offline mode** needs nothing beyond Maven:
`dependency:go-offline` fills the local repository ahead of time and
`mvn -o` builds without the network. The KTH demo shows where it stops:
Surefire picks its test provider at test time, an artifact with no edge
in the POM's dependency graph, so `go-offline` never fetches it and
`mvn -o test` fails.

**maven-lockfile** is a Maven plugin from Maven Central, so there is
nothing to install beside Maven. It writes one readable `lockfile.json` per
module. Its `freeze` goal writes `pom.lockfile.xml`, a POM with the locked
versions, to rebuild past releases, as its
[paper](https://arxiv.org/abs/2510.00730) describes. Its GitHub Action
checks the lockfile on each pull request and, when a POM changes, commits
the updated lockfile to it. Its README says this works for pull requests
from the same repository, Renovate's included, and that a pull request
from a fork needs a personal access token. Its README links the KTH
demo that raeva's own [offline demo](assets/offline-demo.sh) runs on: it
shows that `mvn dependency:go-offline` misses Surefire's JUnit provider,
and that maven-lockfile with Hermeto builds the project offline.

**dependency-lock-maven-plugin** runs from the POM. Its README binds
`check` to `validate`, so a normal `mvn` build runs the check. Its lock
file can be in POM format (JSON is the default), which Dependabot security
alerts read for transitive dependencies. Its README says Dependabot
version updates do not work with it, because each single update pull
request fails the check.

**Trusted Checksums** ship with Maven 3.9 and need no other tool. The
checksums come from a file you commit, not from the repository that serves
the artifact, so a replaced file in a repository or in the local
repository fails the build. `raeva export-checksums` writes that file
from `raeva.lock` ([Maven Trusted Checksums](offline-builds.md#maven-trusted-checksums)).

**Gradle** has both halves built in: a lock of versions and a verification
of bytes and signatures, checked by every build once locking is activated
and the verification file exists. It is for Gradle builds only.

## Where raeva differs

- One `raeva.lock` at the reactor root, with the graph and the SHA-256 of
  every dependency, parent and BOM file, and of plugin files only with
  `raeva sync --build`, which `raeva lock diff` and
  `raeva lock diff --check` compare in a pull request
  ([Check a pull request](ci.md#check-a-pull-request)).
- raeva builds the offline repository itself: `raeva mvn test` checks the
  lock and runs your Maven with `-o` on a local repository of the pinned
  files.
- It is a separate binary, and plain `mvn` does not read its lock. A
  Maven extension that would make plain `mvn` enforce it is
  [designed, not built](design/maven-enforcement.md).
- It follows Maven 3.9 and 3.10 only: `raeva sync --build` locks the
  build of Maven 3.9.1 and later 3.9 releases and of 3.10, and refuses
  3.9.0, 3.8 and Maven 4. It does
  not read Polyglot POMs or extensions that change the Maven model
  ([Is raeva for my project?](project-fit.md)).
