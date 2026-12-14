# Verified against real projects

Raeva is checked against 48 open-source Maven projects (about 1,300 modules,
including dubbo, netty, quarkus, spring-ai, tika, and langchain4j). It locks
46 of them with no configuration. apache/struts needs a repository that only
a transitive POM declares (see below). flyway reads GitHub Packages, which
asks for credentials, and Maven fails it too without them. Each module's
locked set is compared with `mvn dependency:list` from Maven 3.10.0, except
in OpenFeign/feign, apache/zookeeper and iluwatar/java-design-patterns,
where that Maven run fails at this commit. Every compared module matches. Offline builds are checked by deleting
the locked artifacts from `~/.m2`, running `raeva export-m2`, and building with
`mvn -o`.

Known differences:

- Raeva does not trust repositories that only a transitive POM declares
  (apache/struts needs one). The error lists the repositories Maven would search
  and the `raeva.toml` entries that admit them.
- Maven 3.10 collects dependencies breadth-first (Maven Resolver 2),
  validates the project being built more strictly, and reads POMs from a
  repository under narrower rules (interpolation, profile activation, the
  `fatjar` type). Raeva has a Maven 3.10 mode that does the same, checked
  with constructed graphs against Maven 3.10.0 and 3.9.12
  (`test-fixtures/maven-modes`), and applies when `[lock] maven` or the
  Maven wrapper selects 3.10. The tested projects resolve the same either
  way, but a constructed graph with evictions and relocations can differ. Maven 3.10 with
  `-Daether.dependencyCollector.impl=df` collects depth-first as 3.9 does,
  though a range whose versions relocate can still resolve otherwise.
- When a version range and a request for an exact version reach the
  same dependency through different paths, Maven 3.10.2 can select
  different versions on repeated runs. Its parallel collector can read
  the requests in either order. Raeva processes them in a fixed order.
  To diagnose a difference, compare several clean Maven runs with one
  using `-Daether.dependencyCollector.bf.threads=1`. A single thread
  makes the comparison repeatable on the graphs tested here. It does
  not guarantee Maven will choose the same order as Raeva.
- On Maven 3.10.0 and 3.10.2, the breadth-first collector can report a
  conflict even when two ranges overlap. We saw this with a direct
  dependency on `[1,2]`, two paths requesting `1` and `[2,3]`, and
  versions `1`, `2` and `3` in repository metadata. Raeva and Maven's
  depth-first collector selected `2`. Maven also accepted `2` offline
  when the export listed only the locked version. To check a suspected
  difference, compare the original repository listing with the export
  and repeat the online build with `-Daether.dependencyCollector.impl=df`.
- Seven of the 80 graphs in `test-fixtures/maven-modes` resolve
  differently on Maven 3.10.2 and 3.10.3. The fixtures check each release
  separately. For example, a later version can win a conflict after
  3.10.2 has skipped its children. 3.10.3 visits those children. With
  `-Daether.dependencyCollector.impl=df`, two cycle cases change instead.
  In one, 3.10.2 keeps two versions of a transitive dependency and 3.10.3
  selects just one.
- Raeva carries lifecycle bindings and super POM data for 3.9.16 and
  3.10.2. For other releases it reads them from Maven's jars. It follows
  the release-specific changes in
  [Configuration](configuration.md#maven-line-and-release), checked
  against Maven 3.9.0 to 3.10.3 with `test-fixtures/maven-releases`. It
  refuses what a release reads in a way it does not follow, listed there
  too. Other patch releases still differ where Maven fails and raeva does
  not: `#` comments in `.mvn/maven.config` before 3.9.3, a `<jdk>` range
  Maven cannot parse before 3.9.8, and in Maven 3.10.0, or 3.10.1 and
  later, some `LATEST` and `RELEASE` dependencies in a repository that
  serves only snapshots, which raeva resolves as Maven 3.9 does. Before
  3.9.10 a project version with an undefined `${...}` builds, which raeva
  refuses. Maven 3.9.0 alone orders some versions and reads some `-D`
  values otherwise than 3.9.1 and later: raeva locks its dependencies as
  3.9.1 resolves them, and refuses to lock its build.
- Rare inputs where an older patch release reads otherwise than raeva:
  - Before 3.9.7 a `-Dos.name`, `-Dos.arch` or `-Dos.version` reaches the
    `<os>` conditions of dependency POMs in raeva, but not in Maven, which
    reads the JVM's own values there too.
  - Before 3.9.7 a `-Dpath.separator` decides the `dos` family of an `<os>`
    condition in raeva, but not in Maven.
  - Before 3.9.7 a `-Dos.name` on Windows skips the check that the
    Windows edition is one raeva knows, though Maven reads the JVM's name.
  - From 3.10.1, `-Dmaven.model.dependencyInterpolation.full` set to
    different values in `.mvn/maven.config` and `.mvn/jvm.config` counts as
    `true` in raeva when either says `true`; Maven reads one of the two.
  - Before 3.9.2, which expands no `-D`, a `-D` whose `${...}` reads a
    property `.mvn/jvm.config` sets is refused (exit 3) also where a later
    `-D` of the same name overrides it, though Maven builds.
- Where several repository ids name one URL, the export marks a file with
  every one of them, where Maven marks it only with the id that read it
  ([Repository ids](offline-builds.md#repository-ids)).
- Raeva locks every build plugin a module declares, also one with no
  execution, which Maven reads only for a goal that names it or a goal's
  prefix lookup, so a lock can pin and download more plugins than a given
  build reads. A Maven 3.9 refusal over two readings of a POM says when
  one of the readers is such a plugin.
- The 3.10 mode looks for `${project.rootDirectory}` no higher than the
  reactor root ([Configuration](configuration.md#maven-line-and-release)).
- A version that starts with text, such as `alpha`, `final` or `foo`, equals
  `0` in Maven 3.9 and in raeva's 3.9 mode, and sorts below `0` in Maven
  3.10 (Resolver 2.0.24) and raeva's 3.10 mode. That order is not
  transitive: `alpha` and `beta` both equal `0` but not each other. Raeva
  lists a range's equal spellings in the order of Maven 3.9's hash map, but
  sorts them with another algorithm, so a 3.9 pick among such versions can
  differ. So can the version of a plugin the POMs do not pin, taken from
  its metadata: with `beta`, `0` and `alpha` listed in that order and no
  `<release>` or `<latest>`, Maven 3.9 tries `beta` first and raeva
  `alpha`.
- When a path that excludes a dependency and another path that declares it
  meet, and the dependency's own subtree has a range or relocation that
  constrains one of its ancestors, Maven 3.9's result depends on how its
  conflict resolver orders that cycle. Raeva can differ there, as Maven 3.10
  does.
- When the highest version a range admits has two equal spellings, such as
  `1.0` and `1.0-ga` or `1.0` and `1.0.0`, Maven 3.10.0 takes the spelling
  whose POM it reads last. Two builds, or two modules of one build, can
  take different spellings, with `-T 1` too. Maven 3.9.12, and Maven 3.10
  with `-Daether.dependencyCollector.impl=df`, always take the same one.
  Raeva's 3.10 mode always takes the spelling that comes last in the order
  of Maven 3.9's hash map of the listed versions. In most of the cases
  checked, Maven 3.10 took that spelling in most runs. Publish or depend
  on one spelling to make the build repeatable.
- os-maven-plugin reads `os.detection.classifierWithLikes` from the project
  Maven sorts first, and raeva finds that project as Maven's sorter does
  from dependency and parent links. It does not follow the links Maven adds
  for build plugins and extensions built in the reactor, or pick among
  several reactor versions of one module that a version range links to, so
  it can take another project's list in such a reactor.
- Maven 3.9 keeps one POM reading per artifact and type for a whole
  build, whatever repositories a module asks, losing versions' and
  SNAPSHOT builds' included, so which module reads it first decides what
  the others get, and that changes with the module order, `-T` and `-pl`.
  Raeva's 3.9 mode refuses (exit 5), naming the coordinate and two
  modules, when one module reads a POM with dependencies, managed
  dependencies, a relocation or repositories and another reads other bytes
  or no POM. This holds for a version that lost mediation and for one a
  range read below the version it took, which a sync reads though
  raeva.lock does not pin it; two POMs that give Maven none of
  these pass whatever their bytes. A version the build takes needs the
  same POM bytes in every module in either mode, as raeva.lock pins one.
  Declare the repository that serves the POM for every module that uses
  it, or, where one module finds no POM, resolve as Maven 3.10. Plugin
  locking compares the plugins' reads too, as below.
- Maven 3.9.12 and 3.10.0 read a parent or an imported BOM once for the
  whole build, and the first module to read it decides the bytes every
  other module gets, also one whose repositories serve other bytes or do
  not include the one that served it. The project builds read first, in
  the reactor order, then the dependency graphs, in the order Maven sorts
  the modules. Raeva locks the same copy for every module, with the
  repository that served it. A build with `-T` or `-pl` can read the other
  copy first.
- Maven 3.10 reads each module's POM of an artifact from that module's
  repositories. Raeva's 3.10 mode locks a module that finds no POM beside
  one that finds a POM, also one with dependencies, and the export labels
  the POM with the repositories that served it, so `mvn -o` reads it only
  for the modules that read it online. When two modules read different
  bytes for one POM, as a dependency or a version that loses mediation,
  raeva refuses in either mode (exit 5), naming the coordinate and the
  modules, though Maven 3.10.0 builds such a project: raeva.lock pins one file for each POM path, as a local
  repository holds one. Declare the repository that serves the POM for
  every module that uses it. One exception ends in exit 3
  (`LOCKFILE_INVALID`) without naming the modules: a SNAPSHOT support POM
  beside a row that finds no POM for it, which raeva refuses in either
  mode. With plugin locking, a version whose POM the modules read for one
  file and a plugin another, or a POM for one file and none for another,
  such as a plugin's jar beside a `type=pom` dependency, is refused
  in either mode (exit 5), naming both readers: a local repository holds
  one POM per version. A locked plugin that reads a module's file from a
  repository without its POM is locked in the 3.10 mode, as for modules.
- Maven 3.9.12 keeps a reading without a POM for the whole build, a
  losing version's and a range candidate's too, and a later reader of
  another file of a version takes the POM the first reader put in the
  local repository. Maven 3.9.12 hands each later reader the first one's
  reading, in either direction, so the build order decides what each
  gets. With plugin locking, the 3.9 mode refuses (exit 5), naming the
  coordinate and the readers:
  - any file a module, a plugin, a build extension, a plugin with
    `<extensions>true</extensions>`, a processor path or a test provider
    reads without a POM, as a winner, a losing version, a range's
    candidate or a relocation's target. A core extension's is not, as it
    resolves in a session of its own;
  - a version the modules read one way and a plugin set another, or two
    sets two ways, with and without a POM, an empty one too, or with
    other bytes, for any two files of it, as a row or as a parent, a BOM
    or a losing version's POM. A core extension's POM is compared by its
    bytes, as the local repository is shared;
  - a build extension or a plugin with `<extensions>true</extensions>`
    that reads a reactor module's coordinate from a repository, which the
    modules after it take over the module's `pom.xml`;
  - a plugin that reaches a reactor module through an artifact from a
    repository, rather than as a dependency the project declares for the
    plugin, as Maven 3.9.12 may build that module after the plugin runs.

  Some of these Maven 3.9.12 builds the same in any order, such as a
  module's read without a POM that no plugin reads, or a build extension
  at a reactor module's coordinate that no module depends on: the refusal
  is conservative there. Declare a repository that serves the POM, or
  resolve as Maven 3.10, which reads each module's and plugin's POMs
  apart.
- Raeva reads a local `<relativePath>` parent only inside the directory
  that holds the project, such as `../pom.xml` or `../parent/pom.xml`,
  after resolving symlinks, and only when its coordinates match the
  declared parent. Such a parent's properties and repositories count as
  the project's own, so keep an untrusted checkout in a directory of its
  own. Maven reads
  the parent wherever the path points. Run raeva from a directory that
  contains the parent, or publish the parent to a repository.
- During resolution, Maven moves on to the next repository after any failed
  download of an artifact or POM, and so does raeva, except when the file
  fails its checksum, when the repository publishes no checksum for it, when
  the repository redirects to plain `http:`, or when it keeps answering in a
  way raeva retries, such as a 429, a 503 or a read timeout. Raeva then stops and
  names the repository rather than hide it behind another, so the lock does
  not depend on which repository answered that day. Maven's default checksum policy uses
  the file with a warning in the first two cases, and it follows the
  redirect. During restoration, raeva may try other currently authorized
  repositories when the recorded one lacks a file, and accepts only content
  that matches the lock's SHA-256 pin. A repository that serves other bytes
  stops the restoration, whatever its checksum files say, so an edited pin
  cannot pick its bytes from another repository while the recorded one
  serves the file. When a later repository serves a file after an earlier
  one failed in a way the search passes over, such as an unreachable host,
  a connection that timed out, or a status other than 401, 403 and 404
  that raeva does not retry,
  `REPOSITORY_FALLBACK` names the skipped repository, the reason, an example
  coordinate and the serving repository, once per repository pair. Check
  the connection (VPN) or repository before committing `raeva.lock`.
  HTTP 401 and 403 fallbacks use `AUTH_FALLBACK` instead.
- In a POM's values, raeva resolves the model fields `${project.groupId}`,
  `artifactId`, `version`, `packaging`, `parent.*`, `basedir` and
  `baseUri`, the single `<build>` values such as
  `${project.build.directory}` and `${project.build.finalName}`,
  `${project.reporting.outputDirectory}`, and the plain text fields `name`,
  `description`, `inceptionYear`, `modelVersion`, `organization.name` and
  `organization.url`, inherited as Maven inherits them. Other model
  fields, such as `${project.url}`, which a module inherits with its path
  added, `${project.scm.url}`, `${project.parent.relativePath}`, and lists
  or objects such as `${project.licenses}` or `${project.build.resources}`,
  stay unresolved, even where a property has the name, since Maven reads
  the model first. Maven resolves the fields, and a list or object to
  Java's text for it. They matter where a POM uses them in a version, a
  `systemPath` or a repository URL.
- A `<file>` profile condition in a parent or dependency POM that raeva
  fetches, on a path outside the project, makes `--frozen` exit 7 once the
  file appears or goes, but a plain `raeva sync` keeps the lock: run
  `raeva sync --update` after such a file changes. See
  [Values from the machine](configuration.md#values-from-the-machine).
- Raeva reads every repository in the `default` layout. A settings.xml
  mirror or active profile repository with another `<layout>` fails the
  sync (exit 3). A POM repository with another layout is ignored
  (`REPOSITORY_IGNORED`) unless a mirror whose `<mirrorOfLayouts>` includes
  that layout serves it, as Maven reaches it only through one.
- Build plugins are locked and exported only with `[plugins] lock = true`,
  and what they fetch while they run only from a recorded build; see
  [Locked plugins](offline-builds.md#locked-plugins).
