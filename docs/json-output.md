# JSON output, error codes, and warnings

## The envelope

With `--json`, a command prints one JSON object, the envelope, on stdout,
except in the cases listed after the table of its fields.
Logs go to stderr. `--json` turns tracing off unless `-v`/`-vv` or `RUST_LOG`
is set, so `raeva --json … | jq` still sees one JSON value. A successful run
prints:

```json
{"success": true, "data": {"warnings": []}}
```

`data` is the command's result. `data.warnings` lists the run's warnings. A
failed run sets `success` to false and adds:

| Field | Value |
| --- | --- |
| `exit_code` | Process exit status ([Exit codes](#exit-codes)). |
| `error` | The error message, as text output prints it, without the suggestions. |
| `code` | A stable code from the [error table](#error-codes). |
| `hints` | The suggestions text output lists, one string each. A command in a suggestion, as in `lock_command` of `raeva mvn`, repeats the run's arguments but shows as `<value>`, which a shell refuses, each that may be a secret: a `-D` value other than `true` or `false`, the password of `-emp` or `-ep`, a URL's user info or query, and an argument that is no option, phase, plugin goal or existing file. The last suggestion then says what to write in. |
| `location` | For a failure in a module's dependencies: `module`, the reactor module's POM path, and `via`, the `group:artifact:version` of each POM from the module's direct dependency down to the one that declares the failed dependency or whose own model failed, such as through a missing parent (empty when the module declares the failed dependency, or for a failure of the whole graph), and, when the run resolves several platforms, `platform`, the one whose resolution failed. Text output prints it as an `In <module> on <platform>, through <via>` line. |

If the command produced a result before failing, that result stays in
`data`. `raeva --json why` reports `found: false` and fails with `NOT_FOUND`.

`raeva sbom` without `-o`, and `raeva vuln --format sarif`, print their
document instead of an envelope, `--json` included. Warnings and errors go
to stderr. `raeva sbom -o` writes the document to that file and prints an
envelope. A failure before a document exists prints the envelope. A SIGHUP,
Ctrl-C or SIGTERM that stops the run (129, 130 or 143), and a startup
failure print no envelope. A `raeva sync` stopped
once it has kept `raeva.toml` and `raeva.lock` exits 0 and may leave its
envelope unprinted or cut short ([Exit codes](#exit-codes)).

A warning has a `code` from the [warning table](#warning-codes), a
`message`, and a `context` object (details such as a coordinate or a
redacted URL, or `null`). Distinct warnings are kept once and sorted.
`--json` lists each, except `WEAK_HASH_FALLBACK`, which is one warning
whose `context.count` counts the files. Text mode prints one `warning: CODE: ...` line per code
on stderr at the end: the first warning, and `and N more` when that code
fired for several things (`'raeva --json <command>' lists them`).
`CHECKSUM_MISSING` names `raeva sync --frozen` instead: the warning comes
only with a download, and a later run that finds the files stored lists
none, while the `CHECKSUM_MISSING_LOCKED` warning of `--frozen` lists every
file raeva.lock marks.
`AUTH_FALLBACK` and `REPOSITORY_FALLBACK` print each skipped/serving
repository pair, naming an example coordinate and counting further files. The text
summary omits `WEAK_HASH_FALLBACK` and `TRANSITIVE_REPO_DROPPED`. Without
`-v`, `HTTP_REPO_BLOCKED` for a repository that a dependency's POM declares
is left out of both.

## `raeva tree` and `raeva why`

Both commands return a `modules` list with one entry per selected module,
even for a single module. Each entry has `module` (the POM path) and `gav`
(`group:artifact:version`).

Both show one lock section: this machine's by default, or the one recorded
target that `--platform` and `--jdk` select. A selection that matches no
recorded target, or several, is a usage error (exit 2) that lists them.
Without `--platform` and `--jdk`, a lock with no section for this machine
falls back to another, with a `PLATFORM_FALLBACK` warning.

`raeva --json tree` returns `project`, `platform`, `jdk` (when the lock
section has a target JDK), and `modules`. Each module has `dependencies`.
Each dependency has `coordinate`, `scope` (the scope the package resolves to
in the module, as `mvn dependency:list` shows it), `optional` (that of the
declaration that brings it in on this path; for a direct dependency, whether
the module declares it optional),
`workspace`, `workspace_module` for a project module, and `children`. A later
appearance of a dependency whose dependencies were listed where it first
appeared has `repeated` true and empty `children`. A dependency without
dependencies is listed again, without `repeated`. An edge back into the
current path has `cycle` true and empty `children`. `repeated` and `cycle`
are present only when true. `--depth 1` lists only direct dependencies.
With `--json`, a tree more than 256 levels deep is a usage error (exit 2),
since JSON nests one level per tree level; `--depth` prints it in part. The
text output prints every level.

`raeva --json why` returns `target`, `platform`, `jdk` (when the lock section
has a target JDK), `found`, `truncated`, and
`modules`. Each module has `found`, `truncated`, and `paths`: up to 10 paths
(10000 with `--all`), shortest first, from a direct dependency to the target.
`found` is true when a path exists. `truncated` is true when more paths exist
or a search limit is reached. The top-level flags are true when any module's
corresponding flag is true.

Tree's `coordinate` and each element of why's paths use
`group:artifact:version:type[:classifier]`, without workspace or system labels.

## `raeva try`

`targets` contains one entry for each resolved `platform`. Each entry counts
`modules`, distinct external `packages` (group and artifact) and how many
of those appear as `direct` dependencies in at least one module.
Where available, `transitive_example` names a `module`, a direct
`dependency` and the transitive package it `brings_in`.
`snapshots` lists coordinates that can change on the repository.
Each entry in `multiple_versions` names a `package` and maps each resolved
version to one module path under `examples`. Different modules can
intentionally use different versions.

## `raeva sync`

`raeva --json sync` returns `resolved` (the dependencies in the locked graph
of `platforms`, each coordinate once across modules and platforms, reactor
modules and `system` files left out, as the text output counts them;
`raeva lock info`'s `total_packages` instead counts each module's
dependency entries on each platform, so the two can differ),
`platforms` (the lock sections this run checked or resolved, named as in
`raeva lock diff`), and `duration_ms`. When the check `sync --build` ends
with has a wait to tell, as for a repository that does not answer, or
refuses the lock, `check_duration_ms` gives the time that check took.
A `CHECKSUM_MISSING_LOCKED` warning has `files`, the repository paths of
the files `raeva.lock` marks as missing a checksum file at a repository it
records for them, in its `context`.

## `raeva mvn`

`raeva --json mvn` passes Maven's stdout and stderr through to stderr, and
prints the envelope on stdout once Maven exits. `success` is true when raeva
started Maven; `maven_exit_code` is Maven's exit status, which raeva exits
with. After a failed build, the other fields hold what raeva read in
Maven's output, else they are empty: `missing` lists the artifacts the
offline build did not find that `raeva.lock` does not pin, and
`missing_pinned` those it pins; `failed_goal` is the first goal that
failed, as `group:artifact:version:goal`, or `null`;
`plugins_without_version` lists the plugins, as `group:artifact`, a POM
names without a version that Maven could not choose one of offline;
`plugin_prefixes_not_found` lists the goal prefixes, such as `antrun`, that
Maven found no plugin for offline, as for a goal of a plugin `raeva.lock`
does not lock (a prefix the plugin tables found in a group's metadata is
left out, as its plugin is locked), when `lock_command` is the `raeva sync --build` command with
that goal though `missing` may be empty; and `network_hosts` lists the hosts outside Maven repositories a plugin tried
to download from, and `network_needed` is `true` when a plugin or a
program it ran failed to connect outside them, also to a host it did not
name. `lock_command` is the command that fixes the lock, or
`null`: `raeva sync <-D and -P options> --build <phases and goals>
--record` when a failed goal asked for artifacts `raeva.lock` does not
pin, `raeva sync ... --build ...` for such artifacts without a failed
goal, and `null` when the lock pins what was missing or the build needs
other network. A failure before Maven starts is an error
envelope with raeva's code, as for `raeva sync --frozen`.

## `raeva doctor`

`raeva --json doctor` returns `issues` (failed checks), `checks` and
`snippets`. Each check has `check`, `status`, `class`, `code`, and
`details`. `status` is `ok`, `fail`, `warn` (the project uses something
raeva does not lock or check, or the JDK may be open to a known attack; it
does not change the exit status), `info`
(context for the other checks), or `inconclusive` (the check could not tell;
see [Checking credentials](authentication.md#checking-credentials)). `class`
is `config`, `auth`, `network`, or `other` for a failed check, else `null`.
`code` is a stable code from the [warning codes](#warning-codes) for a
project or JDK check, else `null`.

The project checks read local files only and run first, also under
`--offline`, which skips the repository probes. In a Maven project they
cover the Maven mode, the Maven Central URL that `maven.repo.central` replaces in the 3.10 mode, Maven Polyglot, build extensions, ignored
`.mvn/maven.config` options, plugins, the platforms `raeva.lock` records,
and, in a git work tree, whether a CI file runs `raeva sync --frozen` or `raeva mvn`, and
how `.gitattributes` treats `raeva.lock`. Each `snippets` entry has `file`
(`CI` or `.gitattributes`) and `text` to add there. `raeva doctor` prints
these and writes no file.

## `raeva lock info`

`raeva --json lock info` returns `path`, `schema_version`, `last_modified`, `platform_count`, `platforms`,
`total_packages`, and `unique_artifacts`. Each platform has `platform`, `jdk`
(when set), `modules`, `packages`, and `external_artifacts`.

## `raeva lock find`

`raeva --json lock find log4j` searches the project's lock. Supply paths
to search other locks, for example
`raeva --json lock find org.slf4j:slf4j-api ../orders ../billing/raeva.lock`.
Relative paths start at the project root (`-C`). A directory names its
own `raeva.lock`. The command reads local files and needs no POM, store,
network, or Cloud account.

Use a case-insensitive substring of a group or artifact name, or an exact
`GROUP:ARTIFACT` or `GROUP:ARTIFACT:VERSION`. The result has `query` and
`locks` in input order. Each lock has a `path` and the matching `platforms`.
Each platform has `platform`, an optional `jdk` and matching `modules`.
Each module has `path`, `group`, `artifact`, `version`, `packaging` and
matching `packages`. Each package has `group`, `artifact`, `version`, `type`,
optional `classifier`, `kind`, `scope`, `direct`, optional `sha256`, and
`repositories` with repository IDs. Build tools have a null scope.

No match is a success with an empty `platforms` array for that lock.
A missing or unreadable lock fails the search as a whole.

## `raeva lock check-versions`

`raeva --json lock check-versions org.slf4j:slf4j-api:2.0.16` returns
`failed`, the number of failed targets, and `targets`. Each entry gives
`group`, `artifact`, the exact target `version`, `uses` (distinct combinations
of module, platform, JDK and classpath), and `mismatches`. Each mismatch
gives the `module` path, `platform`, optional `jdk`, `classpath` (`project`
or `build`), other resolved `versions` and `preexisting`. With `--base`, the
report includes the `base` path. Only combinations with no previous
mismatch fail. Without it, `preexisting` is always false.

`--cloud` reads the team's exact version targets. Both modes return the
same report, including on exit 1. The check reads the recorded lock.
Run `raeva sync --frozen` first to check freshness.

## `raeva lock verify`

`raeva --json lock verify` returns `verified`, `downloaded`, `missing`,
`corrupt`, `pin_mismatch`, `untrusted_origin`, `workspace_skipped`,
`workspace_entries`, and the lists `missing_artifacts`,
`corrupt_artifacts`, `pin_mismatch_artifacts`, and
`untrusted_origin_artifacts`.
Each list entry has `coordinate` and `affected_modules` (POM paths that
reach it). Missing, corrupt, and pin-mismatch entries also have `actual`
(the digest found, or `null` when the file is missing). Untrusted-origin
entries have `repo_url` (redacted). Each `workspace_entries` item has
`module`, `workspace_module`, `coordinate`, and `reason`; text output gives
their count and lists them only with `-v`.

## `raeva lock diff`

`raeva lock diff OLD [NEW]` compares two lockfiles and reads nothing else:
no resolution, store, or network. `NEW` defaults to the project's
`raeva.lock`. It exits 0 whether or not the locks differ; a file that is
not a valid lock fails as in other commands. `--check` also holds `NEW` to
the rules of the policy `--policy FILE` gives, and exits 1 when it breaks
one.

`raeva --json lock diff` returns `old` and `new` (the paths), `changed`,
`causes`, `platforms_added` and `platforms_removed` (platforms only one lock
records), `module_changes`, `profile_changes`, `changes`, `edge_changes`,
`pom_changes`, `plugin_changes`, `repo_id_changes`, `checksum_markers`,
`maven_release`, `maven_mode`, `changed_inputs`, `via_limited`, and `not_written`. Hashes and order alone do
not set `changed`. `changed_inputs` lists the inputs whose recorded hashes
differ, so an edit that leaves the dependencies alone (a POM comment, say)
still shows: `config_hash` for the configuration, then each reactor POM path
whose hash differs on a platform both locks record, then each host input
name in `[resolution] ambient_inputs` that only one lock records, then
each command line option name (`-DNAME`, `-PID`) that only one lock's
`[resolution] command_line` records. When
nothing else changed, text says `no dependency changes` and prints them on a
`changed inputs:` line, which `raeva sync` also prints when it updates
raeva.lock; more than three POMs, or host inputs, are a count. Other
bookkeeping, such as a module's `graph` digest, can still differ. Text also
counts the support POMs (parents, BOMs and the versions a range or
mediation did not take) added or removed along with dependency changes;
`-v` lists each one.
A lock section for a `[lock] jdks` entry is its own platform, named
`os-arch (JDK n)` there and in each item's `platform`.

Each `module_changes` item is one reactor module on a platform both locks
record whose coordinates changed, as a project version bump does, or
whose reads of parents and BOMs changed in a way no other item shows:
`platform`, `module` (the POM path), `change` (`added`, `removed`,
`coordinate`, `support_poms` or `parents`), `old` and `new`, and
`old_packaging` and `new_packaging`; `null` on the side that lacks the
module. For `added`, `removed` and `coordinate`, `old` and `new` are
`group:artifact:version`. For `support_poms`, they list the support POMs
only the old or only the new module reads, other than one the platform
gained or lost, which a `pom_changes` item shows; `null` when there is
none. For `parents`, they are the module's parents from a repository,
nearest first, when the list changed other than by such a support POM,
its order included. Each `profile_changes` item is a platform whose active profiles
changed, for example a JDK-activated profile: `platform`, and `old` and
`new` (profile ids).

Each `changes` item is one package on one platform both locks record, in
one module: `platform`, `module` (the POM path), `coordinate`
(`group:artifact:type[:classifier]`), `kind` (`external`, `workspace`, or
`system`), `purl` (the package as `raeva vuln` names it in
`results[].purl`, from `NEW`, or from `OLD` for a removed package; `null`
for a coordinate no purl can spell), `change`, `old_version` and
`new_version` (file versions, `null` on the side that lacks the package),
`old` and `new`, `via`, and `via_truncated`. `change` is the first of `added`, `removed`, `version`,
`snapshot`, `checksum`, `origin`, `scope` and `managed` that applies; `old` and `new`
hold the SNAPSHOT build, the redacted origin (the file path for `system`),
the scope the package resolves to, after `transitive `
when the package is not direct and as `<direct scope> resolving to <scope>`
when its direct declaration says otherwise, or the source of its managed
version (`pom`, `import` or `property`, the `group:artifact`, and the
property in `${}`, or `none`) for the last four, else
`null`. `via` holds
up to three shortest paths from a direct dependency of the module to the
package, in the spelling of `why`'s paths, from `NEW` (from `OLD` for a
removed package); `via_truncated` is true when more exist or a search limit
was reached. Only the first 500 changes get paths, and `via_limited` is true
when there were more. `not_written` lists `OLD` or `NEW`, as given, when
its text is not what raeva writes for what it holds (a comment, another
order or spelling): the comparison reads neither, and `raeva sync --frozen`
and `raeva lock verify` refuse such a file. Text names each on a line of
its own. With a schema 11 baseline, `not_written` only checks the new
lock. Raeva 0.8 does not reproduce the previous writer's formatting.

Each `repo_id_changes` item is a repository id that only one lock's
`[metadata] repo_ids` records: `origin` (redacted), `id`, and `change`
(`added` or `removed`).

Each `causes` item is a parent or BOM bump behind `version` changes that
dependency management supplied, or that a property of a parent from a
repository set, as the modules' `managed` lines record it
(see [offline builds](offline-builds.md)). A version written as one
`${name}`, in a dependency the lineage declares or in the dependencyManagement
of a POM of the project, records the parent from a repository that sets
`name`: the nearest POM of the lineage whose properties, its active
profiles' included, hold it, unless a user or `settings.xml` property sets
it or its value reads another property. A managed entry of a parent from
a repository records the parent that holds its value, when that is another
POM. A package's source in either
lock is a cause when the module reads it at other versions in the two
locks: `old_versions` and `new_versions` are the versions of it among the
module's support POMs for a BOM, and among the parents of its lineage
(the module's `parents` lines) for a parent, both non-empty and not equal.
A dependency's lineage may read other versions of the same parent, which
do not count. A source that is no
support POM of the module in either lock and is the one module of the
reactor with its `group:artifact` in both, other than the module itself,
is a cause when the package took its version from it in both locks and its
recorded digest (`inputs.poms`) changed, as its version moving changes it
too. Its `old_versions` and `new_versions` are that module's version,
equal when it stayed. A user property or a profile changes no digest, so
it names no such source, and where a digest covers the whole reactor, an
edit of any module changes it. `sources` holds that source, or both when
the two locks name two such sources for a package: `kind` (`pom` for a
parent's dependencyManagement, `import` for a BOM the lineage imports, the
outermost one, `property` for a parent that sets the property), `pom` (its
`group:artifact`), `old_versions` and `new_versions`. `cause` is
`ambiguous` for two sources, `property` for a parent that sets the
property `property` names, one cause for each property, or for a BOM
outside the reactor whose import version is written as the one property
`property` names for every package it moved, else `imported` for a BOM and
`direct` for a parent; `property` is `null` unless `cause` is
`property`. `changes` holds the indexes of the `changes` items it moved:
those the source manages, and, for `property`, those that a POM of the
same module's lineage manages with that property, since it has one value
there, unless two such causes in the module share the property. A version
the module declares itself is in no cause, unless a parent from a
repository sets the one property it is written as. A BOM that the module also
reads at its old version, say as a dependency's parent, can look unchanged
and is then no cause either.

Text prints each cause before the other lines: `parent` or `BOM`, the
`group:artifact`, the versions that left and came (all of one side's
versions when none left or came on it, or the version and `changed` for a
module of the reactor whose version stayed), and `cause`, or `property`
and its name, in parentheses. The packages it moved follow beneath it,
indented, without `via` lines. The other changes follow as before, and the
count of support POMs added or removed leaves out the versions a cause
names. A `--frozen` mismatch and `raeva sync` print the same lines:

```text
  BOM org.junit:junit-bom 5.10.0 -> 5.10.1 (property junit.version)
    junit-jupiter-api     5.10.0 -> 5.10.1
    junit-jupiter-engine  5.10.0 -> 5.10.1 (in core)
  parent org.example:corp-parent 7 -> 8 (direct)
    guava  33.3.0-jre -> 33.4.0-jre
  commons-io  2.15.0 -> 2.16.0
```

Versions are paired as a `version` change only when each lock records exactly
one version of the package key in that module. If either side records multiple
versions, each full coordinate is compared separately, with additions and
removals for versions present on only one side.

Each `plugin_changes` item is one set of the plugin tables on a platform
both locks record: `platform`, `role` (`plugin`, `build-extension`,
`core-extension`, `processor-path`, `test-provider`, or `record`), `name`
(its coordinates, `group:artifact` for a `version` change, or a recording's
key), `change` (`added`, `removed`, `version`, `files` when a set with
the same coordinates pins other files, or `repositories` when it resolves
from other repositories), `old` and `new` (the versions of a `version`
change, or the redacted repositories in Maven's order of a `repositories`
change, `, ` between repositories and `; ` between copies of the set, else
`null`), and `files`. The plugin tables' artifact
rows and support POMs show only here, not in `changes` or `pom_changes`.
`files` lists, for a `files` change, each file of the set that one lock
pins and the other does not, or pins otherwise, over every copy of the set;
it is empty for other changes. Each item has `coordinate`
(`group:artifact:extension[:classifier]`), `file` (`file`, or
`support_pom` for a parent or BOM), `change`, `old_version` and
`new_version`, and `old` and `new`. `change` is `added` or `removed`;
`version` for a file at one version in each lock, such as a plugin
dependency bump; or, for a file at the same version, `checksum` (its
SHA-256), `pom_checksum` (its companion POM's), `snapshot` (the SNAPSHOT
build) or `origins` (a parent's or BOM's redacted origins, joined with
`, `), one item for each, with the two values in `old` and `new` and
`null` there for the others. Text names a `files` change by its counts, then
the first five items, a SHA-256 by its first 8 hex digits, and how many
more:

```text
  plugin org.apache.maven.plugins:maven-site-plugin:3.12.1: 2 files changed
      org.apache.commons:commons-parent:9 (POM), origins https://repo.maven.apache.org/maven2/ -> https://repo.maven.apache.org/maven2/, https://repo1.maven.org/maven2/
      org.apache:apache:4 (POM), origins https://repo.maven.apache.org/maven2/ -> https://repo.maven.apache.org/maven2/, https://repo1.maven.org/maven2/
```

That is the plugin line of the pull request that added a dependency from
Clojars: the module now reads two parents the site plugin already read, and
records them under Maven Central's other name, which `--check` takes as the
same origin.

Each `edge_changes` item names `platform`, `module`, `from` and `to` (package
coordinates as in `changes`), `change` (`added`, `removed`, `scope`, or `optional`),
and `old` and `new` (scope or boolean strings, or scope and optional details for
an added or removed edge; `null` when absent). When several edges join the
same packages, one whose scope changed is `removed` and another `added`.
Edges with an added or removed endpoint package are covered by that package's
row.
If an endpoint's package key has multiple versions in that module in either
lock, `from_version` or `to_version` identifies the affected version. These
fields are absent for endpoints with a single version on both sides. Text
appends the version to the affected endpoint's name.

Each `pom_changes` item is one POM pin change on a platform both locks
record: `platform`, `coordinate`, `change` (`pom` for an artifact's POM,
`support_pom` for a parent or BOM added or changed, `support_pom_origin`, or
`support_pom_removed`), `old` and `new` (SHA-256 digests, or redacted origins
for `support_pom_origin`; `null` on the side that lacks the pin), and
`old_snapshot` and `new_snapshot` (the companion POM, parent, or BOM SNAPSHOT
build stamps, also shown in text). `lost: true` marks a support POM pin the
lock marks `lost`, on the new side or, when removed, the old: a POM Maven
takes nothing from, which text shows as `(lost, not in the build)`. A pin
whose `lost` mark alone changed is not listed.

A `pom_changes` item with `change: "parent_range"` records a selected-parent
change, even when every POM pin is unchanged. `coordinate` is the declared
parent, including its range. `module` is the module POM path, and `model`
is the model whose lineage used it. `old` and `new` are the selected parent
coordinates, or `null` when absent. Both snapshot fields are `null`; the
support POM pin records the file build. A `change: "range_listing"` item
records a change in what a module's version ranges listed, which the
export lists for `mvn -o`: `coordinate` is the ranged `group:artifact`,
`module` the module POM path, or `plugins` for the plugin tables, and `old` and `new` the version each range
took and the versions of each range that lost, with the redacted
repository whose list named them, or `null` when none. A
`change: "metadata_version"` item records a change in the versions a module
took from repository metadata that the pins alone do not give `mvn -o`:
`coordinate` is the `group:artifact`, `module` the module POM path, and
`old` and `new` each kind and version (`release 2`, `latest 3` or `range
1.0`), or `null` when none. The `extension_jar` and `core_extension_jar` changes
identify jars that supply artifact handlers through a build extension
or `.mvn/extensions.xml`, respectively. Each role has its own entry.
`coordinate` identifies the jar, `module` gives the module POM path,
and `old` and `new` give the SHA-256 or `null` for a missing role. Other POM changes omit `module` and `model`.

Each `checksum_markers` item is a locked file whose `missing_checksum`
marker changed on one platform, as each platform's row keeps its own:
`platform`, `path` (its repository path) and `change`, `marked` when the
new lock records it as accepted without a checksum file and the old lock
did not, or `cleared` when the old lock marked it and the new lock still
pins the file on that platform without the marker. Text shows each as
one line.

`maven_release` is `null` when both locks record the same Maven release for
their plugin tables. Otherwise it has `old` and `new`, each `null` for a
lock without plugin tables or the lock's `[maven_release]`: `version`,
`maven_core_sha256` and `maven_model_builder_sha256`. It sets `changed`,
and text shows it as one line, such as `Maven release: 3.9.12 -> 3.9.16`.
No `--check` rule reads it: the release's jars are no pinned file.

`maven_mode` is `null` when both locks were resolved for the same Maven
line, `[lock] maven`. Otherwise it has `old` and `new`, `3.9` or `3.10`.
It sets `changed`, and text shows it as one line, such as
`Maven mode: 3.9 -> 3.10`, beside the changes of the dependencies it
brings.

Text groups modules with the same platform set, as `sync` does, with the
first path for a package that is not a direct dependency, and shows digests
by their first 12 hex digits, or as many more as tell the two sides apart.

With `--check` (see [Check a pull request](ci.md#check-a-pull-request)),
`data` also has `check`: `policy` (the `--policy` path, or `null` for the
default policy), `rules` (the ids of the rules that were on),
`central_names` (Maven Central's two names,
`https://repo1.maven.org/maven2/` and
`https://repo.maven.apache.org/maven2/`, when the two locks record both
and an origin rule is on, which the rules compare as one origin; otherwise
empty), and
`violations`, every one, several for one file when it breaks several rules.
Without `--check` there is no `check` key. A violation has `rule`
(`changed-release-bytes`, `new-origin`, or `changed-origin`), `outcome`
(`failed`, or `unknown` when the locks cannot show the rule kept, which
fails it too), `coordinate` (`group:artifact:version:extension[:classifier]`,
with the timestamped version of a snapshot build), `path` (the file below a
repository root), `file` (`file` for an artifact row's file, `pom` for its
companion POM, `support_pom` for a parent or BOM, `extension_jar` for an
extension's jar, `system` for a system-scoped file, whose `path` is the
project's), `purl` (the package as `raeva vuln` and `changes[].purl` name
it: a companion POM has its artifact's, and a file no module package reads,
such as a plugin's jar or a parent POM, has one whose type is its
extension), `sha256` (the SHA-256 the new lock pins for the file, `null`
where its places pin different bytes), `old` and `new` (the digests as
`algorithm:hex`, or the redacted origins, the row's `repo_url` first where
it has one; `old` is empty for `new-origin`), `old_origins` and
`new_origins`, `places`, `causes`, `unshown_difference` (`true` where an
origin in `old` or `new` prints as another origin of a file the two locks
pin does, so the origins differ in a part that is not shown; two such
violations can list the same `old` and `new`), and `hint`. `old_origins`
and `new_origins` are every origin the base and the new lock record for
the file, for each rule, so a `changed-release-bytes` violation names the
repositories that served the old and the new bytes: each item has `origin`
(redacted, `repo_url` first) and `ids`, the ids `[metadata] repo_ids` gives
that origin in that lock, which a POM or settings file chose and which
grant no access. The lock does not record which POM, settings.xml or
raeva.toml declared a repository: look for the URL there, and in the POMs
of the parents. `hint` is what accepts the violation: `key` (the `[policy]`
key: `allow_origins`, `repinned`, or `off` for `changed-origin`), `toml`
(the entry to merge into the base branch's raeva.toml, one
`[[policy.repinned]]` table for each coordinate of a system file, or `null`
where no value can be given), and `text` (what the entry accepts, or why
none can).
See [Check a pull request](ci.md#check-a-pull-request) for each hint. Each `places` item is where the new lock reads the
file: `platform`, and `module` (a POM path) or `plugin` (the set's role and
coordinates, such as `plugin t:demo-maven-plugin:1`, or a recording's role
and key, such as `record sha256:...`), the other `null`; the
list is empty for a row no module or set reads. A set is listed for a
row's companion POM too, even where it read only the file. Each `causes` item is a
source of a `causes` entry above that moved a package to this file: `kind`,
`pom`, `old_versions` and `new_versions`; a package that is new in the
module has none. One violation stands for each
rule, file, outcome and pair of values, with the places of every platform
where it holds. With violations the envelope's `code` is
`LOCK_CHECK_FAILED`, the exit status 1, and `hints` says which file the
check read `[policy]` from; another failure keeps its code, and one that
would exit 1 exits 2.

## `raeva lock push`

`raeva --json lock push` returns raeva Cloud's answer as it came: `id`
(the snapshot), `created` (false for a repeat, which stores nothing new),
`project`, `commit`, `branch`, `current` (whether the snapshot is the head
of `branch` now), and `url` (relative to the API base). `--dry-run` prints
the document it would send instead of an envelope
([CI](ci.md#send-the-inventory-to-raeva-cloud)).

## `raeva cloud projects`

`raeva --json cloud projects` returns `projects`, in name order. Each project
has `name`, `default_branch`, `branches`, `created_at` and `current`. The
`current` value is `null` when the project has no head for its default branch;
otherwise it has `push_id`, `commit` and `committed_at`. Servers that record
the first receipt of this snapshot also return `received_at`.

## `raeva cloud find`

`raeva --json cloud find PACKAGE` accepts part of a name or an exact
`GROUP:ARTIFACT[:VERSION]`. It returns `query`, `history`,
`project`, `limit`, `coverage`, `matches`, `truncated` and `next_cursor`. Each match
contains `project`, `branch`, `commit`, `committed_at`, `push_id`, `current`,
`platform`, `jdk`, the `module` (`path`, `group`, `artifact`, `version`), the
package `group`, `artifact`, `version`, `type`, `classifier`, `kind`, `scope`
and `direct`. Matches also include `sha256` and `repository_ids` when
provided by Cloud. `branch` is `null` in a history search.

In `coverage`, `known_projects` counts the projects in the
selection and `missing` names the ones without a default-branch
lock. Projects that have never pushed a lock are unknown to Cloud. History
searches return `coverage: null`. A search with no matches succeeds with
an empty `matches` array.

When `truncated` is true, repeat the same query with `--cursor` and the
opaque `next_cursor` value. There may be more results to check. The CLI
discards prefix matches for other versions on older servers.

## `raeva cloud versions`

`raeva --json cloud versions GROUP:ARTIFACT [--target VERSION]` returns
`query`, `target`, `remaining_on_page`, `matches` and `next_cursor`. Each
match describes one version in a project's current default-branch lock
with `project`, `push_id`, `version`, `modules`, `direct` and `kinds`.

With a target, `remaining_on_page` counts distinct projects on this page
using any other version. Without a target, both fields are `null`.
For a complete list, pass a non-null `next_cursor` as `--cursor` with
the same query. A project can span pages. Deduplicate its name before
counting across pages. New pushes can change the results between calls.

## `raeva export-m2`

`raeva --json export-m2` returns `m2_path`, `exported`, `sources`, and
`javadocs`.

`raeva export-m2 --plan-json` writes nothing and prints a plan instead of an
envelope, `--json` or not: what an export into an empty directory writes, so
that a tool which cannot run raeva in its build, such as a Nix or Flatpak
build, can fetch the files and write the repository itself. The format is
unstable: `version` is 1 now, and a later raeva may change the format and
the number.

| Field | Value |
| --- | --- |
| `version` | The format of the plan. |
| `files` | Each file a repository serves, by `path`: `path` below the repository, `url` to fetch it from where raeva.lock records one, and its `sha256` in hex. |
| `generated` | Each file the export writes itself, by `path`: the `.sha1` and `.sha256` sidecars, the `_remote.repositories` markers and the `maven-metadata-*.xml` files, with its text as `content`. |

`url` is the URL of the repository raeva.lock records for the file, with the
file's path below it. It is never a mirror's, whose URL may hold a token, and
it holds no credentials, as raeva.lock holds none: fetch through a mirror or
with credentials of your own, and check `sha256`. A plain `-SNAPSHOT` copy has
the URL of the build it copies. A repository in or beside the project gives a URL
relative to the directory of raeva.lock, such as `./repo/org/...` or
`../shared/org/...`, with `%`, `\`, `#`, `?`, whitespace and invisible
characters in a directory name percent-encoded. A file that only the mirror of a repository whose URL
raeva.lock cannot record served, such as one that does not parse, has no
`url`: fetch it through that mirror.

The plan covers every platform raeva.lock records, also when it records none
for this machine, and the jars `--with-sources` and `--with-javadocs` add
that the store holds: it downloads none and warns `CLASSIFIER_NOT_STORED` for
the others. Each digest comes from raeva's store, so the store must hold every locked file
intact, as for an export: a missing or damaged file fails the plan with exit 7
until `raeva sync` restores it. The plan is for an empty directory, so
`--m2-path`, `--dry-run`, `--overwrite` and `--link` are refused with exit 2.
Names that differ only in letter case are refused on every volume. A
repository rebuilt from the plan holds the bytes of an export, without its
`.raeva-export.lock`; the export also dates `maven-metadata-local.xml` files
to 1970, which only an online Maven run reads.

## `raeva export-checksums`

`raeva --json export-checksums` returns `path` (the SHA-256 file), `count`,
and `maven_properties` (the `-D` flags that make Maven enforce the file).

## `raeva seed key`, `raeva seed save` and `raeva seed restore`

`raeva --json seed key` returns `key`. `raeva --json seed save` and
`raeva --json seed restore` return `key`, `path` (the seed directory),
`files` (the files raeva.lock pins that the seed holds), `blobs` (the
distinct files among them), `bytes` (their size), `metadata` (the
metadata cache rows), `left_out` (the coordinates of the
`[maven_release]` jars of a Maven release raeva carries the data of, which
the seed does not hold and no check reads), and `left_out_lost` (the POMs
raeva.lock marks `lost` that the store does not hold, which no check
compares).

## `raeva store gc`

`raeva --json store gc` returns `store` (its path), `dry_run`, `keep_days`,
`removed` (each file removed, or that a dry run would remove: `sha256`,
`bytes`, and the `coordinates` the store index maps to it), `files` and
`bytes` (their totals, each file once), `refused` (files to remove that
stayed because they could not be moved or checked for other hard links,
such as one another program has open on Windows), `kept_by_hard_link` (`files` and `bytes` that another hard
link holds), `projects` (each recorded project still there: `path`, `lock`,
and the `files` and `bytes` of the store its lock keeps), `recovered`
(files an interrupted run left, deleted now), `left_in_trash` (removed
files, this run's or an interrupted one's, that could not be deleted yet),
and
`recording_since` (when the store began recording lock uses, `null` before
the first). Until it can remove files, `removes_from` is the time it can
start and a run removes nothing, leaving `removed` and `projects` empty,
while a dry run lists in them what a run would remove and keep if it could
start now. Otherwise, and before the first recorded use, when that time is
not known yet, `removes_from` is `null`.

## `raeva vuln`

`raeva --json vuln` returns `targets` (all scanned targets, sorted by platform
and target JDK), `threshold`, `threshold_exceeded`,
`complete`, `summary`, `results`, `failed_records`, and `metadata`.
Each `targets` item has `platform` (`os-arch`) and `jdk` when a target JDK
is recorded. For a single target, top-level `platform` and optional `jdk`
are also present. SARIF puts the same list in `runs[].properties.targets`.
`--platform` and `--jdk` filter recorded targets without a host fallback.
`--include-test` includes test-only dependencies, in a baseline scan too;
the target selectors do not apply to the baseline.
`summary` counts `total_dependencies` (scanned), `test_only_dependencies`
(left out), and `vulnerable_dependencies`, then the findings: `all_findings`
for every finding of the scan and `new_findings` for those a `--baseline`
lacks (`null` without one). A finding is one advisory on one dependency.
Each of the two has `total`, `suppressed`, `at_or_above_threshold`, and by
severity `critical`, `high`, `medium`, `low`, `none`, and `unknown`. The
severity counts and `at_or_above_threshold` leave out suppressed findings,
so the severity counts and `suppressed` add up to `total`. Each `results`
item has `purl`, `affected_modules`, `direct`, `scopes`, `via`,
`vulnerabilities` (OSV records), `findings`, `suppressed` (the ids `--vex`
suppresses in every module), and `vex`. `direct` is true where some
selected module declares the dependency itself, `scopes` lists the scopes
it resolves to in the modules the scan counts (`test` only with
`--include-test`), and `via` holds, for each module of `affected_modules`,
one shortest path from a dependency the module declares down to it:
`module` (the POM path) and `path` (coordinates as `why` spells them, the
declared dependency first and this one last). The lock holds each module's
graph, so these need no resolution. Each
`findings` item has the record's `id`, its `severity` as the table shows it,
such as `High` or `Unknown (no CVSS score)`, and `fixed`: the nearest
version above the locked one that the record names as fixed, or null. Each
`vex` item is one matching statement and module, with `id`, `module`,
`status`, `justification`, and `impact_statement`. Each `failed_records` item has `id` and `purls`.
`metadata` has `query_timestamp`, `tool` (`name`, `version`), and
`scanner` (`provider`, `database_snapshot`). `raeva vuln --format sarif`
prints a SARIF document instead, as above, with one result per finding.

With `--baseline FILE`, `data.baseline` names the supplied file and every
`results[].findings[]` item also has `new` (boolean), including suppressed
findings. A finding is existing when its exact purl (version and qualifiers
included) occurs in any module or platform/JDK section of the baseline.
Targets are not part of the finding identity. Only the current inventory is
queried, so a new advisory on an unchanged dependency is existing. The `--module`, `--platform` and `--jdk` selectors apply only to
the current inventory.

Each such new finding that meets `--fail-on` and no statement suppresses
also has `hint`: `commands`, the `raeva vuln triage` command for each
module it is active in that no statement assesses yet, which records it as reviewed in the first `--vex`
file (else `vex.json`, with `--author NAME`), with `JUSTIFICATION` to fill
in, and `text`, what the statement accepts. The error's `hints` says which
`--vex` files the check read, or that it read none.

`threshold_exceeded` and the error count only new, unsuppressed findings
that meet `--fail-on`, `summary.new_findings.at_or_above_threshold`, and
the error says they are new: `found 3 new known vulnerabilities at high
severity or above, which the baseline does not have`. `all_findings` and
`results` still cover the current inventory. `baseline` and `new` are
absent without `--baseline`. SARIF sets each current result's standard
`baselineState` to `new` or `unchanged`; VEX `suppressions` remain separate.
SARIF marks an incomplete scan `executionSuccessful: false` as usual. An
unusable baseline returns exit 3 with `INVALID_PROJECT_INPUT`, never a
successful comparison.

`raeva --json vuln triage` returns `path`, `written` (false when the
statement was already there), `version` (the document's), `vulnerability`,
`module`, `product` and `subcomponent` (the purls written; `product` has no
version unless `--product-version` was given), and `justification`.

## `raeva sbom`

`raeva --json sbom` without `-o` prints a CycloneDX document, as above.
With `--artifact FILE`, `metadata.component.hashes` includes the SHA-256
of that file and `metadata.properties` includes `raeva:lock:sha256` for
the exact lockfile bytes. Both hashes contribute to the document identity.
With `-o`, it writes the document to that file and the envelope's `data`
has `format` (`cyclonedx`), `path`, and `targets`. Each target has `platform`
(the OS and architecture) and, when recorded, `jdk` (the exact target JDK
string). Selectors restrict this list; unmatched selectors fail without a
fallback.

The CycloneDX document records the same coverage as `raeva:target` entries
in `metadata.properties`, such as `linux-x86_64 and JDK 21`. Coverage,
component data, effective licenses, and VEX analyses contribute to its
deterministic `serialNumber`. Licenses appear in the root and library
components as SPDX `license.id` values when unambiguous, otherwise as
`license.name`. Library components carry `scope` (`required`, or
`excluded` when every selected module that reaches them resolves them to
`test`) and `raeva:maven:scope` properties: one with the scope, such as
`compile`, when those modules agree, else one per module, such as `test
app/pom.xml`, and none for a module that resolves them to no scope; see [SBOMs](vulnerabilities-and-sboms.md#raeva-sbom).
Extraction uses the locked dependency and parent POM
bytes in the content store; missing or damaged pinned evidence is an error.
A dependency resolved without a POM has no license metadata to emit.

With `--vex`, analyses combine the selected modules conservatively:
`affected` wins, then missing assessments or `under_investigation` keep
triage. All `fixed` resolves; all `not_affected` marks unaffected; mixed
`fixed` and `not_affected` stays in triage. Differing assessments retain
per-module evidence in `analysis.detail`. Contradictions within one module
remain errors. See [SBOMs](vulnerabilities-and-sboms.md#raeva-sbom).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | General error, such as a local store or file that cannot be used, or an internal error in `raeva`. `raeva why` found no path. `raeva vuln` found unsuppressed vulnerabilities at or above `--fail-on`. `raeva lock diff --check` found violations. The build `[plugins] record` runs failed. |
| 2 | Usage error, such as an unknown option, a `--module` that matches no module, or `--offline` with `raeva vuln`. Also a `raeva vuln` scan or a `raeva lock diff --check` that failed for a cause that would exit 1, such as a base lock it cannot read (`IO`), or a `raeva why` whose output cannot be written. Both keep 1 for findings. |
| 3 | Configuration error, such as an invalid `raeva.toml`, credentials a repository or proxy refused (401, 403, or 407), an untrusted server certificate, or a missing or invalid `raeva.lock` that must be regenerated. |
| 4 | Network error, such as a timeout, a refused connection, a stalled download, or a 429, 502, 503, or 504 answer. |
| 5 | Resolution failed, such as an artifact no repository has, no cached copy under `--offline`, invalid repository metadata, or a 500 or other answer `raeva` does not retry. |
| 6 | Could not start: the TLS crypto provider or the async runtime failed to set up. |
| 7 | `raeva.lock` is out of date or does not match: POM edits that change the locked result or a configuration change since the last sync, `--frozen` drift, a download or stored file that does not match its pin, or a failed `raeva lock verify`. `raeva mvn` on a project whose plugins are not locked, or with a launcher that runs another Maven than the lock was resolved for. |
| 8 | `raeva doctor`: some checks passed and others failed. |
| 9 | A repository file does not match the checksum published next to it. The file was altered or damaged on the way, or the repository published a wrong checksum. |
| 129 | Stopped by SIGHUP, as a closed terminal or a dropped SSH session sends (Unix). Under `nohup`, which ignores SIGHUP, raeva goes on. |
| 130 | Interrupted with Ctrl-C. |
| 143 | Stopped by SIGTERM, as CI runners and `timeout` send to cancel a job (Unix). |

A Ctrl-C, SIGTERM or SIGHUP that comes once `raeva sync` has kept
`raeva.toml` and `raeva.lock`, at the end of its resolution and any
recorded build, does not make it 130, 143 or 129: the sync finishes, or
exits 0 a second later, and keeps both files. Exiting then, it may leave
its summary, or under `--json` its envelope, unprinted or cut short.

`raeva mvn` uses these codes until it starts Maven, and then exits with
Maven's own status, or on Unix 128 plus the signal that stopped Maven,
whatever it is, and on Windows 130 after a Ctrl-C. The `Running ... offline` line on stderr marks the start;
a raeva failure ends with an `error:` line, or under `--json` an error
envelope.

## Error codes

Scripts should test `code` rather than parse `error`. The exit column is the
usual status. `raeva vuln` and `raeva lock diff --check` exit 2 instead of 1,
since their 1 means findings.

| Code | Exit | Meaning |
| --- | --- | --- |
| `USAGE` | 2 | An option or argument `raeva` refuses, such as an unknown option, a value it does not take, as an unknown platform in `--platforms`, or a `--module` that matches no module. |
| `CONFIG` | 3 | Invalid configuration, such as `raeva.toml`, `config.toml`, `settings.xml`, or an environment variable. Also a launcher whose Maven `raeva` cannot tell, such as a `--version` that fails or names no Maven home. An unreadable `raeva.lock` is `IO`. |
| `AUTH` | 3 | A repository refused the credentials (401 or 403), or they could not be set up. |
| `PROXY_AUTH` | 3 | A proxy wants credentials or refused the ones sent: a 407. |
| `TLS` | 3 | A server certificate failed verification. |
| `REPOSITORY_CONFIG` | 3 | A repository `raeva` refuses: a rejected URL, snapshots disabled for a snapshot, releases disabled for a release, a checksum policy Maven does not support, an origin no configuration declares, or a mirrored repository whose URL `raeva.lock` cannot record that served a version list or a plugin file, or that another such repository shares the empty origin with. |
| `INVALID_POM` | 3 or 5 | A POM `raeva` cannot use. 3: a refused project model, such as coordinates Maven rejects, a dependency or build plugin dependency without a version, a missing, blank, or relative `<systemPath>`, a property cycle, a repository URL scheme other than `http`, `https`, or `file`, a dependency scope `raeva.lock` cannot record, such as one with a space, or a dependency coordinate that holds a `${...}` of a JVM system property raeva does not answer, such as `${java.vendor}`, or one that takes a `-D` value, settings.xml property or environment variable named like a secret, in the project or a dependency's POM, or a model of the project or of a dependency that Maven builds and raeva cannot lock the same way, such as one with a relevant profile whose activation tests a value raeva does not read. 5: a malformed or invalid POM from a repository, and other model errors. |
| `INVALID_PROJECT_INPUT` | 3 | Refused project input, such as a malformed project POM, a module that does not exist or lies outside the project, a `<systemPath>` outside it, or a `--vex` file `raeva` does not read or whose statements disagree. |
| `JDK_VERSION_UNNAMED` | 3 | The resolution reads the JDK version (a `<jdk>` or `java.version` profile condition, or `${java.version}`), and neither the `release` file of the JDK (`JAVA_HOME`, else the `java` on `PATH`) nor `JAVA_VERSION` names it. The error names the profile and its POM, or what raeva.lock records; no `JAVA_VERSION_DEFAULTED` warning comes with it. Set `JAVA_HOME` or `JAVA_VERSION`, or list the JDKs in `[lock] jdks`. |
| `PROJECT_FILE_MISSING` | 3 | There is no `pom.xml`. |
| `REPOSITORY_ORIGIN_ALIAS` | 3 | Two `file:` repositories that `raeva.lock` would record as one origin name different directories. |
| `LOCAL_REPOSITORY` | 3 | The export destination cannot hold the lock: no Maven user home for the default `~/.m2/repository`, a configured path `raeva` cannot expand, a directory `raeva` cannot create or write to, names that collide on the volume, or a link on the way to a file it writes, below the destination. |
| `LOCKFILE_MISSING` | 3 | There is no `raeva.lock`. Run `raeva sync` in the directory of the root `pom.xml`. |
| `LOCKFILE_NOT_A_FILE` | 3 | `raeva.lock` is not a regular file. |
| `LOCKFILE_INVALID` | 3 | Another schema, or a value `raeva` refuses or cannot export. The error says what to change. For the project's `raeva.lock`: an older schema, or a malformed lock whose rows read, takes `raeva sync` without `--frozen`; a row that does not read, such as an empty `checksums` list, takes `raeva sync --update`. A newer schema: upgrade `raeva`. A lock `raeva lock diff` was given that is not the project's `raeva.lock` is named by its path, and no sync of the project replaces it. A base or new lock of `raeva lock diff --check` that records no platform. |
| `PLATFORM_MISSING` | 3 | No lock section for this platform. The error names the platforms it records. `hints` gives the `raeva sync --platforms` command that adds it. |
| `OTHER_PLATFORM_ORIGIN` | 3 | A `--platforms` run must fetch a file the lock pins from a repository that only a platform it does not check trusts, as a remote parent's profile declares it. `raeva sync --frozen` without `--platforms` checks it. |
| `NETWORK` | 4 | A repository or OSV could not be reached: a timeout, a refused connection, a stalled download, a 429, 502, 503, or 504 answer after retries, or a proxy that refused the `CONNECT` of an `https:` URL other than with a 407 or closed the connection. |
| `RESOLUTION` | 5 | Dependency resolution failed, such as a version range nothing satisfies, a dependency coordinate that holds a `${...}` no property defines and the JVM does not own, or one repository id that lists different versions of an artifact at two URLs. |
| `UNREPLAYED_LOCK` | 5 | `raeva sync` resolved the project and then, as a check of the lock it was about to write, resolved it again with each range, `LATEST` and `RELEASE` held at the version it took, as `raeva sync --frozen` does. The two results differ, or the second fails, so no lock is written and `raeva.lock` stays as it was. The error names the module, the versions held and the entries that differ. It is a limit of `raeva`; a single version in place of the range avoids it. |
| `ARTIFACT_NOT_FOUND` | 5 | No repository has a dependency. |
| `VERSION_CONFLICT` | 5 | A selected version does not satisfy a requirement. |
| `NOT_FOUND` | 5 or 1 | 5: no repository has a file `raeva.lock` pins, as `raeva lock verify --download` finds, or a frozen check found that the repository raeva.lock records no longer serves a POM it pins. 1: `raeva why` found no path to the coordinate. |
| `OFFLINE_NOT_CACHED` | 5 | `--offline`, and a needed file is not cached. The hint says to run `raeva sync` online once; for the plugin check of `raeva sync --frozen`, which a plain sync that keeps the plugin tables does not prepare, to run `raeva sync --frozen` online once or restore a seed. |
| `REPOSITORY` | 5 | Another repository failure, such as invalid metadata, a refused redirect, an address that is not public, or a 500 answer. |
| `LOCKFILE_MISMATCH` | 7 | `raeva.lock` is valid but out of date for the project, its configuration, a fresh resolution, or the stored files. `hints` gives the update command, usually `raeva sync`; when a repository served other bytes than a pin, it says to check with the publisher before `raeva sync --update`. Offline, a POM `raeva.lock` records as missing from a remote repository that no kept 404 from that repository confirms fails here too, and `hints` says to run `raeva sync --frozen` online once or restore a seed saved after one. |
| `DOCTOR_CHECKS_FAILED` | 8, 3, 4, or 1 | `raeva doctor` checks failed: 8 when others passed, 3 when every failure is an authentication, TLS or configuration failure, 4 when every failure is a network failure, and 1 otherwise. |
| `INTEGRITY` | 9 | A file does not match the checksum the repository publishes next to it. |
| `STORE` | 1 | The artifact store or the metadata cache failed. |
| `IO` | 1 | A local file could not be read or written. |
| `EXPORT` | 1 | `raeva export-m2` could not write the local repository. |
| `SBOM` | 1 | `raeva sbom` could not build the document. |
| `LOCKFILE_BUSY` | 1 | Another `raeva` process is using `raeva.lock`. Wait and run the command again. |
| `LOCK_CHECK_FAILED` | 1 | `raeva lock diff --check` found violations of the policy. |
| `VERSION_TARGET_MISSED` | 1 | `raeva lock check-versions` found a version outside the requested targets. |
| `LOCK_CHECK_SCHEMA` | 3 | The base lock of `raeva lock diff --check` has a schema this raeva does not read. See [Check a pull request](ci.md#check-a-pull-request). |
| `VULNERABILITIES_FOUND` | 1 | `raeva vuln` found unsuppressed vulnerabilities at or above `--fail-on`, restricted to new findings with `--baseline`. |
| `CLOUD` | 5 | raeva Cloud refused a command with a 4xx other than 401, 403, 407, 408 or 429, failed with a 500 or another answer `raeva` does not retry, or answered with a body `raeva` cannot use; for `lock push`, it also covers a lock value Cloud does not take, and nothing was sent. The error quotes the server's `code` and the start of its message when it sent them. A 401 or 403 is `AUTH`, a 408, 429, 502, 503 or 504 after retries `NETWORK`, and a missing token, URL or org, or a token `raeva` refuses before sending it (shorter than 16 characters, or with a character other than visible ASCII), `CONFIG`. |
| `VULNERABILITY_SERVICE` | 2 | OSV returned an error other than 429, 502, 503, or 504, or a response `raeva` cannot use, or the missed records of an incomplete scan failed with causes that exit differently. |
| `INTERNAL` | 1 | A bug in `raeva`, or a sync that made no progress for `RAEVA_WORKSPACE_STALL_TIMEOUT_SECS`. |
| `ERROR` | 1 | Another failure, such as a link where `raeva export-checksums` writes. |

## Warning codes

A warning does not change the exit status. Codes are stable. Messages may change.

| Code | Meaning |
| --- | --- |
| `ADOPT_RACE` | Another `raeva` process removed a store file while this run indexed it. The next sync repairs the index. |
| `AUTH_FALLBACK` | A later repository served files after an HTTP 401 or 403 refusal; one warning per repository pair names an example and counts further files. `context.unset_variables` lists, comma-separated, the unset variables of `${env.NAME}` references in the refused `settings.xml` credential. |
| `BUILD_EXTENSIONS` | A `raeva doctor` check: `.mvn/extensions.xml`, a `<build><extensions>` entry, or a plugin with `<extensions>true</extensions>` in a reactor POM or a local parent loads a build extension, which `raeva` does not run. os-maven-plugin is not listed, since `raeva` sets its properties where it is loaded. Also when such a file cannot be read, so the check was not done. |
| `CACHE_ENTRY_DAMAGED` | A `metadata.db` entry no longer matched the checksum it was written with, as damage inside the file or an edit leaves it, so `raeva` dropped it and fetches the file again; an offline run reports it as not cached. |
| `CACHE_KEY_UNAVAILABLE` | The `cache-key` file beside `metadata.db` could not be read or written. The answers this run keeps for the credentials it sends are not matched by a later run. |
| `CHECKSUM_MISSING` | No checksum was published, and `--allow-missing-checksums` accepted the download. A file matching its `raeva.lock` pin needs no checksum file and gets no warning. |
| `CHECKSUM_MISSING_LOCKED` | `raeva sync --frozen` checked a `raeva.lock` that marks files as missing a checksum file at a repository it records for them, and `--allow-missing-checksums` was not passed again. The pins still check the bytes. `context.files` lists the repository paths. |
| `CI_CHECK_MISSING` | A `raeva doctor` check: no CI file at the git root runs `raeva sync --frozen`, setup-raeva with `check: true`, or `raeva mvn`, which makes the same check. A snippet gives the command. |
| `CLASSIFIER_CHECKSUM_MISSING` | `raeva export-m2` skipped a sources or Javadoc jar with no published checksum. |
| `CLASSIFIER_NOT_STORED` | `raeva export-m2 --offline`, `--dry-run` or `--plan-json` skipped a sources or Javadoc jar the store does not hold intact: no earlier export downloaded it, the repository does not have it, or the stored file is damaged. |
| `CLEARTEXT_AUTH` | Credentials went over plain HTTP to a non-loopback host. |
| `CREDENTIAL_DROPPED` | A `settings.xml` password could not be decrypted and was dropped. `context.entry_kind` (`server` or `proxy`) and `context.entry_id` name the entry, and `context.reason` says why. A `<server>` with a username whose password was dropped gives no credential for its id unless it has a bearer token ([Authentication](authentication.md)). |
| `DATABASE_RECREATED` | The store index or the metadata cache was damaged or was not an SQLite database, as a partial CI cache restore can leave it, or an older raeva wrote it, so `raeva` deleted it and started a new one. `context.path` names it. A damaged or older file that another raeva process has open is recreated once that process closes it. raeva waits about 2 s for that, and otherwise fails and names the file. Stored files are still checked against `raeva.lock`; what the lost entries held is hashed or downloaded again. |
| `DUPLICATE_DEPENDENCY` | In the Maven 3.9 mode, the project's POM or a parent it reads through `<relativePath>` declares a dependency or managed dependency twice, in a profile too, which Maven 3.9 warns of in the same words and builds with the last declaration. Once per POM, and not shown with `--quiet`, as `mvn -q` does not show it. The Maven 3.10 mode refuses the POM, as Maven 3.10 does. |
| `ENV_VALUE_IN_LOCKFILE` | A `raeva.lock` field holds the value of an allowlisted environment variable. |
| `ENV_VAR_HIDDEN` | A POM reads an environment variable other than `JAVA_HOME` and `PWD` that is set, as `${env.NAME}`, `${NAME}` in the model, or an `env.NAME` activation of a profile that matters to resolution, and that `allow_env_substitution` does not list, so `raeva` treats it as unset where Maven reads its value. `context.variable` names it, and `context.pom` the coordinate of the POM where known; the value is never shown. The activation of a profile that changes nothing raeva resolves warns of nothing. Allow it in `[security] allow_env_substitution` in `config.toml` if the value may be public; this is part of `raeva.lock`'s configuration, so set it on every machine that syncs, or on none. |
| `EXPORT_LOSING_RANGE_VERSIONS` | Version ranges that lose mediation name no version `raeva export-m2` lists otherwise. Into a repository of its own it lists the lowest version a repository listed for each under that repository's ids, so `mvn -o` resolves the ranges, and Maven warns that their POMs are missing; into the shared local repository it lists none. `context.coordinates` names the versions and `context.listed` says whether they were listed. See [Offline builds](offline-builds.md). |
| `EXPORT_PERMISSIONS_NOT_SET` | `raeva export-m2` could not make an exported file owner-writable. |
| `EXPORT_PLUGINS_UNCHECKED` | Without `[plugins] lock = true`, `raeva export-m2` could not read the modules' build plugins and extensions offline, so for that platform it did not check those without a version, whose artifacts it otherwise refuses to list (exit 3) when the lock records no `<release>` for them. `context.platform` names the platform and `context.reason` the error. See [Offline builds](offline-builds.md#offline-maven-builds). |
| `EXPORT_REPOSITORY_ID_GUESSED` | `raeva.lock` records no repository id for some origins, so `raeva export-m2` labelled their files `central` in `_remote.repositories`. `mvn -o` rejects such a file where it reads it under another id. `context.origins` names the origins, with credentials redacted. See [Offline builds](offline-builds.md#repository-ids). |
| `EXPORT_REPOSITORY_ID_UNUSABLE` | `raeva export-m2` wrote no version list under some repository ids `mvn -o` may read: ids no file name can carry, or ids a project POM or a parent it inherits from spells with an expression the lineage's properties do not resolve. `mvn -o` may then resolve a range, `SNAPSHOT`, `RELEASE` or `LATEST` from another build's list under them. `context.ids` names them. See [Offline builds](offline-builds.md#repository-ids). |
| `EXPORT_SHARED_REPOSITORY` | `raeva export-m2` wrote into the Maven local repository other builds share, so it removed no metadata and `mvn -o` there is not a locked build. `context.m2_path` names it. See [Offline builds](offline-builds.md#a-repository-of-its-own). |
| `EXPORT_SYSTEM_SCOPED_SKIPPED` | `raeva export-m2` skipped `system` dependencies. Their files are not in the store. |
| `EXPORT_UNFINISHED` | An earlier `raeva export-m2` into the local repository did not finish, as its `.raeva-export-unfinished` file shows. `context.m2_path` names the repository, and `context.repaired` is true when this export repaired it; under `--dry-run` it is false. See [Offline builds](offline-builds.md). |
| `EXPORT_WARNING` | An export warning this `raeva` has no specific code for. |
| `FETCHED_POM_REPO_REFUSED` | A parent POM from a repository declared a repository that is not HTTP or HTTPS. `raeva` ignored it. |
| `FROZEN_CHECK_FAILED` | `raeva sync --build` ended with the check `raeva sync --frozen` makes of the `raeva.lock` it wrote, and that check refused it: a raeva defect, or a build whose inputs change as it runs. The message gives the check's first line. The sync's exit status is unchanged, but CI's `raeva sync --frozen` and `raeva mvn` would refuse this lock too. |
| `FROZEN_RESOLUTION_FAILED` | `raeva lock verify --download` could not resolve `raeva.lock` again as `raeva sync --frozen` does, so `raeva --offline sync --frozen` fails until it can. The message gives the error; the command still checks and repairs the store as the lock is written. |
| `GC_LOCK_UNREADABLE` | `raeva store gc` could not read the `raeva.lock` of a project that used the store, such as one with a merge conflict or another schema, so the files of the project's last recorded use stay. |
| `GLOBAL_SETTINGS_UNREAD` | `raeva sync --build` or `raeva mvn` found that the `conf/settings.xml` of the Maven home the launcher runs sets more than the stock file, named by kind and id, which Maven reads as the global settings and raeva does not. |
| `HOST_JDK_JAVA4SHELL` | A `raeva doctor` check of the JDK `mvn` runs: on an x86-64 CPU with avx512f, avx512bw, avx512vbmi and bmi2, a JDK of 17.0.6 or later whose `release` file does not name OpenJ9 and has a `JAVA_VERSION_DATE` before 2026-11-17 may be affected by CVE-2026-114938 (Java4Shell), unless it carries that day's security update. `warn` with such a date, `info` without one, and `info` when the options of the JVM `mvn` starts already turn the intrinsic off with `-XX:-UseBASE64Intrinsics` or `-XX:UseAVX=` 0 to 2: `.mvn/jvm.config`, `MAVEN_OPTS`, `MAVEN_DEBUG_OPTS` and `_JAVA_OPTIONS`, the last option that sets a flag winning. The details say to update the JDK or add `-XX:-UseBASE64Intrinsics` to `MAVEN_OPTS` or `.mvn/jvm.config`, or, when it is off, name the option ([Java4Shell](ci.md#java4shell)). |
| `HOST_JDK_NOT_LOCKED` | A `raeva doctor` check: `raeva.toml` sets `[lock] jdks` and lists no JDK that matches this one, or this JDK's version is unknown, so `raeva sync --frozen` fails here. The details say which JDK to use or what to add to `[lock] jdks`. |
| `HOST_PLATFORM_NOT_LOCKED` | A `raeva doctor` check: `raeva.lock` records no section for this machine's OS and architecture, or no platform at all, so `raeva sync --frozen` and `raeva export-m2` fail here. The details name the `raeva sync --platforms` command that adds it. |
| `HOST_PLATFORM_ONLY` | A `raeva doctor` check: `raeva.lock` records only this machine's OS and architecture, so `raeva sync --frozen` fails on any other. The details name a `raeva sync --platforms` command ([CI](ci.md)). |
| `HTTP_REPO_BLOCKED` | A repository a POM or a `settings.xml` profile declares uses plain HTTP to a host other than `localhost` or `127.0.0.1`, and nothing in your configuration names its URL or serves it through a mirror that is not blocked, so it was ignored, as Maven's default HTTP blocker does; or the Maven 3.10 Central a `-D`, `MAVEN_REPO_CENTRAL` or `.mvn/jvm.config` gives does, and no mirror serves it. Reported for the project and its parents, and for a dependency's POM only with `-v`: a dependency that only such a repository has fails with an error that names it. See [Configuration](configuration.md). |
| `ID_CREDENTIAL_WITHHELD` | An id credential was not sent to a repository whose URL its `[[auth]]` entry's `urls` do not list, a `config.toml` entry with an id and no `urls` to an origin other than those at which your `config.toml` declares that id, or to a repository a fetched POM declares, on an origin neither your configuration nor the project's POMs name, or, in the Maven 3.10 mode, a `settings.xml` username and password to an origin Maven's credential scope does not bind to the id, or to a repository a dependency's POM declares, while collecting the dependencies below it, or a `config.toml` entry to a plain `http://` request through a proxy of a settings file the checkout selects ([Authentication](authentication.md#precedence)). |
| `JAVA_VERSION_DEFAULTED` | A POM, a `settings.xml` profile, a `.mvn/maven.config` value or the version check of a plugin without a version reads `java.version` where it can change resolution, and neither the `release` file of the JDK (`JAVA_HOME`, else the `java` on `PATH`) nor `JAVA_VERSION` names a version, so `raeva` used 17. `context.pom` names the POM when a POM profile condition read it. Where the read changes what is locked, the run fails with `JDK_VERSION_UNNAMED` instead, without this warning. Set `JAVA_HOME`, or list the JDKs in `[lock] jdks`. |
| `JDK_NOT_LOCKED` | `raeva sync` ran on a host JDK that matches no entry in `[lock] jdks`, or whose version neither a `release` file nor `JAVA_VERSION` names. It resolved the listed JDKs. |
| `LISTING_REPO_SKIPPED` | A version range, `RELEASE` or `LATEST`, or the version or prefix of a plugin, was resolved without a repository that failed, other than with a 404 or a failure reported by `AUTH_FALLBACK` or `REPOSITORY_FALLBACK`, while another repository answered. |
| `LOCKFILE_REGENERATED` | `raeva sync` replaced a `raeva.lock` it cannot read, such as an older schema or one with merge conflict markers, keeping the platforms it names and the pins of each side and of the `raeva.lock` at git `HEAD`, or no pins under `--update`. The message says whether the change list compares with the `raeva.lock` at git `HEAD`, or why it cannot and compares with the pins kept. For an older schema it names the release that wrote it. A schema 11 lock at `HEAD` can still supply the change list. |
| `LOCK_MERGE_DISABLED` | A `raeva doctor` check: a `.gitattributes` line marks `raeva.lock` `-merge` or `binary`, which keeps git from merging it ([CI](ci.md#merge-the-lock)). |
| `LOCK_NOT_MARKED_GENERATED` | A `raeva doctor` check, as `info`: no `.gitattributes` marks `raeva.lock` `linguist-generated`. A snippet gives the line. |
| `LOCK_UNREADABLE` | A `raeva doctor` check: `raeva.lock` does not read, for example after a merge left conflict markers in it, so `raeva sync --frozen` fails. The details give the error and what to do, as `raeva sync --frozen` does: run `raeva sync`, which regenerates it; for a lock too large or not UTF-8, delete it and run `raeva sync`; for a lock of a newer schema, upgrade `raeva`. |
| `LOW_DISK_SPACE` | Less than 100 MiB free on the store volume. |
| `METADATA_CHECKSUM_MISMATCH` | `maven-metadata.xml` still mismatched its checksum after a second download, and the repository's checksum policy accepted it. |
| `MVN_REPOSITORY_LEFT` | `raeva mvn` could not remove the local repository of its run, as when a plugin left a directory it may not write; it is in the cache directory as `mvn-*`, to delete by hand. |
| `OLDER_LOCK_BASELINE` | `lock diff`, `lock check-versions --base` or `vuln --baseline` compared the recorded entries of a [0.7.0 base](ci.md#upgrade-from-070). Its `context.schema_version` is 11. The base may omit support POMs for rejected versions and core extension roles. |
| `PLATFORM_DROPPED` | `raeva sync --platforms` dropped an unselected platform whose pins no longer match. The warning names the command that restores it. |
| `PLATFORM_FALLBACK` | No lock section matches this machine's platform and JDK, and no `--platform` or `--jdk` was given. The command used another section from the lock. |
| `PLUGINS_NOT_LOCKED` | A `raeva doctor` check, as `info`: `raeva.lock` holds no plugin tables, so it does not pin Maven plugins or what they fetch, and pins a module's build extensions only when it resolves a dependency type Maven's core does not define, or there is no `raeva.lock` yet; `raeva sync --build test` locks them, writing `[plugins] lock = true` and `[lock] maven` into `raeva.toml` ([Locked plugins](offline-builds.md#locked-plugins)). |
| `PLUGIN_TABLES_STALE` | A `raeva doctor` check: `raeva.toml` sets `[plugins] lock = true` and a platform of `raeva.lock` has no plugin tables, or `raeva.toml` does not set it and `raeva.lock` holds some, or `[plugins] record` is set and an OS and architecture of `raeva.lock` has no recording of that build, so `raeva sync --frozen` fails until `raeva sync` rewrites the lock, online on that OS for a recording. |
| `POLYGLOT_MAVEN` | A `raeva doctor` check: `.mvn/extensions.xml` loads a Maven Polyglot extension, or the project has a polyglot POM such as `pom.yaml` and no `pom.xml`. `raeva` reads `pom.xml` files only. |
| `POM_PROBLEM` | Invalid POM, unreadable local parent, a scope of a project dependency or managed dependency that Maven's validator does not know, which Maven warns of in the same words and builds with, in the Maven 3.9 mode a repository id of the project's effective model that is `local` or holds one of `\/:"<>|?*`, which Maven 3.10 refuses, or, in the Maven 3.10 mode, version or snapshot metadata with a version, timestamp or plugin name that Maven 3.10 refuses, such as one with `/`, `\`, `:` or a control character. `raeva` drops that POM's dependencies, looks the parent up in the repositories, or takes no version from that metadata, so a `-SNAPSHOT` no other repository names a build of stays at its base version. An invalid dependency POM is reported only when the resolution selects its version, not for each version a range reads. |
| `PROFILE_NOT_FOUND` | A profile id that `-P`, `.mvn/maven.config`, `raeva.toml`, `config.toml` or `settings.xml` `<activeProfiles>` requests is not the id of a profile any reactor POM or its parents activates, nor of a `settings.xml` profile, so it activates nothing, as Maven warns. A project with a parent POM that is not in the reactor gets no warning, since that parent may have the profile. |
| `PROJECT_LOCAL_REPOSITORY_IGNORED` | `raeva export-m2` ignored `local_repository` in the project `raeva.toml`, `-Dmaven.repo.local` in `.mvn/maven.config`, or `<localRepository>` in a settings file `.mvn/maven.config` names with `-s`. |
| `PROJECT_REPO_URL_FROM_FETCHED_POM` | A project POM repository URL reads a value from a fetched POM, so the repository has that POM's trust ([Repositories and mirrors](configuration.md#repositories-and-mirrors)). |
| `PROJECT_SECURITY_WIDENING_IGNORED` | Project `raeva.toml` set `[security]` wider than the user `config.toml`. That part was ignored. |
| `RECORDED_BUILD_FOLLOWS_MAVEN` | Before the build `[plugins] record` names starts, where the sync withheld a credential or gave a repository a fetched POM's trust: that build is a Maven build under Maven's rules, which runs the plugins of the project and its parent POMs online with your settings, and Maven may send a credential raeva withheld ([Locked plugins](offline-builds.md#locked-plugins)). Printed on stderr when the build starts; with `--json` it comes in the envelope, after the build. `context.repositories` names the repository ids, when known. |
| `REPOSITORY_FALLBACK` | A later repository served files after an earlier repository failed in a way the search passes over: it was unreachable or timed out connecting, answered a status other than 401, 403 and 404 that raeva does not retry, sent an answer too large, or was refused a redirect or address. One warning per repository pair names an example coordinate, the reason and the serving repository, and counts further files. Check the connection (VPN) or repository before committing `raeva.lock`. `context` holds `skipped`, `skipped_endpoint`, `serving`, `serving_endpoint`, `reason`, `coordinate` and an example `file`, and `checked` when it comes from the check of `raeva mvn`, which is made again on each run, or `restored` when a file restored under an earlier full check came from there, which check stands. When every attempt to reach the skipped repository timed out connecting and its host never answered in the run, `waited_seconds` gives the time the run spent waiting for that host, until a request wrote it off, and `waited_host` the host (scheme, host and port). Warnings with the same `waited_host` give one wait the repositories on that host shared: count it once. |
| `REPOSITORY_IGNORED` | A POM repository has a URL that is not `http`, `https` or `file` and no mirror serves it, such as `bundle:` or, in the Maven 3.9 mode, `symlink+file:`. Maven skips it too: its requests fail and the search goes on. Also a fetched POM's repository that the transitive policy admits but raeva does not read: its layout is not `default` and no mirror serves it, as Maven reaches it only through one, or its `file:` URL takes a value raeva does not read. `context.repository` names its id, and `context.declared_by` the declaring POM, when known. |
| `REPO_URL_BACKSLASH` | A fetched POM's `http` or `https` repository URL has a `\` in it, which Maven's HTTP transport refuses, so each request to it fails in Maven and the search goes on. Ignored. In the Maven 3.9 mode, a `\` after the port of one raeva admits fails the sync once a search reaches the repository, as Maven 3.9 fails the build. `context` holds `repository` and `declared_by`. |
| `REPO_URL_SECRET_REFUSED` | A fetched POM's repository URL has userinfo, a query, or a fragment, or the value of an input named like a secret in its path, or its id holds such a value (see [Configuration](configuration.md#repositories-and-mirrors)), which may hold a credential. Ignored, so `raeva` resolves without that repository, and the URL is not shown, nor an id that holds the value. `context` holds `repository` (the id) and `declared_by` (the declaring POM, when known). |
| `SETTING_IGNORED` | An unusable setting was ignored: an environment variable such as `RAEVA_MAX_ARTIFACT_SIZE`, `RAEVA_HOME`, `SSL_CERT_FILE`, or `SSL_CERT_DIR` with a value `raeva` cannot use; `settings-security.xml` that is not valid XML or that `raeva` cannot read; a `settings.xml` proxy protocol other than `http`, `https`, or `all`, or a proxy `<port>` that is not a number, read as 0 as Maven reads it; a `settings.xml` repository or mirror URL that does not parse or is not `http`, `https` or `file`, which Maven skips too unless a mirror serves the repository; a `<mirrorOf>` pattern Maven does not know; or `-pl`, `-am`, `-amd`, `-rf` or `-N` in `.mvn/maven.config`, `MAVEN_ARGS`, or a `MAVEN_CONFIG` a Maven Wrapper script passes, since `raeva` locks the whole reactor; or, in the Maven 3.10 mode, a remote repository prefixes file without the `## repository-prefixes/2.0` header. `context.env` names the variable. |
| `SHA256_FILE_MISMATCH` | A file did not match its `.sha256` while its `.sha1`, or its `.md5` without one, the file Maven checks, did, so raeva used it under any checksum policy; metadata only after a second download ([Checksum policy](configuration.md#checksum-policy)). `context` has the `repository_url` and the `path`. |
| `SHA256_UNANSWERED` | A repository did not answer a request for a `.sha256` file, or did not send its body, within the network `timeout`, so for the rest of the run raeva asked it for no `.sha256` file before the `.sha1` and accepted its files on a matching `.sha1`, as Maven does; a file whose `.sha1` does not match, or holds no digest, still has its `.sha256` asked for ([Checksum policy](configuration.md#checksum-policy)). One warning per repository: `context` has the `repository_url`. |
| `STORE_FILE_REFETCHED` | A stored file was missing, though the store's index lists it, or did not match its checksum, and was downloaded again. Every mode reports it, including `--frozen`. |
| `SYSTEM_SCOPE` | A `system` dependency names a local file; for a plugin's dependency, which `raeva.lock` does not pin, it names the plugin too. |
| `TRANSITIVE_REPO_DROPPED` | A repository dependency POMs declare was ignored. Not reported for Maven Central, which is searched anyway, or for a snapshot-only repository that a release POM declares. One warning per repository: `context` holds `url` (redacted) and `declared_by`, the POMs that declare it, sorted. See `security.transitive_repository_allowlist` in [Configuration](configuration.md). |
| `UNTRUSTED_CLASSIFIER_ORIGIN` | `raeva export-m2` skipped a sources or Javadoc jar whose recorded origin no configured repository or mirror names and no project POM declares at a URL raeva works out without reading a fetched parent. |
| `VEX_STATEMENT_UNUSED` | A `--vex` statement matched no finding (`raeva vuln`) or no dependency (`raeva sbom`), for example because the dependency changed version, and every module it names, in any version, was covered. `context` has `path`, `statement` and `vulnerability`. |
| `WEAK_HASH_FALLBACK` | No SHA-256 was published, so `raeva` verified with SHA-1 or, failing that, MD5. One warning per run: for several files, `context` has the `count` and one example `path`. |
| `WRAPPER_MAVEN_NOT_LOCKED` | A plain `raeva sync` of a project with `[plugins] lock = true` locked the plugins for another Maven release than `.mvn/wrapper/maven-wrapper.properties` names, as after a Maven Wrapper update, so `raeva mvn` with the wrapper refuses the lock (exit 7) until `raeva sync --build <phase>` locks the build for that release. |
