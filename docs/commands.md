# Commands, options and exit codes

## Commands

| Command | Description |
| --- | --- |
| `raeva try` | Preview dependencies, multiple versions and SNAPSHOTs without writing project files. Uses your configured repositories and local store. Pass `--platforms linux-x86_64,macos-aarch64` to preview other targets. |
| `raeva sync` | Resolve dependencies and write `raeva.lock`. Use `--frozen` to check it, `--offline` to use the store or `--update` to refresh pins. See [build and bot options](#build-and-bot-options). |
| `raeva mvn <args>` | Check `raeva.lock`, then run the project's Maven offline on a copy of the locked files; exits with Maven's status |
| `raeva export-m2` | Export the locked artifacts to the Maven local repository |
| `raeva tree` | Show the dependency tree from `raeva.lock` |
| `raeva why <coord>` | Show the shortest paths that bring a dependency in (`--all` for up to 10,000 paths) |
| `raeva lock info`, `raeva lock verify`, `raeva lock diff` | Show lockfile statistics, check locked artifacts in the store, or compare two locks. `lock diff --check` fails a pull request whose lock changes release bytes or repository origins ([CI recipe](ci.md#check-a-pull-request)). |
| `raeva lock find` | Search local locks across modules, platforms and build plugins. Try `raeva lock find log4j` or `raeva lock find org.slf4j:slf4j-api:2.0.16 ../orders ../billing`. |
| `raeva lock check-versions` | Check exact versions against a list or the team watchlist. Use `--base main.lock` to [prevent new mismatches](ci.md#check-package-versions) during a gradual upgrade. |
| `raeva doctor` | Check how the project fits raeva (Maven mode, extensions, Polyglot, plugin locking, lock platforms, the CI check, `.gitattributes`), that the store is writable, and that the configured repositories, those the project's POMs declare, and with plugin locking the plugin repositories of the POMs and of settings.xml, can be reached with their credentials |
| `raeva vuln` | Scan the locked dependencies against OSV (`--vex` applies OpenVEX statements; `raeva vuln triage` records one) |
| `raeva sbom` | Write a CycloneDX SBOM (`--vex` adds the statements as analyses) |
| `raeva export-checksums` | Write `.mvn/checksums/checksums.sha256` for Maven Trusted Checksums |
| `raeva cloud projects`, `raeva cloud find`, `raeva cloud versions` | List reported projects, find dependencies and compare versions across default branches in raeva Cloud |
| `raeva lock push` | A preview, optional, and the command that writes to raeva Cloud: send the lock's modules and packages to an org's dependency inventory, after `raeva sync --frozen` on the default branch ([CI](ci.md#send-the-inventory-to-raeva-cloud)) |
| `raeva store gc` | Remove the stored files that no project's `raeva.lock` or recent use needs (`--dry-run`, `--keep DAYS`; [what stays](configuration.md#file-locations)) |
| `raeva seed key`, `raeva seed save <dir>`, `raeva seed restore <dir>` | Carry the locked files between CI jobs in a cache, checked against their pins when restored ([CI](ci.md#seed-the-store-and-the-maven-repository)) |

### Build and bot options

- `raeva sync --build test` locks the test build's plugins and writes
  `[plugins]` and `[lock] maven` to `raeva.toml`. Add `--record` to run
  the build and capture plugin downloads.
- `raeva sync --no-build` [refreshes a lock on a bot branch](ci.md#relock-dependency-bot-pull-requests)
  without launching Maven. It refuses projects with `[plugins] record`.
  Resolution can still use the network.

## Options every command takes

Every command accepts `-C <dir>` (`--project-root`), `-v`, `-q`, `--json`,
`--offline`, and Maven's `-s <file>` (`--settings`), `-P <ids>`
(`--activate-profiles`) and `-D <name>=<value>` (`--define`), merged with
`.mvn/maven.config` as `mvn` merges them
([Maven options](configuration.md#maven-options)); `raeva mvn` takes
them after `mvn`, among Maven's arguments, as in `raeva -q mvn -DskipTests
package`. A command that raeva prints for you to run next, in a message or
a JSON field, carries the `-C` you gave, as you wrote it. `raeva vuln`
refuses `--offline`, since it exists to reach the network. Under
`--offline`, `raeva doctor` checks the project and the store and probes no
repository. `raeva <command> --help` lists every option.

A report goes to stdout with its headings, such as `Lockfile diff` and
`Lock check`. Progress and notes go to stderr, and the warnings, the
`error:` line and its suggestions follow the report there once stdout is
flushed, so both streams read in order in one log (`2>&1`). `-q` silences
the notes, not the report. With `--json` the envelope is all of stdout
([JSON output](json-output.md)).

## Exit codes

`raeva` exits 0 on success, 1 for a general error, 2 for a usage error, 3 for
configuration and credential errors, 4 for network errors, 5 when resolution
fails, 6 when `raeva` could not start, 7 when `raeva.lock` is out of date, 8
when some `raeva doctor` checks pass and others fail, 9 when a download does
not match its published checksum, 129 on SIGHUP, 130 on Ctrl-C, and 143 on
SIGTERM. `raeva vuln` exits 1 when a finding meets
`--fail-on` (default `high`).
[JSON output](json-output.md#exit-codes) lists every code; with `--json`,
a failed command also prints a stable error `code` and its suggestions as
`hints`.
