# Installation

The [release archives](https://github.com/raeva-io/raeva/releases) include
one native `raeva` executable each. Select the archive for your OS and CPU.

| System | Target suffix |
| --- | --- |
| Linux x86_64 with glibc | `x86_64-unknown-linux-gnu` |
| Linux aarch64 with glibc | `aarch64-unknown-linux-gnu` |
| Alpine or other musl Linux, x86_64 | `x86_64-unknown-linux-musl` |
| Alpine or other musl Linux, aarch64 | `aarch64-unknown-linux-musl` |
| macOS Intel | `x86_64-apple-darwin` |
| macOS Apple silicon | `aarch64-apple-darwin` |
| Windows x86_64 | `x86_64-pc-windows-msvc` |

Linux and macOS archives use `.tar.gz`, and the Windows archive `.zip`.
Windows also has an `.msi` installer.
Download the archive and its checksum file from the same release, verify the
checksum, extract it, and put `raeva` in a directory on `PATH`. Run `raeva --version` to check it.

The glibc builds need glibc 2.34 or newer. The musl builds link the C
runtime statically and also run on glibc Linux, including older ones.
TLS still reads the system certificate store. Install your distribution's
`ca-certificates` package, including in Alpine containers.

On GitHub Actions, setup-raeva selects musl on Alpine and other musl
containers. Pin the raeva version in CI. See the [README](../README.md#quick-start)
for the install script, Homebrew, and the Windows installer command.

`cargo binstall raeva` installs a prebuilt binary. To build from source,
run `cargo install --locked raeva` with Rust 1.89 or newer. The
[toolchain file](../rust-toolchain.toml) pins the compiler for release builds.

## Maven

`raeva sync --build` and `raeva mvn` run the project's own Maven:
`./mvnw` when the project has a Maven Wrapper, else `mvn` on `PATH`,
unless `[plugins] mvn` in `raeva.toml` names another launcher. They need
Maven 3.9.1 or a later 3.9 release, or 3.10: `raeva sync --build` refuses
3.9.0, 3.8 and Maven 4 (exit 3). Ubuntu 24.04's and Debian 12's `maven`
package is 3.8.7. In a project without a wrapper, add one that runs a
release raeva locks, and commit it:

```bash
mvn wrapper:wrapper -Dmaven=3.9.16
```

Without `-Dmaven`, `mvn wrapper:wrapper` writes a wrapper for the Maven
that runs it, 3.8.7 here, which raeva refuses the same way. The wrapper
downloads its Maven on its first run, which needs the network. A Maven 3.9
or 3.10 from [maven.apache.org](https://maven.apache.org/download.cgi)
first on `PATH` works too. [Maven line and
release](configuration.md#maven-line-and-release) says which release raeva
resolves as.

## An `rv` alias

The command is `raeva`. Raeva does not install an `rv` command, since other
tools use that name. To type `rv` anyway, add `alias rv=raeva` to your shell
profile, or link it into a directory on your `PATH`:

```bash
ln -s "$(command -v raeva)" ~/.local/bin/rv
```
