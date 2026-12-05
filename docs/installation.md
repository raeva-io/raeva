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
for the install script and the Windows installer command.

With Rust 1.89 or newer, `cargo binstall raeva` installs a prebuilt binary
and `cargo install --locked raeva` builds from source. This candidate is
not on crates.io, so both install 0.6.1.

## An `rv` alias

The command is `raeva`. Raeva does not install an `rv` command, since other
tools use that name. To type `rv` anyway, add `alias rv=raeva` to your shell
profile, or link it into a directory on your `PATH`:

```bash
ln -s "$(command -v raeva)" ~/.local/bin/rv
```
