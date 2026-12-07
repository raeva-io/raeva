//! A clean copy of the checkout for a recorded build: a clone of its
//! commit, with the files git tracks and would track as they are in the
//! work tree, and without what git ignores, such as `target/` and the tools
//! an earlier build left, which could keep the build from downloading what
//! a build in a fresh clone downloads.

use std::path::{Path, PathBuf};

use crate::error::{CliError, Result};

/// Copy the git work tree that holds `project_root` into `into`, and
/// return the project directory in the copy; `None` where `project_root`
/// is in no git work tree, or git cannot list it. The copy is a clone that
/// borrows the work tree's objects, as plugins such as a commit-id plugin
/// read `.git`, with the work tree's files over its own.
pub(super) async fn copy(project_root: &Path, into: &Path) -> Result<Option<PathBuf>> {
    let git = |dir: &Path, args: &[&str]| {
        let mut command = tokio::process::Command::new("git");
        // A variable a git hook exports, such as GIT_INDEX_FILE, would
        // point the copy's git at the work tree's own files.
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(|name| name.starts_with("GIT_")) {
                command.env_remove(name);
            }
        }
        command
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        command
    };
    let Ok(top) = git(project_root, &["rev-parse", "--show-toplevel"])
        .output()
        .await
    else {
        return Ok(None);
    };
    if !top.status.success() {
        return Ok(None);
    }
    let Some(top) = os_path(top.stdout.strip_suffix(b"\n").unwrap_or(&top.stdout)) else {
        return Ok(None);
    };
    let (Ok(top), Ok(root)) = (
        std::fs::canonicalize(&top),
        std::fs::canonicalize(project_root),
    ) else {
        return Ok(None);
    };
    let Ok(inside) = root.strip_prefix(&top) else {
        return Ok(None);
    };
    let listed = git(
        &top,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )
    .output()
    .await;
    let listed = match listed {
        Ok(listed) if listed.status.success() => listed.stdout,
        _ => return Ok(None),
    };
    // A work tree without a commit, or a git that cannot clone it, gets a
    // copy of the files alone.
    let cloned = git(&top, &["clone", "-q", "--shared", "--no-checkout", "."])
        .arg(into)
        .stdout(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success());
    for name in listed.split(|&b| b == 0).filter(|name| !name.is_empty()) {
        let Some(relative) = os_path(name) else {
            continue;
        };
        let relative = relative.as_path();
        if relative.is_absolute()
            || (relative.components()).any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            continue;
        }
        copy_entry(&top.join(relative), &into.join(relative), &top, into)?;
    }
    if cloned {
        let _ = git(into, &["reset", "-q"]).status().await;
    }
    Ok(Some(rv_fs::plain_path(&into.join(inside))))
}

/// A path git printed: any bytes on Unix, UTF-8 elsewhere.
fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

/// Copy `from`, a file or a link, to `to`; a deleted file, and a
/// directory, such as a submodule's, are left out.
fn copy_entry(from: &Path, to: &Path, top: &Path, into: &Path) -> Result<()> {
    let Ok(meta) = from.symlink_metadata() else {
        return Ok(());
    };
    if meta.is_dir() {
        return Ok(());
    }
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(CliError::io_at(parent))?;
    }
    if meta.file_type().is_symlink() {
        return copy_link(from, to, top, into);
    }
    copy_file(from, to)
}

/// The link `from` again at `to`. One to an absolute path in `top`, the
/// work tree, leads to the same path in `into`, so that the build writes
/// nothing into the work tree through it.
#[cfg(unix)]
fn copy_link(from: &Path, to: &Path, top: &Path, into: &Path) -> Result<()> {
    let mut target = std::fs::read_link(from).map_err(CliError::io_at(from))?;
    if let Ok(inside) = target.strip_prefix(top) {
        target = into.join(inside);
    }
    std::os::unix::fs::symlink(target, to).map_err(CliError::io_at(to))
}

/// The file the link `from` names, copied to `to`, as a link needs a
/// privilege on Windows; a link to a directory is left out.
#[cfg(not(unix))]
fn copy_link(from: &Path, to: &Path, _top: &Path, _into: &Path) -> Result<()> {
    match from.is_file() {
        true => copy_file(from, to),
        false => Ok(()),
    }
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    std::fs::copy(from, to)
        .map(drop)
        .map_err(CliError::io_at(to))
}
