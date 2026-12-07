use std::fs;
use std::path::Path;

use super::{RunDir, sweep};

/// A run that died: its directory and owner file stay, held by no one.
fn dead_run(parent: &Path, prefix: &str) -> std::path::PathBuf {
    let mut run = RunDir::create(parent, prefix).unwrap();
    drop(run.owner.take());
    run.path().to_path_buf()
}

/// Make a FIFO at `path`, which rustix cannot on Apple targets.
#[cfg(unix)]
fn mkfifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    #[allow(unsafe_code)]
    let made = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = (fs::read_dir(dir).unwrap())
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_run_directory_goes_with_its_owner_file() {
    let parent = tempfile::tempdir().unwrap();
    let run = RunDir::create(parent.path(), "mvn-").unwrap();
    let name = run
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(names(parent.path()), [name.clone(), format!("{name}.lock")]);
    fs::create_dir_all(run.path().join("repository/a")).unwrap();
    fs::write(run.path().join("repository/a/f"), "x").unwrap();
    run.close().unwrap();
    assert!(names(parent.path()).is_empty());
}

/// A sweep removes what a dead run left, unread, and leaves a live run's
/// directory and what no run made.
#[test]
fn a_sweep_removes_only_what_no_live_run_owns() {
    let parent = tempfile::tempdir().unwrap();
    let live = RunDir::create(parent.path(), "mvn-").unwrap();
    fs::write(live.path().join("f"), "live").unwrap();
    let dead = dead_run(parent.path(), "mvn-");
    fs::create_dir_all(dead.join("repository/a")).unwrap();
    fs::write(dead.join("repository/a/f"), "dead").unwrap();
    // Reading it would wait for a writer.
    #[cfg(unix)]
    mkfifo(&dead.join("repository/fifo"));
    let trace = dead_run(parent.path(), "plugin-trace-");
    let other = dead_run(parent.path(), "other-");

    let swept = sweep(parent.path(), &["mvn-", "plugin-trace-"], None);
    assert!(swept.left.is_empty(), "{:?}", swept.left);
    let mut removed = swept.removed;
    removed.sort();
    let mut expected = vec![dead.clone(), trace.clone()];
    expected.sort();
    assert_eq!(removed, expected);
    for gone in [&dead, &trace] {
        assert!(fs::symlink_metadata(gone).is_err(), "{}", gone.display());
        assert!(fs::symlink_metadata(gone.with_extension("lock")).is_err());
    }
    assert_eq!(fs::read_to_string(live.path().join("f")).unwrap(), "live");
    assert!(other.is_dir());
    live.close().unwrap();
}

/// Links in a dead run's directory go, and what they lead to stays.
#[test]
fn a_sweep_follows_no_link_out_of_a_directory() {
    let parent = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("kept");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("f"), "outside").unwrap();
    let dead = dead_run(parent.path(), "mvn-");
    fs::hard_link(target.join("f"), dead.join("hard")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, dead.join("dir-link")).unwrap();
        std::os::unix::fs::symlink(target.join("f"), dead.join("file-link")).unwrap();
        // The directory's own name, a link out.
        let named = dead_run(parent.path(), "mvn-");
        fs::remove_dir(&named).unwrap();
        std::os::unix::fs::symlink(&target, &named).unwrap();
    }
    let swept = sweep(parent.path(), &["mvn-"], None);
    assert!(swept.left.is_empty(), "{:?}", swept.left);
    assert!(
        names(parent.path()).is_empty(),
        "{:?}",
        names(parent.path())
    );
    assert_eq!(names(&target), ["f"]);
    assert_eq!(fs::read_to_string(target.join("f")).unwrap(), "outside");
}

/// A child given the owner file keeps the directory owned after its parent
/// lets go, until it exits, though it redirects the descriptors a script
/// uses.
#[test]
fn a_child_that_outlives_its_run_keeps_the_directory() {
    let parent = tempfile::tempdir().unwrap();
    let mut run = RunDir::create(parent.path(), "mvn-").unwrap();
    let inherited = run.inherit().unwrap();
    let mut command = match cfg!(windows) {
        true => {
            let mut ping = std::process::Command::new("ping");
            ping.args(["-n", "60", "127.0.0.1"]);
            ping
        }
        false => {
            let mut sh = std::process::Command::new("sh");
            sh.args([
                "-c",
                "exec 3>&1 4<&0 5>&- 6>&- 7>&- 8>&- 9>&-; echo started; exec sleep 60",
            ]);
            sh
        }
    };
    /// Stopped however the test ends.
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Child(
        command
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    drop(inherited);
    // Past the redirections, the script's own descriptors.
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.0.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    drop(run.owner.take());
    let dir = run.path().to_path_buf();
    drop(run);

    let swept = sweep(parent.path(), &["mvn-"], None);
    assert!(
        swept.removed.is_empty() && swept.left.is_empty(),
        "{swept:?}"
    );
    assert!(dir.is_dir());
    drop(child);
    assert_eq!(sweep(parent.path(), &["mvn-"], None).removed, [dir]);
    assert!(names(parent.path()).is_empty());
}

/// A name Windows would read as another run's, with a trailing dot or as a
/// short name, is left alone.
#[cfg(unix)]
#[test]
fn a_sweep_leaves_a_name_windows_reads_as_another() {
    let parent = tempfile::tempdir().unwrap();
    for alias in ["mvn-a.", "mvn-a~1"] {
        fs::create_dir(parent.path().join(alias)).unwrap();
        fs::write(parent.path().join(format!("{alias}.lock")), "").unwrap();
    }
    let swept = sweep(parent.path(), &["mvn-"], None);
    assert!(
        swept.removed.is_empty() && swept.left.is_empty(),
        "{swept:?}"
    );
    assert_eq!(
        names(parent.path()),
        ["mvn-a.", "mvn-a..lock", "mvn-a~1", "mvn-a~1.lock"]
    );
}

/// Runs that start and sweep at once each keep their own directory.
#[test]
fn runs_at_once_keep_their_directories() {
    let parent = tempfile::tempdir().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..40 {
                    let run = RunDir::create(parent.path(), "mvn-").unwrap();
                    fs::write(run.path().join("f"), "x").unwrap();
                    let swept = sweep(parent.path(), &["mvn-"], None);
                    assert!(!swept.removed.contains(&run.path().to_path_buf()));
                    assert_eq!(fs::read_to_string(run.path().join("f")).unwrap(), "x");
                    run.close().unwrap();
                }
            });
        }
    });
    sweep(parent.path(), &["mvn-"], None);
    assert!(
        names(parent.path()).is_empty(),
        "{:?}",
        names(parent.path())
    );
}

/// Where every lock is granted, a second open's lock is not refused, as it
/// is not where no lock is held at all.
#[cfg(unix)]
#[test]
fn a_run_tells_whether_its_lock_excludes() {
    let parent = tempfile::tempdir().unwrap();
    let run = RunDir::create(parent.path(), "mvn-").unwrap();
    assert!(run.excludes());
    let free = parent.path().join("mvn-free00.lock");
    std::fs::write(&free, "").unwrap();
    assert!(!super::excluded(&free).0);
}

/// Where a driver ignores share modes, a second open with no sharing is not
/// refused, as it is not where the file's only handle has no access that
/// share modes cover, or where no handle is open at all.
#[cfg(windows)]
#[test]
fn a_run_tells_whether_its_open_excludes() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let parent = tempfile::tempdir().unwrap();
    let run = RunDir::create(parent.path(), "mvn-").unwrap();
    assert!(run.excludes());
    let free = parent.path().join("mvn-free00.lock");
    fs::write(&free, "").unwrap();
    assert!(!super::excluded(&free));
    let _unshared = (fs::OpenOptions::new())
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(&free)
        .unwrap();
    assert!(!super::excluded(&free));
}
