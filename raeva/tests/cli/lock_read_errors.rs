//! Exit codes when raeva.lock cannot be read as a file.

use std::fs;

use crate::common::{assert_status, raeva_command, temp_project, write_empty_pom};

/// An unreadable raeva.lock is a local IO failure (exit 1, code IO), not a
/// configuration problem. Scripts that treat CONFIG as "edit raeva.toml" must
/// not see permission errors there.
#[cfg(unix)]
#[test]
fn an_unreadable_lockfile_exits_1_with_io() {
    use std::os::unix::fs::PermissionsExt;

    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let synced = raeva_command(project.path(), home.path())
        .args(["--quiet", "sync", "--offline"])
        .output()
        .expect("sync");
    assert_status(&synced, 0, "sync");

    let lock = project.path().join("raeva.lock");
    let mut perms = fs::metadata(&lock).expect("meta").permissions();
    perms.set_mode(0o000);
    fs::set_permissions(&lock, perms).expect("chmod");
    // Root, also inside `unshare -r`, reads the file whatever its mode.
    if fs::File::open(&lock).is_ok() {
        eprintln!("skipped: this user reads a file with mode 000");
        return;
    }

    let output = raeva_command(project.path(), home.path())
        .args(["--json", "tree"])
        .output()
        .expect("tree");

    let mut perms = fs::metadata(&lock).expect("meta").permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&lock, perms).expect("restore");

    assert_status(&output, 1, "tree with unreadable lock");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["exit_code"], 1, "{envelope}");
    assert_eq!(envelope["code"], "IO", "{envelope}");
    assert_eq!(envelope["success"], false);
}

/// A raeva.lock cut off mid-entry names the line and says it may be cut
/// off, and the advice is a hint. One a sync cannot read at all, such as a
/// binary file, says to delete it, since a plain sync refuses it too.
#[test]
fn an_unusable_lockfile_says_where_and_what_fixes_it() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let lock = project.path().join("raeva.lock");
    let frozen = || {
        let output = raeva_command(project.path(), home.path())
            .args(["--json", "sync", "--frozen", "--offline"])
            .output()
            .expect("sync --frozen");
        assert_status(&output, 3, "sync --frozen with an unusable lock");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON envelope");
        assert_eq!(envelope["code"], "LOCKFILE_INVALID", "{envelope}");
        envelope
    };

    fs::write(&lock, "schema_version = 2\n\n[[platforms]]\nos").expect("write lock");
    let envelope = frozen();
    let error = envelope["error"].as_str().expect("error");
    assert!(
        error.contains("(line 4, column 3); the file ends there, so it may be cut off"),
        "{error}"
    );
    assert_eq!(
        envelope["hints"],
        serde_json::json!([
            "Run 'raeva sync --update' to regenerate it without its pins, which a plain sync \
             cannot keep, or delete raeva.lock"
        ])
    );
    assert_eq!(
        raeva_command(project.path(), home.path())
            .args(["sync", "--offline"])
            .output()
            .expect("sync")
            .status
            .code(),
        Some(3),
        "a plain sync refuses it"
    );

    fs::write(&lock, b"\x00\x01\xff").expect("write lock");
    let hints = frozen()["hints"].to_string();
    assert!(
        hints.contains("Delete raeva.lock and run 'raeva sync'"),
        "{hints}"
    );
}

/// Every command that reads raeva.lock reports one that does not parse as
/// that, with the parse error and its exit status, `raeva mvn` of a project
/// that does not lock the plugins too.
#[test]
fn every_command_reports_a_lockfile_that_does_not_parse() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let synced = raeva_command(project.path(), home.path())
        .args(["--quiet", "sync", "--offline"])
        .output()
        .expect("sync");
    assert_status(&synced, 0, "sync");
    let lock = project.path().join("raeva.lock");
    let mut text = fs::read_to_string(&lock).expect("lock");
    text.push_str("garbage = [\n");
    fs::write(&lock, text).expect("write lock");
    let run = |args: &[&str]| {
        let output = raeva_command(project.path(), home.path())
            .args([&["--json", "--offline"][..], args].concat())
            .output()
            .expect("raeva");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON envelope");
        (output.status.code(), envelope)
    };
    let (status, frozen) = run(&["sync", "--frozen"]);
    assert_eq!(
        (status, &frozen["code"]),
        (Some(3), &"LOCKFILE_INVALID".into()),
        "{frozen}"
    );
    let out = project.path().join("out");
    let out = out.to_str().expect("UTF-8");
    for args in [
        &["mvn", "test"][..],
        &["tree"],
        &["why", "org.test:x"],
        &["lock", "verify"],
        &["lock", "info"],
        &["export-checksums"],
        &["export-m2", "--dry-run"],
        &["seed", "save", out],
    ] {
        let (status, envelope) = run(args);
        assert_eq!(
            (status, &envelope["code"], &envelope["error"]),
            (Some(3), &frozen["code"], &frozen["error"]),
            "{args:?}: {envelope}"
        );
    }
}

/// A plain sync refuses a raeva.lock it can neither keep the pins of nor
/// read whole as an invalid lock, with what fixes it as a hint, as
/// `sync --frozen` does.
#[test]
fn a_plain_sync_refuses_an_unusable_lockfile_with_a_hint() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let lock = project.path().join("raeva.lock");
    let sync = |contents: &[u8]| {
        fs::write(&lock, contents).expect("write lock");
        let output = raeva_command(project.path(), home.path())
            .args(["--json", "sync", "--offline"])
            .output()
            .expect("sync");
        assert_status(&output, 3, "sync with an unusable lock");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON envelope");
        assert_eq!(envelope["code"], "LOCKFILE_INVALID", "{envelope}");
        assert_eq!(fs::read(&lock).expect("lock"), contents);
        envelope
    };
    for contents in [&b""[..], b"not = [valid toml\n"] {
        let envelope = sync(contents);
        let error = envelope["error"].as_str().expect("error");
        assert!(
            error.starts_with("raeva.lock cannot be used: ")
                && error.contains("a sync cannot keep its pins")
                && !error.contains("Run "),
            "{error}"
        );
        assert_eq!(
            envelope["hints"],
            serde_json::json!([
                "Run 'raeva sync --update' to lock the bytes the repositories serve now, or \
                 delete raeva.lock to start again without its pins"
            ])
        );
    }
    let envelope = sync(b"\x00\x01\xff");
    assert_eq!(
        envelope["hints"],
        serde_json::json!(["Delete raeva.lock and run 'raeva sync'"]),
        "{envelope}"
    );
}

/// A missing raeva.lock is named from the working directory, which in CI is
/// the checkout, and the hint says to create and commit it.
#[test]
fn a_missing_lockfile_is_named_from_the_working_directory() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let output = raeva_command(project.path(), home.path())
        .current_dir(project.path())
        .args(["--json", "sync", "--frozen"])
        .output()
        .expect("frozen");
    assert_status(&output, 3, "frozen without a lock");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["code"], "LOCKFILE_MISSING", "{envelope}");
    assert_eq!(envelope["error"], "lockfile not found: raeva.lock");
    assert!(
        envelope["hints"][0]
            .as_str()
            .is_some_and(|hint| hint.starts_with("Run 'raeva sync' to create it")),
        "{envelope}"
    );

    // A working directory reached through a link, as macOS's /var is.
    #[cfg(unix)]
    {
        let link = home.path().join("checkout");
        std::os::unix::fs::symlink(project.path(), &link).expect("symlink");
        let output = raeva_command(&link, home.path())
            .current_dir(&link)
            .args(["--json", "sync", "--frozen"])
            .output()
            .expect("frozen");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON envelope");
        assert_eq!(envelope["error"], "lockfile not found: raeva.lock");
    }
}

/// Where `raeva sync` cannot create raeva.lock, the error does not say to
/// run it: a directory without a pom.xml is the wrong one, and `lock diff`
/// under a project root that does not exist names that root, as every
/// other command does.
#[test]
fn a_missing_lockfile_sync_cannot_create_does_not_ask_for_a_sync() {
    let (project, home) = temp_project();
    let raeva = |root: &std::path::Path, args: &[&str]| {
        let output = raeva_command(root, home.path())
            .args(args)
            .output()
            .expect("raeva");
        assert_status(&output, 3, &args.join(" "));
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON envelope");
        envelope
    };
    for command in [&["tree"][..], &["sbom"], &["lock", "verify"]] {
        let envelope = raeva(project.path(), &[&["--json"][..], command].concat());
        assert_eq!(envelope["code"], "LOCKFILE_MISSING", "{envelope}");
        assert_eq!(envelope["hints"], serde_json::json!([]), "{envelope}");
    }
    let old = project.path().join("old.lock");
    fs::write(&old, "schema_version = 12\n").expect("write old lock");
    let missing = project.path().join("nowhere");
    let envelope = raeva(&missing, &["--json", "lock", "diff", old.to_str().unwrap()]);
    assert_eq!(envelope["code"], "CONFIG", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains(&format!("project root not found: {}", missing.display())),
        "{envelope}"
    );
}

/// A lock `lock diff` is given that is not the project's own names its
/// path, and no hint has the project's raeva.lock rewritten for it.
#[test]
fn a_lock_diff_input_another_project_holds_is_named_without_a_sync() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let other = tempfile::TempDir::new().unwrap();
    write_empty_pom(&other.path().join("pom.xml"));
    let old = other.path().join("raeva.lock");
    for text in [
        "schema_version = 10\n",
        "schema_version = 12\n[[platforms]\n",
    ] {
        fs::write(&old, text).unwrap();
        let output = raeva_command(project.path(), home.path())
            .args(["--json", "lock", "diff", old.to_str().unwrap()])
            .output()
            .expect("raeva");
        assert_status(&output, 3, text);
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["code"], "LOCKFILE_INVALID", "{envelope}");
        assert!(
            (envelope["error"].as_str().unwrap()).contains(&old.display().to_string()),
            "{envelope}"
        );
        assert!(
            !envelope["hints"].to_string().contains("sync"),
            "{envelope}"
        );
    }
}

/// `--frozen` beside a raeva.lock but no pom.xml is the wrong directory, as
/// for every other command, not a stale lock.
#[test]
fn frozen_without_a_pom_names_the_missing_project_file() {
    let (project, home) = temp_project();
    write_empty_pom(&project.path().join("pom.xml"));
    let synced = raeva_command(project.path(), home.path())
        .args(["--quiet", "sync", "--offline"])
        .output()
        .expect("sync");
    assert_status(&synced, 0, "sync");
    fs::remove_file(project.path().join("pom.xml")).expect("remove pom");
    let output = raeva_command(project.path(), home.path())
        .args(["--json", "sync", "--frozen", "--offline"])
        .output()
        .expect("frozen");
    assert_status(&output, 3, "frozen without pom.xml");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["code"], "PROJECT_FILE_MISSING", "{envelope}");
    assert!(
        envelope["hints"].to_string().contains("-C <dir>"),
        "{envelope}"
    );

    // Before the platform checks: a lock for other machines only.
    let lock_path = project.path().join("raeva.lock");
    let host = rv_lock::Platform::current().expect("host").os_arch();
    let other = if host == "linux-x86_64" {
        "windows-x86_64"
    } else {
        "linux-x86_64"
    };
    let text = fs::read_to_string(&lock_path).expect("read lock");
    fs::write(&lock_path, text.replace(&host, other)).expect("write lock");
    let output = raeva_command(project.path(), home.path())
        .args(["--json", "sync", "--frozen", "--offline"])
        .output()
        .expect("frozen");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["code"], "PROJECT_FILE_MISSING", "{envelope}");
}
