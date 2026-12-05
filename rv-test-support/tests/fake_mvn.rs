//! A launcher of [`rv_test_support::launcher`] gets its arguments as a
//! program does, also through `cmd.exe` on Windows, and exits as told.

use std::fs;
use std::process::Command;

use rv_test_support::launcher::FakeMaven;

/// Arguments that `cmd.exe` reads specially, or that a batch file's `%*`
/// may change: each reaches the program the launcher runs as it was given.
const ARGUMENTS: &[&str] = &[
    "test",
    "-Dspaced=a b",
    "-Dpercent=100%",
    "-Dvariable=%PATH%",
    "-Dcaret=^x^^",
    "-Damp=a&b|c<d>e",
    "-Dquote=say \"hi\"",
    "-Dodd=\"",
    "-Dtrailing=dir\\",
    "-Dspaced.trailing=a dir\\",
    "-Dunc=\\\\server\\share\\",
    "-Dparens=(x) !y! ;z, =w",
    "",
];

#[test]
fn a_launcher_passes_each_argument_on_unchanged_and_exits_as_told() {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path().join("with space");
    let launcher = FakeMaven::maven("mvnw", "3.9.12").write(&root.join("mvnw"));
    let output = Command::new(&launcher)
        .args(ARGUMENTS)
        .env("FAKE_STATUS", "4")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "maven output\n");
    let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
    assert_eq!(args.split_terminator('\n').collect::<Vec<_>>(), ARGUMENTS);

    let version = Command::new(&launcher).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        format!(
            "Apache Maven 3.9.12 (fake)\nMaven home: {}\n",
            root.join("maven 3.9.12").display()
        )
    );
}

#[test]
fn a_replying_launcher_prints_its_reply() {
    let dir = tempfile::TempDir::new().unwrap();
    let launcher = FakeMaven::reply("3.9.12\n", "failed\n", 1).write(&dir.path().join("mvnw"));
    let output = Command::new(&launcher).arg("--version").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "3.9.12\n");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "failed\n");
}
