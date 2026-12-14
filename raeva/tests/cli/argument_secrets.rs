//! A secret among the arguments of a run is in nothing it prints: not in
//! the commands it suggests, which repeat what it was given, nor in its
//! errors or its `--json` envelope, wherever the secret is and however it
//! is written.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use crate::common::raeva_typed;

const SECRET: &str = "MRKSECRET9";

/// A reactor of a root and a module `lib`, with a raeva.lock at the root
/// or none.
struct Reactor {
    _temp: tempfile::TempDir,
    home: tempfile::TempDir,
    root: PathBuf,
}

impl Reactor {
    fn new(locked: bool) -> Self {
        let temp = tempfile::TempDir::new().expect("temp");
        let home = tempfile::TempDir::new().expect("home");
        let root = dunce::canonicalize(temp.path()).expect("canonical");
        let pom = |artifact: &str, rest: &str| {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
                 <artifactId>{artifact}</artifactId><version>1</version>\
                 <packaging>pom</packaging>{rest}</project>"
            )
        };
        fs::create_dir_all(root.join("lib")).expect("lib");
        fs::write(
            root.join("pom.xml"),
            pom("root", "<modules><module>lib</module></modules>"),
        )
        .expect("root pom");
        fs::write(root.join("lib/pom.xml"), pom("lib", "")).expect("lib pom");
        let reactor = Self {
            _temp: temp,
            home,
            root,
        };
        if locked {
            let synced = reactor.run(&reactor.root, &[], &["sync", "--offline"]);
            assert!(synced.status.success(), "{synced:?}");
        }
        reactor
    }

    /// raeva with `args` in `dir`, which must fail and not print the
    /// secret: returns stdout and stderr.
    fn printed(&self, dir: &Path, env: &[(&str, &str)], args: &[&str]) -> String {
        let output = self.run(dir, env, args);
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{args:?}: {all}");
        assert!(!all.contains(SECRET), "{args:?} printed the secret: {all}");
        all
    }

    fn run(&self, dir: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
        let mut command = raeva_typed(self.home.path());
        crate::common::isolate_maven_user_home(&mut command, self.home.path(), "");
        command.envs(env.iter().copied());
        (command.current_dir(dir).args(args).output()).expect("run raeva")
    }

    /// raeva with `args` in the module directory, whose output must not
    /// hold the secret: returns stdout and stderr.
    fn in_module(&self, env: &[(&str, &str)], args: &[&str]) -> String {
        self.printed(&self.root.join("lib"), env, args)
    }
}

/// `parts` with the secret in place of each `{}`.
fn with_secret(parts: &[&str]) -> Vec<String> {
    parts
        .iter()
        .map(|part| part.replace("{}", SECRET))
        .collect()
}

/// Each place a secret may be among raeva's own arguments, as each way to
/// write it. `db.pwd` is no name raeva hides a value of everywhere.
const RAEVA_PLACES: &[&[&str]] = &[
    &["-Ddb.pwd={}"],
    &["-D", "db.pwd={}"],
    &["--define=db.pwd={}"],
    &["--define", "db.pwd={}"],
    &["-qDdb.pwd={}"],
    &["-qD", "db.pwd={}"],
    &["-P", "https://h/r?sig={}"],
    &["-s", "https://u:{}@h/s.xml"],
    &["--settings=https://h/s.xml?t={}"],
];

/// Each place a secret may be among Maven's arguments to `raeva mvn`.
const MAVEN_PLACES: &[&[&str]] = &[
    &["-Ddb.pwd={}"],
    &["-D", "db.pwd={}"],
    &["--define=db.pwd={}"],
    &["--define", "db.pwd={}"],
    &["-emp", "{}"],
    &["-ep", "{}"],
    &["--encrypt-master-password", "{}"],
    &["--encrypt-password={}"],
    &["-emp{}"],
    &["-P", "https://h/r?sig={}"],
    &["-Dx=https://u:{}@h/r"],
    &["--foo={}"],
    &["{}"],
    &["https://h/r?X-Amz-Signature={}"],
    &["--", "{}"],
    &["--", "-Ddb.pwd={}"],
];

/// The secret in raeva's own arguments, before or after the command, in
/// the sync a module directory refuses and the build `raeva mvn` there
/// suggests, of a reactor with a raeva.lock and of one without.
#[test]
fn no_secret_of_raeva_s_arguments_is_printed() {
    for locked in [true, false] {
        let reactor = Reactor::new(locked);
        for place in RAEVA_PLACES {
            let place = with_secret(place);
            let place: Vec<&str> = place.iter().map(String::as_str).collect();
            for (before, command) in [
                (&[][..], &["sync"][..]),
                (&[], &["sync", "--frozen"]),
                (&["--json"], &["sync"]),
                (&[], &["mvn", "test"]),
                (&["--json"], &["mvn", "test"]),
            ] {
                // raeva refuses a -D before `mvn`, naming none.
                let args = [before, &place, command].concat();
                let all = reactor.in_module(&[], &args);
                assert!(
                    all.contains("<value>") || command[0] == "mvn",
                    "{args:?}: {all}"
                );
                if command[0] == "sync" {
                    let args = [before, command, &place].concat();
                    let all = reactor.in_module(&[], &args);
                    assert!(all.contains("<value>"), "{args:?}: {all}");
                }
            }
        }
    }
}

/// The secret in the arguments of `raeva mvn`, alone or after an option
/// that takes a value or may, in the build a module directory suggests at
/// a locked root and in the sync it suggests at a root without a lock.
#[test]
fn no_secret_of_maven_s_arguments_is_printed() {
    for locked in [true, false] {
        let reactor = Reactor::new(locked);
        for place in MAVEN_PLACES {
            let place = with_secret(place);
            let place: Vec<&str> = place.iter().map(String::as_str).collect();
            for before in [&[][..], &["--color"], &["--color", "always"], &["-T", "2"]] {
                for json in [&[][..], &["--json"]] {
                    let args = [json, &["mvn"], before, &place, &["test"]].concat();
                    let all = reactor.in_module(&[], &args);
                    // A refused option is named without its value, and a
                    // command that encrypts one is not repeated.
                    assert!(
                        all.contains("raeva -C")
                            || all.contains("cannot run Maven")
                            || all.contains("this command again with -C"),
                        "{args:?}: {all}"
                    );
                }
            }
        }
        // The value of a -D the hint shows in place of the secret.
        let define = format!("-Ddb.pwd={SECRET}");
        let all = reactor.in_module(&[], &["mvn", "--color", &define, "test"]);
        assert!(all.contains("-Ddb.pwd=<value>"), "{all}");
    }
}

/// The secret in `MAVEN_ARGS` or `.mvn/maven.config`, which `raeva mvn`
/// reads as Maven does. Neither is repeated in a command raeva prints,
/// and the value `true` shows that raeva read the option.
#[test]
fn no_secret_of_maven_args_or_maven_config_is_printed() {
    for locked in [true, false] {
        let reactor = Reactor::new(locked);
        for value in ["true", SECRET] {
            let define = format!("-Dfrom.env={value}");
            let all = reactor.in_module(&[("MAVEN_ARGS", define.as_str())], &["mvn", "test"]);
            assert!(!all.contains("from.env"), "{all}");
            fs::create_dir_all(reactor.root.join(".mvn")).expect(".mvn");
            fs::write(
                reactor.root.join(".mvn/maven.config"),
                format!("-Dfrom.config={value}\n"),
            )
            .expect("maven.config");
            for args in [
                &["mvn", "test"][..],
                &["sync"],
                &["--json", "sync", "--frozen"],
            ] {
                let all = reactor.in_module(&[], args);
                assert!(!all.contains("from.config"), "{args:?}: {all}");
            }
            fs::remove_dir_all(reactor.root.join(".mvn")).expect("remove .mvn");
        }
        // An entry Maven refuses, which its error names, at the root and in
        // the module.
        for entry in ["-emp {}", "  -Ddb.pwd={}", "--foo={}", "-Z{}", "{}"] {
            fs::create_dir_all(reactor.root.join(".mvn")).expect(".mvn");
            fs::write(
                reactor.root.join(".mvn/maven.config"),
                format!("{}\n", entry.replace("{}", SECRET)),
            )
            .expect("maven.config");
            for args in [&["sync"][..], &["--json", "sync"], &["mvn", "test"]] {
                let all = reactor.printed(&reactor.root, &[], args);
                assert!(all.contains("maven.config"), "{entry} {args:?}: {all}");
                reactor.in_module(&[], args);
            }
            fs::remove_dir_all(reactor.root.join(".mvn")).expect("remove .mvn");
        }
    }
}

/// clap's own error quotes the argument it refuses: not one that may hold
/// a secret.
#[test]
fn no_secret_is_in_the_usage_error_of_an_argument_raeva_refuses() {
    let reactor = Reactor::new(true);
    for args in [
        &["sync", "https://h/r?X-Amz-Signature={}"][..],
        &["sync", "--frozen", "https://h/r?X-Amz-Signature={}"],
        &["--x={}", "sync"],
        &["tree", "{}"],
        &["sync", "--platforms=https://h/?sig={}"],
        &["{}"],
        &["sync", "-Ddb.pwd={}", "--bogus"],
    ] {
        let args = with_secret(args);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        for json in [&[][..], &["--json"]] {
            let args = [json, &args].concat();
            let output = reactor.run(&reactor.root.join("lib"), &[], &args);
            assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
            reactor.in_module(&[], &args);
        }
    }
    // clap's own words where nothing it quotes is withheld.
    for (args, printed) in [
        (&["sync", "--build"][..], "a value is required for '--build"),
        (
            &["sync", "-Ddb.pwd=sync", "--bogus"],
            "unexpected argument '--bogus'",
        ),
    ] {
        let output = reactor.run(&reactor.root, &[], args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(printed), "{args:?}: {stderr}");
    }
}
