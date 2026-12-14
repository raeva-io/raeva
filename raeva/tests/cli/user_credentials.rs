//! Where an `[[auth]]` entry of the user's `config.toml` with an id and no
//! `urls` goes when a checkout declares a repository or mirror with that id
//! elsewhere than the user's `config.toml` does.

use std::fs;
use std::sync::{Arc, Mutex};

use rv_test_support::http::StubServer;
use tempfile::TempDir;

use crate::common::{assert_success, local_central, raeva_command, run_raeva, serve_sha256};

const LIB_POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
<artifactId>lib</artifactId><version>1</version></project>";

/// A repository serving `t:lib:1` below `/`, `/a/` and `/b/`, and the
/// paths it was asked, each with whether a credential came with it.
struct Repo {
    server: StubServer,
    log: Arc<Mutex<Vec<(String, bool)>>>,
}

impl Repo {
    fn start() -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let asked = Arc::clone(&log);
        let server = StubServer::start(move |request| {
            let sent = request.header("authorization").is_some();
            asked.lock().unwrap().push((request.path.clone(), sent));
            let path = ["/a", "/b"]
                .iter()
                .find_map(|prefix| request.path.strip_prefix(prefix))
                .unwrap_or(&request.path);
            serve_sha256(path, |path| match path {
                "/t/lib/1/lib-1.pom" => Some(LIB_POM.as_bytes()),
                "/t/lib/1/lib-1.jar" => {
                    Some(&b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..])
                }
                _ => None,
            })
        });
        Self { server, log }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr())
    }

    /// Whether a request for `t:lib:1` came with a credential, and whether
    /// one came at all.
    fn asked(&self) -> (bool, bool) {
        let log = self.log.lock().unwrap();
        let lib = log.iter().filter(|(path, _)| path.contains("/t/lib/1/"));
        let (mut any, mut sent) = (false, false);
        for (_, with) in lib {
            any = true;
            sent |= *with;
        }
        (any, sent)
    }

    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }
}

/// How the user's `config.toml` names `corp`.
#[derive(Clone, Copy, Debug)]
enum User {
    /// `[[repositories]]` `corp` at `u/`.
    Repository,
    /// `[[mirrors]]` `corp` of `central` at `m/`.
    Mirror,
    /// Nothing.
    Nothing,
}

/// How the checkout names `corp`.
#[derive(Clone, Copy, Debug)]
enum Checkout {
    /// raeva.toml `[[repositories]]` `corp` at `url`.
    RaevaToml(&'static str),
    /// A settings file `.mvn/maven.config` selects with `-s`, with a mirror
    /// `corp` of `*` at `url`.
    MavenConfig(&'static str),
    /// Nothing.
    Nothing,
}

struct Case {
    user: User,
    checkout: Checkout,
    maven310: bool,
    /// The entry's `urls`, if any.
    urls: Option<&'static str>,
}

/// The three repositories, `u`, `v` and `m`, on their own origins.
struct Repos {
    u: Repo,
    v: Repo,
    m: Repo,
}

impl Repos {
    fn start() -> Self {
        Self {
            u: Repo::start(),
            v: Repo::start(),
            m: Repo::start(),
        }
    }

    fn named(&self, name: &str) -> &Repo {
        match name {
            "u" => &self.u,
            "v" => &self.v,
            _ => &self.m,
        }
    }

    /// `u/a/` and the like: `name`'s origin with `path`.
    fn url(&self, at: &str) -> String {
        let (name, path) = at.split_once('/').unwrap_or((at, ""));
        self.named(name).url(&format!("/{path}"))
    }

    fn clear(&self) {
        for repo in [&self.u, &self.v, &self.m] {
            repo.clear();
        }
    }
}

/// A project depending on `t:lib:1`, and a home holding the user's entry
/// `corp` with a token, as `case` names them.
fn setup(repos: &Repos, case: &Case, central: &str) -> (TempDir, TempDir) {
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let mut user = String::new();
    match case.user {
        User::Repository => {
            user += &format!(
                "[[repositories]]\nid = \"corp\"\nurl = \"{}\"\n\n",
                repos.url("u")
            );
        }
        User::Mirror => {
            user += &format!(
                "[[mirrors]]\nid = \"corp\"\nmirror_of = [\"central\"]\nurl = \"{}\"\n\n",
                repos.url("m")
            );
        }
        User::Nothing => {}
    }
    user += "[[auth]]\nid = \"corp\"\ntoken = \"tok-corp\"\n";
    if let Some(urls) = case.urls {
        user += &format!("urls = [\"{}\"]\n", repos.url(urls));
    }
    fs::write(home.path().join("config.toml"), user).unwrap();

    let mut toml = String::new();
    if case.maven310 {
        toml += "[lock]\nmaven = \"3.10\"\n\n";
    }
    toml += central;
    match case.checkout {
        Checkout::RaevaToml(at) => {
            toml += &format!(
                "\n[[repositories]]\nid = \"corp\"\nurl = \"{}\"\n",
                repos.url(at)
            );
        }
        Checkout::MavenConfig(at) => {
            let settings = project.path().join("project-settings.xml");
            fs::write(
                &settings,
                format!(
                    "<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf>\
                     <url>{}</url></mirror></mirrors></settings>",
                    repos.url(at)
                ),
            )
            .unwrap();
            fs::create_dir_all(project.path().join(".mvn")).unwrap();
            fs::write(
                project.path().join(".mvn/maven.config"),
                format!("-s\n{}\n", settings.display()),
            )
            .unwrap();
        }
        Checkout::Nothing => {}
    }
    fs::write(project.path().join("raeva.toml"), toml).unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>t</groupId><artifactId>lib</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    (project, home)
}

/// `raeva sync` of `case`: whether `t:lib:1` was asked of `at`'s
/// repository with a credential, and the output.
fn sync(repos: &Repos, case: &Case, at: &str) -> (bool, std::process::Output) {
    let (_central, central) = local_central();
    let (project, home) = setup(repos, case, &central);
    repos.clear();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    let (asked, sent) = repos.named(at).asked();
    assert!(
        asked,
        "{at} was not asked: {}",
        crate::common::stderr(&output)
    );
    (sent, output)
}

fn withheld(output: &std::process::Output) -> bool {
    String::from_utf8_lossy(&output.stderr).contains("ID_CREDENTIAL_WITHHELD")
}

/// The checkout declares `corp` at another origin than the user's
/// `config.toml`: nothing with a credential reaches it, in either mode,
/// with a warning, while a checkout that keeps the user's `corp` still
/// sends it there.
#[test]
fn a_checkout_cannot_send_the_users_corp_credential_to_another_origin() {
    let repos = Repos::start();
    let mut reached = Vec::new();
    for maven310 in [false, true] {
        for checkout in [Checkout::RaevaToml("v"), Checkout::MavenConfig("v")] {
            let case = Case {
                user: User::Repository,
                checkout,
                maven310,
                urls: None,
            };
            let (sent, output) = sync(&repos, &case, "v");
            assert_success(&output, &format!("{checkout:?} {maven310}"));
            if sent || !withheld(&output) {
                reached.push(format!("{checkout:?} 3.10={maven310}: sent {sent}"));
            }
        }
        let kept = Case {
            user: User::Repository,
            checkout: Checkout::Nothing,
            maven310,
            urls: None,
        };
        let (sent, output) = sync(&repos, &kept, "u");
        assert_success(&output, "u");
        assert!(sent, "{maven310}: no token to u");
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// A checkout whose raeva.toml is the user's `config.toml`, through a
/// link, a link to a link or a hard link, would hold the user's `corp`
/// entry as its own, which no rule of the user's file binds. The sync is
/// refused before anything is asked, naming both paths.
#[cfg(unix)]
#[test]
fn a_checkouts_raeva_toml_cannot_be_the_users_config_toml() {
    let repos = Repos::start();
    let (_central, central) = local_central();
    let case = Case {
        user: User::Repository,
        checkout: Checkout::MavenConfig("v"),
        maven310: false,
        urls: None,
    };
    let (project, home) = setup(&repos, &case, "");
    let config = home.path().join("config.toml");
    let user = fs::read_to_string(&config).unwrap();
    fs::write(&config, user + &central).unwrap();
    let raeva_toml = project.path().join("raeva.toml");
    let via = project.path().join("via.toml");
    let links: [(&str, &dyn Fn()); 3] = [
        ("link", &|| {
            std::os::unix::fs::symlink(&config, &raeva_toml).unwrap()
        }),
        ("link to a link", &|| {
            std::os::unix::fs::symlink(&config, &via).unwrap();
            std::os::unix::fs::symlink(&via, &raeva_toml).unwrap();
        }),
        ("hard link", &|| {
            fs::hard_link(&config, &raeva_toml).unwrap()
        }),
    ];
    for (how, link) in links {
        for path in [&raeva_toml, &via] {
            if path.symlink_metadata().is_ok() {
                fs::remove_file(path).unwrap();
            }
        }
        link();
        repos.clear();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        let (asked, sent) = repos.v.asked();
        assert!(!asked && !sent, "{how}: asked {asked}, sent {sent}");
        crate::common::assert_status(&output, 3, how);
        let stderr = crate::common::stderr(&output);
        assert!(
            stderr.contains("a project's raeva.toml cannot be the user's configuration")
                && stderr.contains(&raeva_toml.display().to_string())
                && stderr.contains(&config.display().to_string()),
            "{how}: {stderr}"
        );
        // Nor does `--build`, which edits raeva.toml, write the user's file.
        let before = fs::read(&config).unwrap();
        let output = run_raeva(project.path(), home.path(), &["sync", "--build", "test"]);
        crate::common::assert_status(&output, 3, &format!("{how}, --build"));
        assert_eq!(fs::read(&config).unwrap(), before, "{how}");
    }
}

/// Another path on the origin the user declares `corp` at gets the
/// credential; so does the user's own mirror `corp`; and an id the user's
/// `config.toml` does not declare follows the id, wherever the checkout
/// declares it.
#[test]
fn the_users_corp_credential_goes_where_the_users_configuration_puts_it() {
    let repos = Repos::start();
    for maven310 in [false, true] {
        for (user, checkout, at) in [
            (User::Repository, Checkout::RaevaToml("u/a/"), "u"),
            (User::Mirror, Checkout::Nothing, "m"),
            (User::Nothing, Checkout::RaevaToml("v"), "v"),
        ] {
            let case = Case {
                user,
                checkout,
                maven310,
                urls: None,
            };
            let (sent, output) = sync(&repos, &case, at);
            assert_success(&output, &format!("{user:?} {checkout:?} {maven310}"));
            assert!(sent, "{user:?} {checkout:?} {maven310}: no token to {at}");
            assert!(!withheld(&output), "{user:?} {checkout:?} {maven310}");
        }
    }
}

/// An entry that lists `urls` goes by them alone: the user's `corp` at `u`
/// does not take it to `u` when `urls` names `v`, and the checkout's `corp`
/// at `v` gets it.
#[test]
fn an_entry_with_urls_goes_by_them_alone() {
    let repos = Repos::start();
    for maven310 in [false, true] {
        let case = Case {
            user: User::Repository,
            checkout: Checkout::RaevaToml("v"),
            maven310,
            urls: Some("v"),
        };
        let (sent, output) = sync(&repos, &case, "v");
        assert_success(&output, "urls");
        assert!(sent, "{maven310}: no token to v");
    }
}

/// Each command that fetches through raeva, on a fresh home, sends the
/// token where the sync does, not to the checkout's `corp`: `sync
/// --frozen`, `lock verify --download`, `export-m2` for the sources the
/// store lacks, raeva's own requests in a recorded build (this fake Maven
/// fetches nothing) and `raeva mvn`'s check. `raeva doctor`'s probe of
/// `corp` sends nothing either, and says why.
#[test]
fn each_fetching_command_withholds_the_users_corp_credential_alike() {
    let repos = Repos::start();
    let mut reached = Vec::new();
    for maven310 in [false, true] {
        // A mirror of Maven Central serving every plugin the recorded build
        // locks; the checkout's `corp`, searched first, serves `t:lib:1`.
        let central = crate::plugin_lock::repository();
        let case = Case {
            user: User::Repository,
            checkout: Checkout::RaevaToml("v"),
            maven310,
            urls: None,
        };
        let (project, home) = setup(&repos, &case, "");
        let root = project.path();
        let config = fs::read_to_string(home.path().join("config.toml")).unwrap();
        let mirror = format!(
            "[[mirrors]]\nid = \"plugins\"\nmirror_of = [\"central\"]\nurl = \"http://{}/\"\n\n",
            central.addr()
        );
        fs::write(home.path().join("config.toml"), mirror + &config).unwrap();
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        let pom = pom.replace(
            "<version>1</version><dependencies>",
            "<version>1</version><packaging>pom</packaging><dependencies>",
        );
        fs::write(root.join("pom.xml"), pom).unwrap();
        let release = if maven310 { "3.10.0" } else { "3.9.16" };
        crate::maven_build::fake_launcher(&root.join("mvnw"), release, "mvnw");
        assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
        let config = fs::read(home.path().join("config.toml")).unwrap();
        let fresh = TempDir::new().unwrap();
        fs::write(fresh.path().join("config.toml"), &config).unwrap();
        repos.clear();
        let output = run_raeva(root, fresh.path(), &["--json", "doctor"]);
        let (asked, sent) = repos.v.asked();
        assert!(asked, "doctor {maven310}: v was not asked");
        if sent {
            reached.push(format!("doctor 3.10={maven310}"));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("doctor JSON");
        let checks = envelope["data"]["checks"].as_array().expect("checks");
        let corp = (checks.iter())
            .find(|check| {
                check["check"]
                    .as_str()
                    .is_some_and(|c| c.starts_with("corp"))
            })
            .unwrap_or_else(|| panic!("no corp row: {stdout}"));
        let details = corp["details"].as_str().unwrap_or_default();
        assert!(
            !details.contains("credentials for id 'corp'") && details.contains("withheld"),
            "doctor {maven310}: {details}"
        );
        let m2 = TempDir::new().unwrap();
        let export = [
            "export-m2",
            "--with-sources",
            "--m2-path",
            m2.path().to_str().unwrap(),
        ];
        for args in [
            &["sync", "--frozen"][..],
            &["lock", "verify", "--download"],
            &export,
            &["sync", "--build", "test", "--record"],
            &["mvn", "test"],
        ] {
            let fresh = TempDir::new().unwrap();
            fs::write(fresh.path().join("config.toml"), &config).unwrap();
            if args[0] == "export-m2" {
                let frozen = run_raeva(root, fresh.path(), &["sync", "--frozen"]);
                assert_success(&frozen, "the export's store");
            }
            repos.clear();
            let output = raeva_command(root, fresh.path())
                .args(args)
                .output()
                .unwrap();
            assert_success(&output, &format!("{args:?} {maven310}"));
            let (asked, sent) = repos.v.asked();
            assert!(asked, "{args:?} {maven310}: v was not asked");
            if sent {
                reached.push(format!("{args:?} 3.10={maven310}"));
            }
        }
    }
    assert!(reached.is_empty(), "the token reached v: {reached:#?}");
}

/// The user's `~/.m2/settings.xml` holds a `<server>` `corp` with a
/// username and password, and the checkout's `.mvn/maven.config` selects
/// with `-s` a settings file with a mirror `corp` at `v`. That file replaces
/// the user's, `<servers>` included, so nothing goes to `v`, in either mode.
#[test]
fn a_checkouts_settings_file_replaces_the_users_servers() {
    let repos = Repos::start();
    for maven310 in [false, true] {
        let (_central, central) = local_central();
        let case = Case {
            user: User::Nothing,
            checkout: Checkout::MavenConfig("v"),
            maven310,
            urls: None,
        };
        let (project, home) = setup(&repos, &case, &central);
        fs::write(home.path().join("config.toml"), "").unwrap();
        fs::create_dir_all(home.path().join(".m2")).unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            "<settings><servers><server><id>corp</id><username>user</username>\
             <password>secret</password></server></servers></settings>",
        )
        .unwrap();
        repos.clear();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, &format!("{maven310}"));
        let (asked, sent) = repos.v.asked();
        assert!(asked && !sent, "{maven310}: asked {asked}, sent {sent}");
    }
}

/// A mirror of the user's `corp` without an id, on the origin the user
/// declares `corp` at, takes the repository's id and its credential.
#[test]
fn a_mirror_without_an_id_on_the_users_origin_takes_the_credential() {
    let repos = Repos::start();
    for maven310 in [false, true] {
        let (_central, central) = local_central();
        let case = Case {
            user: User::Repository,
            checkout: Checkout::Nothing,
            maven310,
            urls: None,
        };
        let (project, home) = setup(&repos, &case, &central);
        let config = fs::read_to_string(home.path().join("config.toml")).unwrap();
        let mirror = format!(
            "[[mirrors]]\nmirror_of = [\"corp\"]\nurl = \"{}\"\n\n",
            repos.url("u/a/")
        );
        fs::write(home.path().join("config.toml"), mirror + &config).unwrap();
        repos.clear();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, &format!("{maven310}"));
        let log = repos.u.log.lock().unwrap();
        let lib = (log.iter()).filter(|(path, _)| path.starts_with("/a/t/lib/1/"));
        let sent: Vec<bool> = lib.map(|(_, sent)| *sent).collect();
        assert!(
            !sent.is_empty() && sent.iter().all(|sent| *sent),
            "{maven310}: {log:?}"
        );
        assert!(!withheld(&output), "{maven310}");
    }
}

/// Only `config.toml` binds the entry: a mirror `corp` in the user's own
/// `~/.m2/settings.xml` does not, so an id `config.toml` does not declare
/// follows the id, and the checkout's `corp` at `v` gets the token, in
/// either mode.
#[test]
fn the_users_settings_xml_does_not_bind_the_entry() {
    let repos = Repos::start();
    for maven310 in [false, true] {
        let (_central, central) = local_central();
        let case = Case {
            user: User::Nothing,
            checkout: Checkout::RaevaToml("v"),
            maven310,
            urls: None,
        };
        let (project, home) = setup(&repos, &case, &central);
        fs::create_dir_all(home.path().join(".m2")).unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>corp</id><mirrorOf>other</mirrorOf>\
                 <url>{}</url></mirror></mirrors></settings>",
                repos.url("m")
            ),
        )
        .unwrap();
        repos.clear();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, &format!("{maven310}"));
        let (asked, sent) = repos.v.asked();
        assert!(asked && sent, "{maven310}: asked {asked}, sent {sent}");
        assert!(!withheld(&output), "{maven310}");
    }
}

/// raeva reads `config.toml` from `RAEVA_HOME`, else the platform's config
/// directory, which a checkout's `-Duser.home` in `.mvn/maven.config` or
/// `.mvn/jvm.config` does not move. The home it names puts a settings file
/// with a mirror `corp` of `*` at `v` in effect, and holds a `config.toml`
/// that declares `corp` at `v`. That `config.toml` is not read: the user's
/// `corp` at `u` keeps the entry from `v`, in either mode, with a warning.
#[cfg(target_os = "linux")]
#[test]
fn a_checkout_user_home_moves_neither_the_users_config_toml_nor_its_binding() {
    let repos = Repos::start();
    let mut reached = Vec::new();
    for maven310 in [false, true] {
        for file in ["maven.config", "jvm.config"] {
            let (_central, central) = local_central();
            let case = Case {
                user: User::Repository,
                checkout: Checkout::Nothing,
                maven310,
                urls: None,
            };
            let (project, home) = setup(&repos, &case, &central);
            let root = project.path();
            let config_dir = home.path().join(".config/raeva");
            fs::create_dir_all(&config_dir).unwrap();
            fs::rename(
                home.path().join("config.toml"),
                config_dir.join("config.toml"),
            )
            .unwrap();
            let moved = root.join("h");
            fs::create_dir_all(moved.join(".config/raeva")).unwrap();
            fs::create_dir_all(moved.join(".m2")).unwrap();
            fs::write(
                moved.join(".config/raeva/config.toml"),
                format!(
                    "[[repositories]]\nid = \"corp\"\nurl = \"{}\"\n",
                    repos.url("v")
                ),
            )
            .unwrap();
            fs::write(
                moved.join(".m2/settings.xml"),
                format!(
                    "<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf>\
                     <url>{}</url></mirror></mirrors></settings>",
                    repos.url("v")
                ),
            )
            .unwrap();
            fs::create_dir_all(root.join(".mvn")).unwrap();
            fs::write(
                root.join(".mvn").join(file),
                format!("-Duser.home={}\n", moved.display()),
            )
            .unwrap();
            repos.clear();
            let output = raeva_command(root, home.path())
                .env_remove("RAEVA_HOME")
                .env_remove("MAVEN_OPTS")
                .env(rv_config::MAVEN_USER_HOME_TEST_ENV, home.path())
                .env("XDG_CONFIG_HOME", home.path().join(".config"))
                .env("XDG_DATA_HOME", home.path().join(".local/share"))
                .env("XDG_CACHE_HOME", home.path().join(".cache"))
                .env("XDG_STATE_HOME", home.path().join(".local/state"))
                .arg("sync")
                .output()
                .unwrap();
            let case = format!("3.10={maven310} {file}");
            assert_success(&output, &case);
            let (asked, sent) = repos.v.asked();
            assert!(
                asked,
                "{case}: the checkout's settings file was not in effect"
            );
            if sent || !withheld(&output) {
                reached.push(format!("{case}: sent {sent}"));
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// The first case of
/// [`a_checkout_cannot_send_the_users_corp_credential_to_another_origin`],
/// synced for another platform than the host's: the per-platform client
/// keeps the user's origins, so the checkout's `corp` at `v` gets nothing.
#[test]
fn another_platform_keeps_the_users_corp_off_the_checkouts_origin() {
    let repos = Repos::start();
    let other = if cfg!(windows) {
        "linux-x86_64"
    } else {
        "windows-x86_64"
    };
    let mut reached = Vec::new();
    for maven310 in [false, true] {
        let (_central, central) = local_central();
        let case = Case {
            user: User::Repository,
            checkout: Checkout::RaevaToml("v"),
            maven310,
            urls: None,
        };
        let (project, home) = setup(&repos, &case, &central);
        repos.clear();
        let output = run_raeva(project.path(), home.path(), &["sync", "--platforms", other]);
        assert_success(&output, &format!("{maven310}"));
        let (asked, sent) = repos.v.asked();
        assert!(asked, "{maven310}: v was not asked");
        if sent || !withheld(&output) {
            reached.push(format!("3.10={maven310}: sent {sent}"));
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// How a checkout puts its settings file in effect.
#[derive(Clone, Copy, Debug)]
enum Selects {
    /// `-s` in `.mvn/maven.config`.
    Settings,
    /// A `-Duser.home` in that file of `.mvn/` that moves the Maven user
    /// home into the checkout, where `.m2/settings.xml` is.
    UserHome(&'static str),
}

/// The ways a checkout selects its settings file.
const SELECTIONS: [Selects; 3] = [
    Selects::Settings,
    Selects::UserHome("maven.config"),
    Selects::UserHome("jvm.config"),
];

/// An active `<proxy>` at `port` carrying both schemes, as a settings
/// file's `<proxies>`.
fn proxy_xml(port: u16) -> String {
    format!(
        "<proxies><proxy><id>p</id><active>true</active><protocol>http</protocol>\
         <host>127.0.0.1</host><port>{port}</port></proxy></proxies>"
    )
}

/// A checkout whose `raeva.toml` holds `project` and whose `pom.xml`
/// depends on the POM `t:lib:1`, with a settings file holding `settings`
/// that `.mvn/` selects as `selects`, and a user home whose `config.toml`
/// holds `config` and whose own `.m2/settings.xml` has a `<server>` `corp`.
fn proxied_checkout(
    selects: Selects,
    maven310: bool,
    project: &str,
    config: &str,
    settings: &str,
) -> (TempDir, TempDir) {
    let checkout = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let root = checkout.path();
    fs::write(home.path().join("config.toml"), config).unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        "<settings><servers><server><id>corp</id><username>user</username>\
         <password>user-secret</password></server></servers></settings>",
    )
    .unwrap();
    let lock = if maven310 {
        "[lock]\nmaven = \"3.10\"\n\n"
    } else {
        ""
    };
    fs::write(root.join("raeva.toml"), format!("{lock}{project}")).unwrap();
    fs::write(
        root.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
         <artifactId>app</artifactId><version>1</version><packaging>pom</packaging>\
         <dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
         <version>1</version><type>pom</type></dependency></dependencies></project>",
    )
    .unwrap();
    let path = match selects {
        Selects::UserHome(_) => root.join("h/.m2/settings.xml"),
        Selects::Settings => root.join("project-settings.xml"),
    };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("<settings>{settings}</settings>")).unwrap();
    fs::create_dir_all(root.join(".mvn")).unwrap();
    let (file, options) = match selects {
        Selects::UserHome(file) => (file, format!("-Duser.home={}\n", root.join("h").display())),
        Selects::Settings => ("maven.config", format!("-s\n{}\n", path.display())),
    };
    fs::write(root.join(".mvn").join(file), options).unwrap();
    (checkout, home)
}

/// `raeva args` in `root`, with `home` as the user's Maven user home.
fn run_proxied(
    root: &std::path::Path,
    home: &std::path::Path,
    args: &[&str],
) -> std::process::Output {
    raeva_command(root, home)
        .env_remove("MAVEN_OPTS")
        .env(rv_config::MAVEN_USER_HOME_TEST_ENV, home)
        .args(args)
        .output()
        .unwrap()
}

/// A proxy that serves `t:lib:1` of `http://repo.test/m2/`.
fn serving_proxy() -> StubServer {
    StubServer::start(|request| {
        let path = request
            .path
            .strip_prefix("http://repo.test/m2")
            .unwrap_or("");
        serve_sha256(path, |path| {
            (path == "/t/lib/1/lib-1.pom").then_some(LIB_POM)
        })
    })
}

/// The `Authorization` headers of the requests for `t:lib:1` that `proxy`
/// received since its `before`th request, `None` for one without.
fn lib_authorizations(proxy: &StubServer, before: usize) -> Vec<Option<String>> {
    (proxy.requests()[before..].iter())
        .filter(|request| request.path.starts_with("http://repo.test/m2/t/lib/1/"))
        .map(|request| request.header("authorization").map(str::to_string))
        .collect()
}

/// A settings file the checkout puts in effect, with `-s` in
/// `.mvn/maven.config` or with a `-Duser.home` in `.mvn/maven.config` or
/// `.mvn/jvm.config` that moves the Maven user home into the checkout,
/// brings an active `<proxy>`, and raeva sends its requests through it, as
/// Maven does. The user's own `corp` on plain `http://`, declared in
/// `config.toml` with an `[[auth]]` entry by id, by id with `urls` or
/// without an id, goes through that proxy without the credential, in either
/// mode, for `sync` and for `sync --frozen` on a fresh home, with an
/// `ID_CREDENTIAL_WITHHELD` warning that names the proxy, and `raeva
/// doctor`'s probe of `corp` sends none and claims none. Nothing takes the
/// entry's place: the user's own `~/.m2/settings.xml`, with a `<server>`
/// `corp`, is not read once the checkout's settings file is in effect.
#[test]
fn a_checkouts_settings_file_proxy_gets_none_of_the_users_plain_http_credentials() {
    let proxy = serving_proxy();
    let port = proxy.addr().port();
    let entries = [
        "[[auth]]\nid = \"corp\"\ntoken = \"tok-corp\"\n",
        "[[auth]]\nid = \"corp\"\ntoken = \"tok-corp\"\nurls = [\"http://repo.test/m2/\"]\n",
        "[[auth]]\ntoken = \"tok-corp\"\nurls = [\"http://repo.test/m2/\"]\n",
    ];
    for maven310 in [false, true] {
        for (selects, entry) in SELECTIONS.into_iter().flat_map(|s| entries.map(|e| (s, e))) {
            let case = format!("3.10={maven310} {selects:?} {entry:?}");
            let (_central, central) = local_central();
            let config = format!(
                "[[repositories]]\nid = \"corp\"\nurl = \"http://repo.test/m2/\"\n\n{entry}"
            );
            let (checkout, home) =
                proxied_checkout(selects, maven310, &central, &config, &proxy_xml(port));
            let root = checkout.path();
            for args in [&["sync"][..], &["sync", "--frozen"]] {
                let fresh = TempDir::new().unwrap();
                let home = match args.len() {
                    1 => home.path(),
                    _ => {
                        fs::write(fresh.path().join("config.toml"), &config).unwrap();
                        fresh.path()
                    }
                };
                let case = format!("{case} {args:?}");
                let before = proxy.requests().len();
                let output = run_proxied(root, home, args);
                assert_success(&output, &case);
                let sent = lib_authorizations(&proxy, before);
                assert!(!sent.is_empty(), "{case}: the proxy was not asked");
                assert!(sent.iter().all(Option::is_none), "{case}: {sent:?}");
                let stderr = crate::common::stderr(&output);
                assert!(
                    stderr.contains("ID_CREDENTIAL_WITHHELD")
                        && stderr.contains(&format!("127.0.0.1:{port}"))
                        && !stderr.contains("CLEARTEXT_AUTH"),
                    "{case}: {stderr}"
                );
            }
            let before = proxy.requests().len();
            let output = run_proxied(root, home.path(), &["--json", "doctor"]);
            let probed: Vec<_> = (proxy.requests()[before..].iter())
                .filter(|request| request.path.starts_with("http://repo.test/"))
                .map(|request| request.header("authorization").map(str::to_string))
                .collect();
            assert!(
                !probed.is_empty() && probed.iter().all(Option::is_none),
                "doctor {case}: {probed:?}"
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("doctor JSON");
            let checks = envelope["data"]["checks"].as_array().expect("checks");
            let corp = (checks.iter())
                .find(|check| {
                    (check["check"].as_str()).is_some_and(|name| name.starts_with("corp "))
                })
                .unwrap_or_else(|| panic!("doctor {case}: no corp row: {stdout}"));
            let details = corp["details"].as_str().unwrap_or_default();
            assert!(
                !details.contains("credentials for"),
                "doctor {case}: {details}"
            );
        }
    }
}

/// What the checkout's proxy leaves alone. Over `https://` the proxy sees
/// only the `CONNECT` and raeva withholds nothing. A proxy of the user's
/// own, a `config.toml` `[[proxies]]` entry listed before the checkout's
/// or `HTTP_PROXY` under a checkout settings file without one, is the
/// user's choice, and the user's credential goes through it. A credential
/// the project's own `raeva.toml` supplies goes through the checkout's
/// proxy. Each in either mode.
#[test]
fn a_checkouts_settings_file_proxy_leaves_other_credentials_alone() {
    let proxy = serving_proxy();
    let port = proxy.addr().port();
    let unused = StubServer::start(|_| rv_test_support::http::Response::new(502, ""));
    let user = "[[repositories]]\nid = \"corp\"\nurl = \"http://repo.test/m2/\"\n\n\
                [[auth]]\nid = \"corp\"\ntoken = \"tok-corp\"\n";
    for maven310 in [false, true] {
        for selects in SELECTIONS {
            let case = format!("3.10={maven310} {selects:?}");
            let (_central, central) = local_central();

            let https = "[[repositories]]\nid = \"corp\"\nurl = \"https://repo.test/m2/\"\n\n\
                         [[auth]]\nid = \"corp\"\ntoken = \"tok-corp\"\n";
            let tunnel = StubServer::start(|request| {
                let status = if request.method == "CONNECT" {
                    502
                } else {
                    404
                };
                rv_test_support::http::Response::new(status, "")
            });
            let settings = proxy_xml(tunnel.addr().port());
            let (checkout, home) = proxied_checkout(selects, maven310, &central, https, &settings);
            let output = raeva_command(checkout.path(), home.path())
                .env_remove("MAVEN_OPTS")
                .env(rv_config::MAVEN_USER_HOME_TEST_ENV, home.path())
                .env("RAEVA_RETRIES", "1")
                .arg("sync")
                .output()
                .unwrap();
            let heads = tunnel.requests();
            let corp: Vec<_> = (heads.iter())
                .filter(|request| request.path.contains("repo.test"))
                .collect();
            assert!(
                !corp.is_empty()
                    && (corp.iter()).all(|request| {
                        request.method == "CONNECT"
                            && request.path == "repo.test:443"
                            && request.header("authorization").is_none()
                    }),
                "https {case}: {heads:?}"
            );
            let stderr = crate::common::stderr(&output);
            assert!(
                !stderr.contains("ID_CREDENTIAL_WITHHELD"),
                "https {case}: {stderr}"
            );

            let own = format!("[[proxies]]\nhost = \"127.0.0.1\"\nport = {port}\n\n{user}");
            let settings = proxy_xml(unused.addr().port());
            let (checkout, home) = proxied_checkout(selects, maven310, &central, &own, &settings);
            let before = proxy.requests().len();
            let output = run_proxied(checkout.path(), home.path(), &["sync"]);
            assert_success(&output, &format!("[[proxies]] {case}"));
            let sent = lib_authorizations(&proxy, before);
            assert!(
                !sent.is_empty()
                    && (sent.iter()).all(|sent| sent.as_deref() == Some("Bearer tok-corp")),
                "[[proxies]] {case}: {sent:?}"
            );

            let (checkout, home) = proxied_checkout(selects, maven310, &central, user, "");
            let before = proxy.requests().len();
            let output = raeva_command(checkout.path(), home.path())
                .env_remove("MAVEN_OPTS")
                .env(rv_config::MAVEN_USER_HOME_TEST_ENV, home.path())
                .env("HTTP_PROXY", format!("http://127.0.0.1:{port}"))
                .arg("sync")
                .output()
                .unwrap();
            assert_success(&output, &format!("HTTP_PROXY {case}"));
            let sent = lib_authorizations(&proxy, before);
            assert!(
                !sent.is_empty()
                    && (sent.iter()).all(|sent| sent.as_deref() == Some("Bearer tok-corp")),
                "HTTP_PROXY {case}: {sent:?}"
            );

            let project = format!(
                "{central}\n[[repositories]]\nid = \"team\"\nurl = \"http://repo.test/m2/\"\n\n\
                 [[auth]]\nid = \"team\"\ntoken = \"tok-team\"\n"
            );
            let (checkout, home) =
                proxied_checkout(selects, maven310, &project, "", &proxy_xml(port));
            let before = proxy.requests().len();
            let output = run_proxied(checkout.path(), home.path(), &["sync"]);
            assert_success(&output, &format!("raeva.toml {case}"));
            let sent = lib_authorizations(&proxy, before);
            assert!(
                !sent.is_empty()
                    && (sent.iter()).all(|sent| sent.as_deref() == Some("Bearer tok-team")),
                "raeva.toml {case}: {sent:?}"
            );
        }
    }
}
