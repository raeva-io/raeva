//! A repository the project's POMs declare gets the project's standing
//! without a resolution only when the POMs vouch for its URL: the module's
//! whole lineage is local, or the URL as written holds no expression. A
//! restore, a check or a probe that runs on the local POMs alone sends no
//! credential to one whose URL reads a value a fetched parent may decide.

use std::path::Path;
use std::process::Output;

use crate::common::{assert_success, raeva_command, with_sha1, write_repo_toml};
use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

const LIB_POM: &str = "<project><modelVersion>4.0.0</modelVersion>\
<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></project>";
const LIB_JAR: &str = "PK\x03\x04lib jar";
const LIB_SOURCES: &str = "PK\x03\x04lib sources";

/// The project's parent, `com.example:corp-parent:1.0`, which declares no
/// repository.
fn spawn_parent_repository() -> StubServer {
    let parent = "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>corp-parent</artifactId><version>1.0</version><packaging>pom</packaging></project>";
    StubServer::start(move |request| {
        with_sha1(
            &request.path,
            [(
                "/maven/com/example/corp-parent/1.0/corp-parent-1.0.pom",
                parent,
            )],
        )
    })
}

/// The project's own repository, which serves `lib` under `/d-1.0/`.
fn spawn_own_repository() -> StubServer {
    StubServer::start(|request| {
        with_sha1(
            &request.path,
            [
                ("/d-1.0/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                ("/d-1.0/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
                (
                    "/d-1.0/org/example/lib/1.0/lib-1.0-sources.jar",
                    LIB_SOURCES,
                ),
            ],
        )
    })
}

/// `settings.xml` with a credential for the repository `own`.
fn home_with_own_credential() -> TempDir {
    let home = tempfile::tempdir().expect("home");
    std::fs::create_dir(home.path().join(".m2")).expect("create .m2");
    std::fs::write(
        home.path().join(".m2/settings.xml"),
        "<settings><servers><server><id>own</id><username>ci</username>\
         <password>private-password</password></server></servers></settings>",
    )
    .expect("write settings.xml");
    home
}

/// How the module reaches its parent and its repository.
#[derive(Clone, Copy)]
enum Lineage {
    /// `corp-parent` is fetched and the module declares `own`.
    Fetched,
    /// The module's parent is local and declares `own`; the module's
    /// version is its own.
    Local,
}

/// A project whose `own` repository, on a private address, serves `lib`,
/// locked by a `sync` while the URL is written out, and then rewritten to
/// `url`, which reads to the same URL. A local lineage is locked with `url`
/// itself, which gives the project's trust there.
struct Locked {
    own: StubServer,
    _parent: StubServer,
    project: TempDir,
    home: TempDir,
    /// The requests `own` saw before the rewrite.
    before: usize,
}

impl Locked {
    fn new(lineage: Lineage, url: &str) -> Self {
        let own = spawn_own_repository();
        let parent = spawn_parent_repository();
        let project = tempfile::tempdir().expect("project");
        let url = url.replace("{port}", &own.addr().port().to_string());
        let written = match lineage {
            Lineage::Local => url.clone(),
            Lineage::Fetched => format!("http://localhost:{}/d-1.0/", own.addr().port()),
        };
        let repository = format!(
            "<repositories><repository><id>own</id><url>{written}</url></repository>\
             </repositories>"
        );
        let dependency = "<dependencies><dependency><groupId>org.example</groupId>\
<artifactId>lib</artifactId><version>1.0</version></dependency></dependencies>";
        let pom = match lineage {
            Lineage::Fetched => format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
<artifactId>corp-parent</artifactId><version>1.0</version><relativePath/></parent>\
<artifactId>app</artifactId>{repository}{dependency}</project>"
            ),
            Lineage::Local => {
                std::fs::create_dir(project.path().join("parent")).expect("parent dir");
                std::fs::write(
                    project.path().join("parent/pom.xml"),
                    format!(
                        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>local</artifactId><version>1.0</version><packaging>pom</packaging>{repository}\
</project>"
                    ),
                )
                .expect("write parent/pom.xml");
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example\
</groupId><artifactId>local</artifactId><version>1.0</version><relativePath>parent/pom.xml\
</relativePath></parent><artifactId>app</artifactId>{dependency}</project>"
                )
            }
        };
        let pom_path = match lineage {
            Lineage::Local => "parent/pom.xml",
            Lineage::Fetched => "pom.xml",
        };
        std::fs::write(project.path().join("pom.xml"), pom).expect("write pom.xml");
        write_repo_toml(
            project.path(),
            "configured",
            &format!("http://{}/maven/", parent.addr()),
        );
        let home = home_with_own_credential();
        let output = run(project.path(), home.path(), &["sync"]);
        assert_success(&output, "lock");
        assert!(
            (own.requests().iter()).any(|request| request.header("authorization").is_some()),
            "the credential reaches the repository the project names"
        );
        let path = project.path().join(pom_path);
        let pom = std::fs::read_to_string(&path).expect("read pom");
        std::fs::write(&path, pom.replace(&written, &url)).expect("rewrite pom");
        let before = own.requests().len();
        Self {
            own,
            _parent: parent,
            project,
            home,
            before,
        }
    }

    fn lock(&self) -> String {
        std::fs::read_to_string(self.project.path().join("raeva.lock")).expect("read raeva.lock")
    }

    fn empty_store(&self) {
        std::fs::remove_dir_all(self.home.path().join("store")).expect("remove the store");
    }

    /// The paths `own` was asked for with a credential since the rewrite.
    fn authorized(&self) -> Vec<String> {
        (self.own.requests().into_iter().skip(self.before))
            .filter(|request| request.header("authorization").is_some())
            .map(|request| request.path)
            .collect()
    }
}

/// A URL that reads `project.version`, which the module inherits from the
/// fetched parent.
const FROM_FETCHED: &str = "http://localhost:{port}/d-${project.version}/";

fn run(project: &Path, home: &Path, args: &[&str]) -> Output {
    raeva_command(project, home)
        .env("RAEVA_RETRIES", "0")
        .args(args)
        .output()
        .expect("run raeva")
}

fn report(output: &Output) -> String {
    format!(
        "exit {:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A restore of a lock this home trusts sends no credential to the
/// repository until a resolution grants it: a plain `sync` that reuses the
/// lock, `sync --frozen` on a home that checked it before, and
/// `lock verify --download`.
#[test]
fn a_restore_from_the_lock_sends_no_credential_a_fetched_value_may_redirect() {
    let mut failures = Vec::new();
    for args in [
        &["sync"][..],
        &["sync", "--frozen"],
        &["lock", "verify", "--download"],
    ] {
        let locked = Locked::new(Lineage::Fetched, FROM_FETCHED);
        let lock = locked.lock();
        locked.empty_store();
        let output = run(locked.project.path(), locked.home.path(), args);
        let authorized = locked.authorized();
        if !authorized.is_empty() || locked.lock() != lock {
            failures.push(format!("{args:?}: {authorized:?} {}", report(&output)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// A check that restores the lock beside a resolution sends no credential
/// to the repository either: `sync --frozen` on a home that never checked
/// the lock, a `sync` whose inputs changed, and the check `export-m2` runs
/// when they did.
#[test]
fn a_check_beside_a_resolution_sends_no_credential_a_fetched_value_may_redirect() {
    let mut failures = Vec::new();
    for case in ["frozen on a new home", "changed inputs", "export-m2"] {
        let locked = Locked::new(Lineage::Fetched, FROM_FETCHED);
        let new_home = home_with_own_credential();
        let (home, args) = match case {
            "frozen on a new home" => (new_home.path(), &["sync", "--frozen"][..]),
            "changed inputs" => (locked.home.path(), &["sync"][..]),
            _ => (locked.home.path(), &["export-m2"][..]),
        };
        if home == locked.home.path() {
            locked.empty_store();
        }
        if case != "frozen on a new home" {
            let pom = locked.project.path().join("pom.xml");
            let written = std::fs::read_to_string(&pom).expect("read pom.xml");
            let changed = written.replace(
                "<artifactId>app</artifactId>",
                "<artifactId>app</artifactId><properties><changed>1</changed></properties>",
            );
            std::fs::write(&pom, changed).expect("write pom.xml");
        }
        let output = run(locked.project.path(), home, args);
        let authorized = locked.authorized();
        if !authorized.is_empty() {
            failures.push(format!("{case}: {authorized:?} {}", report(&output)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// The probe file doctor asks `own` for, which `own` serves only with the
/// credential.
fn spawn_probed_repository() -> StubServer {
    StubServer::start(move |request| {
        let path = "/d-1.0/org/apache/maven/maven-metadata.xml";
        match (request.path == path, request.header("authorization")) {
            (false, _) => Response::new(404, ""),
            (true, None) => Response::new(401, ""),
            (true, _) => Response::new(
                200,
                "<metadata><groupId>org.apache</groupId><artifactId>maven</artifactId></metadata>",
            ),
        }
    })
}

/// A reactor of the modules `a`, which has a fetched parent and declares
/// `own` at `a_url`, and, when `b_url` is given, the wholly local `b`,
/// which declares `own` at that URL.
fn doctor_reactor(a_url: &str, b_url: Option<&str>) -> (TempDir, StubServer) {
    let parent = spawn_parent_repository();
    let project = tempfile::tempdir().expect("project");
    let own = |url: &str| {
        format!(
            "<repositories><repository><id>own</id><url>{url}</url></repository></repositories>"
        )
    };
    let modules = match b_url {
        Some(_) => "<module>a</module><module>b</module>",
        None => "<module>a</module>",
    };
    std::fs::write(
        project.path().join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>root</artifactId><version>1.0</version><packaging>pom</packaging>\
<modules>{modules}</modules></project>"
        ),
    )
    .expect("write pom.xml");
    let write_module = |name: &str, pom: String| {
        std::fs::create_dir(project.path().join(name)).expect("module dir");
        std::fs::write(project.path().join(name).join("pom.xml"), pom).expect("write module");
    };
    write_module(
        "a",
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
<artifactId>corp-parent</artifactId><version>1.0</version><relativePath/></parent>\
<artifactId>a</artifactId>{}</project>",
            own(a_url)
        ),
    );
    if let Some(b_url) = b_url {
        write_module(
            "b",
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>b</artifactId><version>1.0</version>{}</project>",
                own(b_url)
            ),
        );
    }
    write_repo_toml(
        project.path(),
        "configured",
        &format!("http://{}/maven/", parent.addr()),
    );
    (project, parent)
}

/// Doctor probes a repository a wholly local module declares as the
/// project's own, whichever module declares it first.
#[test]
fn doctor_probes_with_its_credential_a_repository_a_local_module_also_declares() {
    let own = spawn_probed_repository();
    let port = own.addr().port();
    let (project, _parent) = doctor_reactor(
        &FROM_FETCHED.replace("{port}", &port.to_string()),
        Some(&format!("http://localhost:{port}/d-1.0/")),
    );
    let home = home_with_own_credential();
    let output = run(project.path(), home.path(), &["doctor"]);
    assert!(
        (own.requests().iter()).any(|request| request.header("authorization").is_some()),
        "{}",
        report(&output)
    );
}

/// Doctor probes a repository of a `[lock] jdks` target under the Maven
/// 3.10 credential scope a sync there reads, which binds `central` to the
/// origin `maven.repo.central` names on that JDK.
#[test]
fn doctor_probes_a_jdk_target_under_its_credential_scope() {
    let own = StubServer::start(|request| {
        with_sha1(
            &request.path,
            [
                ("/r/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                ("/r/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
            ],
        )
    });
    let project = tempfile::tempdir().expect("project");
    std::fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>app</artifactId><version>1.0</version><repositories><repository><id>central</id>\
<url>https://repo1.maven.org/r/</url></repository></repositories><dependencies><dependency>\
<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>\
</dependencies></project>",
    )
    .expect("write pom.xml");
    std::fs::write(
        project.path().join("raeva.toml"),
        "[lock]\nmaven = \"3.10\"\njdks = [\"17\"]\n",
    )
    .expect("write raeva.toml");
    // `central` is bound to repo1.maven.org, which reaches `own`, on the
    // host's JDK, 1, and to repo17.maven.org on the target's.
    std::fs::create_dir(project.path().join(".mvn")).expect(".mvn");
    std::fs::write(
        project.path().join(".mvn/maven.config"),
        "-Dmaven.repo.central=https://repo${java.specification.version}.maven.org/c/\n",
    )
    .expect("write maven.config");
    let home = tempfile::tempdir().expect("home");
    std::fs::create_dir(home.path().join(".m2")).expect("create .m2");
    std::fs::write(
        home.path().join(".m2/settings.xml"),
        "<settings><servers><server><id>central</id><username>ci</username>\
         <password>private-password</password></server></servers></settings>",
    )
    .expect("write settings.xml");
    let on_host_jdk = |args: &[&str]| {
        raeva_command(project.path(), home.path())
            .env("RAEVA_RETRIES", "0")
            .env("JAVA_HOME", home.path().join("no-java-home"))
            .env("JAVA_VERSION", "1")
            .env(rv_repo::CENTRAL_TEST_ENV, own.addr().to_string())
            .args(args)
            .output()
            .expect("run raeva")
    };
    let authorized = |from: usize| {
        (own.requests().into_iter().skip(from))
            .filter(|request| request.header("authorization").is_some())
            .map(|request| request.path)
            .collect::<Vec<_>>()
    };
    let output = on_host_jdk(&["sync"]);
    assert_success(&output, "sync");
    assert_eq!(
        authorized(0),
        Vec::<String>::new(),
        "sync: {}",
        report(&output)
    );
    let before = own.requests().len();
    let output = on_host_jdk(&["doctor"]);
    assert_eq!(
        authorized(before),
        Vec::<String>::new(),
        "doctor: {}",
        report(&output)
    );
}

/// A sync of linux alone takes the POM of `lib` that windows read from
/// `own`, which only windows' profile declares, and windows' declaration
/// reads a value the fetched parent may decide: the restore sends `own` no
/// credential.
#[test]
fn a_kept_platforms_repository_restores_without_a_credential_a_fetched_value_may_redirect() {
    let own = StubServer::start(|request| {
        with_sha1(
            &request.path,
            [
                ("/d-1.0/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                ("/d-1.0/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
                ("/a/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
            ],
        )
    });
    let port = own.addr().port();
    let parent = spawn_parent_repository();
    let project = tempfile::tempdir().expect("project");
    let profile = |family: &str, id: &str, url: &str| {
        format!(
            "<profile><id>{family}</id><activation><os><family>{family}</family></os>\
</activation><repositories><repository><id>{id}</id><url>{url}</url></repository>\
</repositories></profile>"
        )
    };
    std::fs::write(
        project.path().join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
<artifactId>corp-parent</artifactId><version>1.0</version><relativePath/></parent>\
<artifactId>app</artifactId><dependencies><dependency><groupId>org.example</groupId>\
<artifactId>lib</artifactId><version>1.0</version></dependency></dependencies>\
<profiles>{}{}</profiles></project>",
            profile("unix", "a", &format!("http://localhost:{port}/a/")),
            profile(
                "windows",
                "own",
                &FROM_FETCHED.replace("{port}", &port.to_string())
            ),
        ),
    )
    .expect("write pom.xml");
    write_repo_toml(
        project.path(),
        "configured",
        &format!("http://{}/maven/", parent.addr()),
    );
    let home = home_with_own_credential();
    let output = run(
        project.path(),
        home.path(),
        &["sync", "--platforms", "linux-x86_64,windows-x86_64"],
    );
    assert_success(&output, "lock both platforms");
    let lock = std::fs::read_to_string(project.path().join("raeva.lock")).expect("lock");
    let fresh = home_with_own_credential();
    let before = own.requests().len();
    let output = run(
        project.path(),
        fresh.path(),
        &["sync", "--platforms", "linux-x86_64"],
    );
    let requests: Vec<_> = (own.requests().into_iter().skip(before))
        .map(|request| {
            (
                request.path.clone(),
                request.header("authorization").is_some(),
            )
        })
        .collect();
    assert!(
        requests.iter().all(|(_, authorized)| !authorized),
        "{requests:?} {lock} {}",
        report(&output)
    );
}

/// `export-m2 --with-sources` fetches a sources jar from the repository
/// without the credential.
#[test]
fn sources_for_the_export_take_no_credential_a_fetched_value_may_redirect() {
    let locked = Locked::new(Lineage::Fetched, FROM_FETCHED);
    let m2 = tempfile::tempdir().expect("m2");
    let m2 = m2.path().to_str().expect("utf-8 path");
    let output = run(
        locked.project.path(),
        locked.home.path(),
        &["export-m2", "--with-sources", "--m2-path", m2],
    );
    assert_eq!(
        locked.authorized(),
        Vec::<String>::new(),
        "{}",
        report(&output)
    );
    // The POM declares the origin, at a URL that reads the fetched
    // parent's version.
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(
            "skipping classifier jars: raeva.lock records an origin that no configured \
             repository or mirror names and no project POM declares at a URL raeva works out \
             without reading a fetched parent"
        ),
        "{}",
        report(&output)
    );
}

/// `doctor` probes the repository without the credential.
#[test]
fn doctor_probes_without_a_credential_a_repository_a_fetched_value_may_redirect() {
    let locked = Locked::new(Lineage::Fetched, FROM_FETCHED);
    let output = run(locked.project.path(), locked.home.path(), &["doctor"]);
    assert_eq!(
        locked.authorized(),
        Vec::<String>::new(),
        "{}",
        report(&output)
    );
}

/// A repository the POMs vouch for restores from the lock with its
/// credential and without a resolution: one a local parent declares with an
/// expression in its URL, and one with its URL written out under a fetched
/// parent.
#[test]
fn a_repository_the_poms_vouch_for_restores_with_its_credential() {
    for (lineage, url) in [
        (
            Lineage::Local,
            "http://localhost:{port}/d-${project.version}/",
        ),
        (Lineage::Fetched, "http://localhost:{port}/d-1.0/"),
    ] {
        let locked = Locked::new(lineage, url);
        let lock = locked.lock();
        locked.empty_store();
        let output = run(locked.project.path(), locked.home.path(), &["sync"]);
        assert_success(&output, url);
        assert_eq!(
            locked.authorized(),
            ["/d-1.0/org/example/lib/1.0/lib-1.0.jar"],
            "{url}: {}",
            report(&output)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Checked"), "{url}: {stderr}");
        assert_eq!(locked.lock(), lock, "{url}");
    }
}

/// Maven 3.10's built-in `central` reads `maven.repo.central`. A fetched
/// parent that defines it, or a local value that reads the version the
/// fetched parent passes on, does not move the credential for `central` to
/// a host of its choosing; a local parent, `.mvn/maven.config` or `-D`
/// choose for the project, and the restore sends it there.
#[test]
fn a_fetched_parent_does_not_move_the_central_credential() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut failures = Vec::new();
    let withheld = |case: &str| matches!(case, "fetched parent" | "fetched version");
    for case in [
        "fetched parent",
        "fetched version",
        "local parent",
        "maven.config",
        "-D",
        "maven.config reading a user value",
    ] {
        for args in [
            &["sync"][..],
            &["sync", "--frozen"],
            &["lock", "verify", "--download"],
            &["export-m2"],
        ] {
            let chosen = StubServer::start(|request| {
                with_sha1(
                    &request.path,
                    [
                        ("/c/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                        ("/c/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
                        ("/c1.0/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                        ("/c1.0/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
                    ],
                )
            });
            let host = format!("localhost:{}", chosen.addr().port());
            let url = match case {
                "fetched version" => format!("http://{host}/c1.0/"),
                _ => format!("http://{host}/c/"),
            };
            let property =
                format!("<properties><maven.repo.central>{url}</maven.repo.central></properties>");
            let defines = Arc::new(AtomicBool::new(false));
            let parent = {
                let defines = Arc::clone(&defines);
                let property = property.clone();
                StubServer::start(move |request| {
                    let properties = match defines.load(Ordering::SeqCst) {
                        true => property.as_str(),
                        false => "",
                    };
                    let parent = format!(
                        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
<artifactId>corp-parent</artifactId><version>1.0</version><packaging>pom</packaging>{properties}\
</project>"
                    );
                    with_sha1(
                        &request.path,
                        [(
                            "/maven/com/example/corp-parent/1.0/corp-parent-1.0.pom",
                            parent,
                        )],
                    )
                })
            };
            let project = tempfile::tempdir().expect("project");
            let dependency = "<dependencies><dependency><groupId>org.example</groupId>\
<artifactId>lib</artifactId><version>1.0</version></dependency></dependencies>";
            let parent_element = match case {
                "local parent" => {
                    std::fs::create_dir(project.path().join("parent")).expect("parent dir");
                    std::fs::write(
                        project.path().join("parent/pom.xml"),
                        format!(
                            "<project><modelVersion>4.0.0</modelVersion><groupId>com.example\
</groupId><artifactId>local</artifactId><version>1.0</version><packaging>pom</packaging>\
{property}</project>"
                        ),
                    )
                    .expect("write parent/pom.xml");
                    "<parent><groupId>com.example</groupId><artifactId>local</artifactId>\
<version>1.0</version><relativePath>parent/pom.xml</relativePath></parent>"
                }
                _ => {
                    "<parent><groupId>com.example</groupId><artifactId>corp-parent</artifactId>\
<version>1.0</version><relativePath/></parent>"
                }
            };
            std::fs::write(
                project.path().join("pom.xml"),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion>{parent_element}\
<artifactId>app</artifactId>{dependency}</project>"
                ),
            )
            .expect("write pom.xml");
            std::fs::write(
                project.path().join("raeva.toml"),
                format!(
                    "[lock]\nmaven = \"3.10\"\n\n[[repositories]]\nid = \"configured\"\n\
                     url = \"http://{}/maven/\"\n",
                    parent.addr()
                ),
            )
            .expect("write raeva.toml");
            // Maven 3.10 binds a credential to origins unless it is scoped
            // by id, as Maven 3.9 scopes it.
            let scope = "-Dmaven.repository.credentialScope=id\n";
            let config = match case {
                "maven.config" | "fetched parent" | "fetched version" => {
                    format!("{scope}-Dmaven.repo.central={url}\n")
                }
                "maven.config reading a user value" => format!(
                    "{scope}-Dcentral.dir=c\n-Dmaven.repo.central=http://{host}/${{central.dir}}/\n"
                ),
                _ => scope.to_string(),
            };
            std::fs::create_dir(project.path().join(".mvn")).expect(".mvn");
            std::fs::write(project.path().join(".mvn/maven.config"), config)
                .expect("write maven.config");
            let home = tempfile::tempdir().expect("home");
            std::fs::create_dir(home.path().join(".m2")).expect("create .m2");
            std::fs::write(
                home.path().join(".m2/settings.xml"),
                "<settings><servers><server><id>central</id><username>ci</username>\
                 <password>private-password</password></server></servers></settings>",
            )
            .expect("write settings.xml");
            let define = format!("-Dmaven.repo.central={url}");
            let defined = match case {
                "-D" => &[define.as_str()][..],
                _ => &[],
            };
            let output = run(project.path(), home.path(), &[&["sync"], defined].concat());
            assert_success(&output, case);
            assert!(
                (chosen.requests().iter()).any(|request| request.header("authorization").is_some()),
                "{case}: the lock is made with the credential: {:?} {}",
                (chosen.requests().iter())
                    .map(|request| (
                        request.path.clone(),
                        request.header("authorization").is_some()
                    ))
                    .collect::<Vec<_>>(),
                report(&output)
            );
            let mut properties = String::new();
            if withheld(case) {
                std::fs::write(project.path().join(".mvn/maven.config"), scope)
                    .expect("write maven.config");
            }
            match case {
                "fetched parent" => defines.store(true, Ordering::SeqCst),
                "fetched version" => properties.push_str(&format!(
                    "<maven.repo.central>http://{host}/c${{project.version}}/</maven.repo.central>"
                )),
                _ => {}
            }
            // The check export-m2 runs restores what it finds drifted.
            if args == ["export-m2"] {
                properties.push_str("<changed>1</changed>");
            }
            if !properties.is_empty() {
                let pom = project.path().join("pom.xml");
                let written = std::fs::read_to_string(&pom).expect("read pom.xml");
                let changed = written.replace(
                    "<artifactId>app</artifactId>",
                    &format!("<artifactId>app</artifactId><properties>{properties}</properties>"),
                );
                std::fs::write(&pom, changed).expect("write pom.xml");
            }
            std::fs::remove_dir_all(home.path().join("store")).expect("remove the store");
            let before = chosen.requests().len();
            let output = run(project.path(), home.path(), &[args, defined].concat());
            let authorized: Vec<_> = (chosen.requests().into_iter().skip(before))
                .filter(|request| request.header("authorization").is_some())
                .map(|request| request.path)
                .collect();
            let sent = (authorized.iter()).any(|path| path.ends_with("/lib-1.0.jar"));
            if sent == withheld(case) {
                failures.push(format!(
                    "{case} {args:?}: {authorized:?} {}",
                    report(&output)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}
