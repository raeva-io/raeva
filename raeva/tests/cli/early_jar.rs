//! A jar the walk places is fetched early, from the repository the walk
//! will ask first, while the resolution goes on. What raeva.lock records
//! of it is the walk's answer alone: the same whether that fetch had ended
//! when the walk asked for the jar or was still under way.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{run_raeva, sha1_hex, sha256_hex};

/// What `first` answers for the jar of `t:d:1`.
#[derive(Clone, Copy, Debug)]
enum Jar {
    /// A 404, 200 ms late.
    SlowMissing,
    /// The jar, without checksum files.
    Plain,
    /// The jar, with its SHA-256 file.
    Checked,
    /// The jar, with its SHA-1 file and no SHA-256 file.
    Sha1Only,
    /// The jar, with a SHA-256 file of other bytes and no other.
    Wrong,
}

/// Where the early fetch of the jar of `t:d:1` stands when the walk asks
/// for it.
#[derive(Clone, Copy, Debug)]
enum Early {
    /// Ended: the walk waits 500 ms for the POM of `t:x:1`.
    Ended,
    /// Under way: the walk waits 300 ms for that POM, and the jar is
    /// answered 800 ms late.
    UnderWay,
}

/// What raeva.lock records of the jar of `t:d:1`, or the exit code.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Recorded {
    Locked {
        repo: &'static str,
        missing_checksum: bool,
    },
    Failed(i32),
}

type Log = Arc<Mutex<Vec<(String, Instant)>>>;

fn pom(artifact: &str, body: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
<artifactId>{artifact}</artifactId><version>1</version>{body}</project>"
    )
}

fn depends_on(artifacts: &[&str]) -> String {
    let declared: String = (artifacts.iter())
        .map(|artifact| {
            format!(
                "<dependency><groupId>t</groupId><artifactId>{artifact}</artifactId>\
<version>1</version></dependency>"
            )
        })
        .collect();
    format!("<dependencies>{declared}</dependencies>")
}

fn path(artifact: &str, extension: &str) -> String {
    format!("/t/{artifact}/1/{artifact}-1.{extension}")
}

/// A repository whose `answer` gives the response to a path, `None` for a
/// 404, and the paths it was asked, with when.
fn stub(answer: impl Fn(&str) -> Option<Response> + Send + Sync + 'static) -> (StubServer, Log) {
    let log = Log::default();
    let asked = Arc::clone(&log);
    let server = StubServer::start(move |request| {
        let now = Instant::now();
        asked.lock().unwrap().push((request.path.clone(), now));
        answer(&request.path).unwrap_or_else(|| Response::new(404, ""))
    });
    (server, log)
}

/// `body` at `file`, with its SHA-256 file.
fn checked(asked: &str, file: &str, body: &[u8]) -> Option<Response> {
    match asked.strip_prefix(file) {
        Some("") => Some(Response::new(200, body.to_vec())),
        Some(".sha256") => Some(Response::new(200, sha256_hex(body))),
        _ => None,
    }
}

/// The first time `log` holds `wanted`, and how many times.
fn asked(log: &Log, wanted: &str) -> (Option<Instant>, usize) {
    let log = log.lock().unwrap();
    let mut times = log.iter().filter(|(path, _)| path == wanted);
    let first = times.next().map(|(_, at)| *at);
    (first, first.map_or(0, |_| 1 + times.count()))
}

/// `raeva sync` of `t:app:1`, which depends on `t:d:1` and on `t:w:1`,
/// which depends on `t:x:1`, from `first`, then `second`. `second` serves
/// every POM and jar with its SHA-256 file; `first` serves the POM of
/// `t:d:1` too when `pom_in_first`, and its jar as `jar` says. What the
/// lock records, or the exit code, and the lock or the error output, with
/// the repositories named and what names their ports left out.
fn sync(pom_in_first: bool, jar: Jar, allow: bool, early: Early) -> (Recorded, String) {
    let what = format!("{pom_in_first} {jar:?} {allow} {early:?}");
    let bytes = rv_test_support::jar(b"d");
    let d_pom = pom("d", "");
    let (x_late, jar_late) = match early {
        Early::Ended => (Duration::from_millis(500), Duration::ZERO),
        Early::UnderWay => (Duration::from_millis(300), Duration::from_millis(800)),
    };
    let (d_jar, d_pom_path, x_pom) = (path("d", "jar"), path("d", "pom"), path("x", "pom"));
    // The walk asks the repository that served the POM first, and the
    // early fetch asks it too.
    let held = move |in_first: bool, late: Duration, response: Response| {
        let held = if in_first == pom_in_first {
            jar_late
        } else {
            Duration::ZERO
        };
        response.delayed(late + held)
    };
    let (first, first_log) = {
        let (bytes, d_pom, d_jar, d_pom_path) = (
            bytes.clone(),
            d_pom.clone(),
            d_jar.clone(),
            d_pom_path.clone(),
        );
        stub(move |asked| {
            if pom_in_first && let Some(answer) = checked(asked, &d_pom_path, d_pom.as_bytes()) {
                return Some(answer);
            }
            let sidecar = asked.strip_prefix(d_jar.as_str())?;
            match (jar, sidecar) {
                (Jar::SlowMissing, "") => {
                    let late = Duration::from_millis(200);
                    Some(held(true, late, Response::new(404, "")))
                }
                (Jar::SlowMissing, _) => None,
                (_, "") => Some(held(
                    true,
                    Duration::ZERO,
                    Response::new(200, bytes.clone()),
                )),
                (Jar::Checked, ".sha256") => Some(Response::new(200, sha256_hex(&bytes))),
                (Jar::Sha1Only, ".sha1") => Some(Response::new(200, sha1_hex(&bytes))),
                (Jar::Wrong, ".sha256") => Some(Response::new(200, sha256_hex(b"other"))),
                _ => None,
            }
        })
    };
    let (second, second_log) = {
        let (d_jar, x_pom) = (d_jar.clone(), x_pom.clone());
        let (w, x) = (pom("w", &depends_on(&["x"])), pom("x", ""));
        stub(move |asked| {
            if asked == d_jar {
                return Some(held(
                    false,
                    Duration::ZERO,
                    Response::new(200, bytes.clone()),
                ));
            }
            if asked == x_pom {
                return Some(Response::new(200, x.clone()).delayed(x_late));
            }
            (checked(asked, &d_pom_path, d_pom.as_bytes()))
                .or_else(|| checked(asked, &d_jar, &bytes))
                .or_else(|| checked(asked, &path("w", "pom"), w.as_bytes()))
                .or_else(|| checked(asked, &x_pom, x.as_bytes()))
                .or_else(|| checked(asked, &path("w", "jar"), b"w"))
                .or_else(|| checked(asked, &path("x", "jar"), b"x"))
        })
    };
    let project = TempDir::new().unwrap();
    let app = pom("app", &depends_on(&["d", "w"]));
    fs::write(project.path().join("pom.xml"), app).unwrap();
    let toml = format!(
        "[[repositories]]\nid = \"first\"\nurl = \"http://{}/\"\n\n\
[[repositories]]\nid = \"second\"\nurl = \"http://{}/\"\n",
        first.addr(),
        second.addr()
    );
    fs::write(project.path().join("raeva.toml"), toml).unwrap();
    let home = TempDir::new().unwrap();
    let mut args = vec!["sync"];
    if allow {
        args.push("--allow-missing-checksums");
    }
    let output = run_raeva(project.path(), home.path(), &args);

    let walk_first = if pom_in_first {
        &first_log
    } else {
        &second_log
    };
    let (jar_at, jars) = asked(walk_first, &d_jar);
    let (x_at, _) = asked(&second_log, &x_pom);
    let (jar_at, x_at) = (jar_at.expect(&what), x_at.expect(&what));
    assert!(jar_at < x_at + x_late, "{what}: asked early");
    assert_eq!(jars, 1, "{what}: the walk takes the early answer");

    let text = match output.status.code() {
        Some(0) => fs::read_to_string(project.path().join("raeva.lock")).unwrap(),
        _ => String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    let text = (text.replace(&first.addr().to_string(), "first"))
        .replace(&second.addr().to_string(), "second");
    // The hashes of the configuration and of the graph name the ports, and
    // `repo_ids` lists the repositories by URL.
    let mut ids: Vec<&str> = (text.lines())
        .filter(|line| line.contains(r"/\t"))
        .collect();
    ids.sort_unstable();
    let mut ids = ids.into_iter();
    let text: String = (text.lines())
        .filter(|line| !line.starts_with("config_hash = ") && !line.starts_with("graph = "))
        .map(|line| match line.contains(r"/\t") {
            true => ids.next().unwrap_or_default(),
            false => line,
        })
        .map(|line| format!("{line}\n"))
        .collect();
    let recorded = match output.status.code() {
        Some(0) => {
            // `t:d:1` sorts first.
            let at = text.find("[[platforms.artifacts]]").expect(&what);
            let row = &text[at..];
            let row = &row[..row.find("[platforms.artifacts.coordinate]").expect(&what)];
            let repo = ["first", "second"]
                .into_iter()
                .find(|repo| row.contains(&format!("repo_url = \"http://{repo}/\"")))
                .expect(&what);
            Recorded::Locked {
                repo,
                missing_checksum: row.contains("\nmissing_checksum = true\n"),
            }
        }
        code => Recorded::Failed(code.expect(&what)),
    };
    (recorded, text)
}

/// Each row, synced with the early fetch ended and under way at once,
/// records `expected` both ways, and the two runs write the same lock or
/// fail alike.
fn check(rows: &[(bool, Jar, bool, Recorded)]) {
    for (pom_in_first, jar, allow, expected) in rows {
        let (pom_in_first, jar, allow) = (*pom_in_first, *jar, *allow);
        let (ended, under_way) = std::thread::scope(|scope| {
            let ended = scope.spawn(move || sync(pom_in_first, jar, allow, Early::Ended));
            let under_way = sync(pom_in_first, jar, allow, Early::UnderWay);
            (ended.join().unwrap(), under_way)
        });
        let what = format!("{pom_in_first} {jar:?} {allow}");
        assert_eq!(&ended.0, expected, "{what}: ended");
        assert_eq!(&under_way.0, expected, "{what}: under way");
        assert_eq!(ended.1, under_way.1, "{what}");
    }
}

/// The repository recorded is the first the walk finds the jar in, asking
/// the one that served the POM first: `second` when only it serves the
/// POM, though `first` has the jar without checksum files; `first` when
/// both serve the POM and the jar with checksums; `second` when `first`
/// answers its 404 late.
#[test]
fn an_early_jar_leaves_the_recorded_repository_to_the_walk() {
    let second = Recorded::Locked {
        repo: "second",
        missing_checksum: false,
    };
    let first = Recorded::Locked {
        repo: "first",
        missing_checksum: false,
    };
    check(&[
        (false, Jar::Plain, true, second),
        (true, Jar::Checked, false, first),
        (true, Jar::SlowMissing, false, second),
    ]);
}

/// Whether the jar counts as checked is the walk's call: a jar without
/// checksum files is refused, or accepted under
/// `--allow-missing-checksums` and marked, and a SHA-1 file alone checks
/// it.
#[test]
fn an_early_jar_leaves_the_missing_checksum_mark_to_the_walk() {
    check(&[
        (true, Jar::Plain, false, Recorded::Failed(5)),
        (
            true,
            Jar::Plain,
            true,
            Recorded::Locked {
                repo: "first",
                missing_checksum: true,
            },
        ),
        (
            true,
            Jar::Sha1Only,
            false,
            Recorded::Locked {
                repo: "first",
                missing_checksum: false,
            },
        ),
    ]);
}

/// A jar whose checksum file does not match fails the sync, with
/// `--allow-missing-checksums` too.
#[test]
fn an_early_jar_leaves_a_checksum_failure_to_the_walk() {
    check(&[
        (true, Jar::Wrong, false, Recorded::Failed(9)),
        (true, Jar::Wrong, true, Recorded::Failed(9)),
    ]);
}

/// The dependencies on `t:d:1` with `classifier`.
fn classified(classifier: &str) -> String {
    format!(
        "<dependencies><dependency><groupId>t</groupId><artifactId>d</artifactId>\
<version>1</version><classifier>{classifier}</classifier></dependency></dependencies>"
    )
}

/// Two modules that share their first repository, `common`, which serves
/// the wrappers `t:wa:1` and `t:wb:1` and lacks `t:d:1`. Module `ma`
/// declares `a`, which serves the POM of `t:d:1` and its `left` and
/// `right` jars with checksum files, and depends on `wa`, which depends on
/// `left`. Module `mb` declares `b`, which serves the POM, and the `right`
/// jar without checksum files, and depends on `wb`, which depends on
/// `right`. Each module manages the version it reaches, so each jar is
/// fetched early once its POM is read. `wa` or, when `late_wa` is unset,
/// `wb` is answered 800 ms late.
struct TwoModules {
    common: StubServer,
    a: (StubServer, Log),
    b: (StubServer, Log),
    late_wa: Arc<AtomicBool>,
}

const LEFT: &str = "/t/d/1/d-1-left.jar";
const RIGHT: &str = "/t/d/1/d-1-right.jar";

impl TwoModules {
    fn start() -> Self {
        let d_pom = pom("d", "");
        let a = {
            let d_pom = d_pom.clone();
            stub(move |asked| {
                (checked(asked, &path("d", "pom"), d_pom.as_bytes()))
                    .or_else(|| checked(asked, LEFT, &rv_test_support::jar(b"left")))
                    .or_else(|| checked(asked, RIGHT, &rv_test_support::jar(b"right")))
            })
        };
        let b = stub(move |asked| {
            if asked == RIGHT {
                return Some(Response::new(200, rv_test_support::jar(b"right")));
            }
            checked(asked, &path("d", "pom"), d_pom.as_bytes())
        });
        let late_wa = Arc::new(AtomicBool::new(false));
        let (common, _) = {
            let late_wa = Arc::clone(&late_wa);
            stub(move |asked| {
                for (wrapper, classifier, late) in [("wa", "left", true), ("wb", "right", false)] {
                    let body = pom(wrapper, &classified(classifier));
                    if asked == path(wrapper, "pom") && late == late_wa.load(Ordering::SeqCst) {
                        let late = Duration::from_millis(800);
                        return Some(Response::new(200, body).delayed(late));
                    }
                    let jar = rv_test_support::jar(b"w");
                    let answer = (checked(asked, &path(wrapper, "pom"), body.as_bytes()))
                        .or_else(|| checked(asked, &path(wrapper, "jar"), &jar));
                    if answer.is_some() {
                        return answer;
                    }
                }
                None
            })
        };
        Self {
            common,
            a,
            b,
            late_wa,
        }
    }

    /// `raeva sync --allow-missing-checksums` of the two modules on `home`,
    /// and the lock.
    fn sync(&self, home: &Path) -> String {
        let project = TempDir::new().unwrap();
        let root =
            "<packaging>pom</packaging><modules><module>ma</module><module>mb</module></modules>";
        fs::write(project.path().join("pom.xml"), pom("root", root)).unwrap();
        for (module, id, addr, wrapper, classifier) in [
            ("ma", "a", self.a.0.addr(), "wa", "left"),
            ("mb", "b", self.b.0.addr(), "wb", "right"),
        ] {
            fs::create_dir(project.path().join(module)).unwrap();
            let body = format!(
                "<repositories><repository><id>{id}</id><url>http://{addr}/</url>\
</repository></repositories><dependencyManagement>{}</dependencyManagement>{}",
                classified(classifier),
                depends_on(&[wrapper])
            );
            fs::write(
                project.path().join(module).join("pom.xml"),
                pom(module, &body),
            )
            .unwrap();
        }
        let toml = format!(
            "[[repositories]]\nid = \"common\"\nurl = \"http://{}/\"\n",
            self.common.addr()
        );
        fs::write(project.path().join("raeva.toml"), toml).unwrap();
        let args = ["sync", "--allow-missing-checksums"];
        let output = run_raeva(project.path(), home, &args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(project.path().join("raeva.lock")).unwrap()
    }
}

/// Whichever wrapper is answered late, each module's jar is asked only of
/// that module's repositories: `a` is asked for nothing of `right`, nor
/// `b` for anything of `left`, though both modules read the POM of
/// `t:d:1` behind the same first repository.
#[test]
fn an_early_jar_asks_only_its_own_modules_repositories() {
    let modules = TwoModules::start();
    for wa_late in [false, true] {
        modules.late_wa.store(wa_late, Ordering::SeqCst);
        let since = |log: &Log| log.lock().unwrap().len();
        let (a_since, b_since) = (since(&modules.a.1), since(&modules.b.1));
        let home = TempDir::new().unwrap();
        modules.sync(home.path());
        let asked = |log: &Log, from: usize, file: &str| -> Vec<String> {
            (log.lock().unwrap()[from..].iter())
                .filter(|(path, _)| path.starts_with(file))
                .map(|(path, _)| path.clone())
                .collect()
        };
        let what = format!("wa late: {wa_late}");
        assert_eq!(
            asked(&modules.a.1, a_since, RIGHT),
            Vec::<String>::new(),
            "{what}"
        );
        assert_eq!(
            asked(&modules.b.1, b_since, LEFT),
            Vec::<String>::new(),
            "{what}"
        );
    }
}

/// The store holds `right` as `a` served it. Whichever wrapper is answered
/// late, `right` is locked from `b` and marked as accepted without a
/// checksum file: an early fetch that looks into the store counts nothing
/// as checked.
#[test]
fn an_early_jar_leaves_another_modules_mark_alone() {
    let modules = TwoModules::start();
    for wa_late in [false, true] {
        modules.late_wa.store(wa_late, Ordering::SeqCst);
        let home = TempDir::new().unwrap();
        let seed = TempDir::new().unwrap();
        fs::write(
            seed.path().join("pom.xml"),
            pom("seed", &classified("right")),
        )
        .unwrap();
        let toml = format!(
            "[[repositories]]\nid = \"a\"\nurl = \"http://{}/\"\n",
            modules.a.0.addr()
        );
        fs::write(seed.path().join("raeva.toml"), toml).unwrap();
        let output = run_raeva(seed.path(), home.path(), &["sync"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The POMs are read again.
        fs::remove_file(home.path().join("metadata.db")).unwrap();

        let lock = modules.sync(home.path());
        let row = (lock.split("[[platforms.artifacts]]"))
            .find(|row| row.contains("classifier = \"right\""))
            .expect(&lock);
        let b = format!("repo_url = \"http://{}/\"", modules.b.0.addr());
        assert!(row.contains(&b), "{row}");
        let what = format!("wa late: {wa_late}");
        assert!(row.contains("\nmissing_checksum = true\n"), "{what}: {row}");
    }
}

/// `t:app:1` depends on `t:d:1` and on `t:w:1`, which depends on `t:x:1`,
/// whose POM is answered 500 ms late, so the jar of `t:d:1` is fetched early.
/// That early request is answered 429 with a `Retry-After` of 3 s, which
/// holds back no other request: the walk asks for the jar of `t:x:1` well
/// before it, and for the jar of `t:d:1` again itself.
#[test]
fn a_busy_answer_to_an_early_jar_holds_back_nothing() {
    let jar = rv_test_support::jar(b"j");
    let busy = AtomicBool::new(true);
    let (repo, log) = stub(move |asked| {
        if asked == path("d", "jar") && busy.swap(false, Ordering::SeqCst) {
            return Some(Response::new(429, "").header("Retry-After", "3"));
        }
        for (artifact, body) in [
            ("d", String::new()),
            ("w", depends_on(&["x"])),
            ("x", String::new()),
        ] {
            let body = pom(artifact, &body);
            if artifact == "x" && asked == path("x", "pom") {
                return Some(Response::new(200, body).delayed(Duration::from_millis(500)));
            }
            let answer = (checked(asked, &path(artifact, "pom"), body.as_bytes()))
                .or_else(|| checked(asked, &path(artifact, "jar"), &jar));
            if answer.is_some() {
                return answer;
            }
        }
        None
    });
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        pom("app", &depends_on(&["d", "w"])),
    )
    .unwrap();
    let toml = format!(
        "[[repositories]]\nid = \"r\"\nurl = \"http://{}/\"\n",
        repo.addr()
    );
    fs::write(project.path().join("raeva.toml"), toml).unwrap();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    let (x_pom, _) = asked(&log, &path("x", "pom"));
    let (d_jar, d_asked) = asked(&log, &path("d", "jar"));
    let (x_jar, _) = asked(&log, &path("x", "jar"));
    let (d_jar, x_jar) = (d_jar.unwrap(), x_jar.unwrap());
    assert!(
        d_jar < x_pom.unwrap() + Duration::from_millis(500),
        "not early"
    );
    assert_eq!(d_asked, 2);
    let held = x_jar.saturating_duration_since(d_jar);
    assert!(held < Duration::from_secs(2), "{held:?}\n{said}");
}

/// `east` and then `west` are one URL under two ids, and only `west` has a
/// credential. The POM of `t:d:1` is served only with the credential, so
/// `west` serves it, and the jar to anyone. The walk asks the first of the
/// two for the jar, `east`, which serves it; so the jar fetched early is
/// asked of `east` too, and no request for it carries the credential.
#[test]
fn an_early_jar_asks_the_repository_the_walk_asks_first() {
    let jar = rv_test_support::jar(b"j");
    let log = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let repo = {
        let log = Arc::clone(&log);
        StubServer::start(move |request| {
            let sent = request.header("authorization").is_some();
            log.lock().unwrap().push((request.path.clone(), sent));
            let asked = request.path.as_str();
            if asked.starts_with(&path("d", "pom")) && !sent {
                return Response::new(404, "");
            }
            for (artifact, body) in [
                ("d", String::new()),
                ("w", depends_on(&["x"])),
                ("x", String::new()),
            ] {
                let body = pom(artifact, &body);
                if artifact == "x" && asked == path("x", "pom") {
                    return Response::new(200, body).delayed(Duration::from_millis(500));
                }
                let answer = (checked(asked, &path(artifact, "pom"), body.as_bytes()))
                    .or_else(|| checked(asked, &path(artifact, "jar"), &jar));
                if let Some(answer) = answer {
                    return answer;
                }
            }
            Response::new(404, "")
        })
    };
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let auth = "[[auth]]\nid = \"west\"\ntoken = \"made-up-token\"\n";
    fs::write(home.path().join("config.toml"), auth).unwrap();
    fs::write(
        project.path().join("pom.xml"),
        pom("app", &depends_on(&["d", "w"])),
    )
    .unwrap();
    let url = format!("http://{}/", repo.addr());
    let toml = format!(
        "[[repositories]]\nid = \"east\"\nurl = \"{url}\"\n\n\
[[repositories]]\nid = \"west\"\nurl = \"{url}\"\n"
    );
    fs::write(project.path().join("raeva.toml"), toml).unwrap();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    let log = log.lock().unwrap();
    let d_pom = (log.iter()).find(|(asked, sent)| *asked == path("d", "pom") && *sent);
    assert!(d_pom.is_some(), "{log:?}");
    let jars: Vec<bool> = (log.iter())
        .filter(|(asked, _)| *asked == path("d", "jar"))
        .map(|(_, sent)| *sent)
        .collect();
    assert_eq!(jars, [false], "{log:?}");
}
