//! What a sync that cannot reach its repository tells the user: the cause
//! of the failure, each wait before a retry, and how many attempts it made.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::{
    assert_status, closing_server, lib_project, raeva_command, sha256_hex, with_sha1,
    write_repo_toml,
};
use rv_test_support::http::{Response, StubServer};
use rv_test_support::net::RefusingPort;
use tempfile::TempDir;

#[test]
fn a_refused_connection_names_its_cause() {
    let refusing = RefusingPort::bind();
    let project = lib_project(&format!("http://{}/maven/", refusing.addr()));
    let home = TempDir::new().expect("home");
    let output = raeva_command(project.path(), home.path())
        .arg("sync")
        .output()
        .expect("run raeva sync");
    assert_status(&output, 4, "refused connection");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(": connection refused"), "{stderr}");
}

/// A `Retry-After` longer than raeva waits fails the sync at once, and the
/// error says why it did not ask again.
#[test]
fn a_retry_after_past_the_cap_is_not_waited_for() {
    let server = StubServer::start(|_| Response::new(429, "").header("Retry-After", "301"));
    let project = lib_project(&format!("http://{}/maven/", server.addr()));
    let home = TempDir::new().expect("home");
    let start = Instant::now();
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_RETRIES", "1")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );
    assert_status(&output, 4, "rate limited");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("asked for 301 s"), "{stderr}");
    let paths: Vec<String> = server.requests().into_iter().map(|r| r.path).collect();
    let poms = paths.iter().filter(|path| path.ends_with("/lib-1.0.pom"));
    assert_eq!(poms.count(), 1, "{paths:?}");
}

/// A retry line names the URL raeva asked, the mirror's where a mirror
/// serves the repository, not the repository's own.
#[test]
fn a_retry_names_the_mirror_it_asked() {
    let server = StubServer::start(|_| Response::new(503, "").header("Retry-After", "0"));
    let project = lib_project("http://127.0.0.1:9/declared/");
    let home = TempDir::new().expect("home");
    std::fs::write(
        home.path().join("config.toml"),
        format!(
            "[[mirrors]]\nid = \"m\"\nurl = \"http://{}/mirror/\"\nmirror_of = [\"fixture\"]\n",
            server.addr()
        ),
    )
    .expect("write config.toml");
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_RETRIES", "1")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let retry = (stderr.lines())
        .find(|line| line.starts_with("Retrying in "))
        .unwrap_or_else(|| panic!("no retry line:\n{stderr}"));
    let asked = format!(
        "http://{}/mirror/org/example/lib/1.0/lib-1.0.pom",
        server.addr()
    );
    assert!(
        retry.contains(&asked) && !retry.contains("declared"),
        "{retry}"
    );
}

/// Each wait before a retry prints a line on stderr, outside `--json`, and
/// the final error says how many attempts were made.
#[test]
fn retries_print_their_waits_and_the_error_counts_the_attempts() {
    let project = lib_project(&format!("{}/maven/", closing_server()));
    let home = TempDir::new().expect("home");
    let sync = |args: &[&str]| {
        raeva_command(project.path(), home.path())
            .env("RAEVA_RETRIES", "1")
            .args(args)
            .output()
            .expect("run raeva sync")
    };

    let output = sync(&["sync"]);
    assert_status(&output, 4, "server closing connections");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let retry = stderr
        .lines()
        .find(|line| line.starts_with("Retrying in ") && line.contains("/lib-1.0.pom): "))
        .unwrap_or_else(|| panic!("no retry line:\n{stderr}"));
    assert!(retry.contains(" s (attempt 2 of 2): "), "{retry}");
    assert!(stderr.contains("(after 2 attempts)"), "{stderr}");

    let output = sync(&["--json", "sync"]);
    assert_status(&output, 4, "server closing connections, --json");
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let error = envelope["error"].as_str().expect("error");
    assert!(error.contains("(after 2 attempts)"), "{error}");
}

/// A server that drops a kept-alive connection without saying so, while the
/// next request is on its way down it, costs that request one more send on a
/// new connection: no retry, even with retries off, and a note only under -v,
/// whether the request meets the close or the reset it draws.
#[test]
fn a_request_on_a_connection_closed_under_it_is_sent_once_more() {
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
               <artifactId>lib</artifactId><version>1.0</version></project>";
    let base = "/maven/org/example/lib/1.0/lib-1.0";
    let files = std::collections::HashMap::from([
        (format!("{base}.pom"), pom.as_bytes().to_vec()),
        (format!("{base}.jar"), b"PK\x03\x04lib".to_vec()),
    ]);
    // 1 closes the next second request on a connection, 2 resets it.
    let close = Arc::new(AtomicU8::new(0));
    let closed = Arc::new(Mutex::new(Vec::new()));
    let (closing, closes) = (close.clone(), closed.clone());
    let server = StubServer::start(move |request| {
        let form = match request.on_connection {
            2 => closing.swap(0, Ordering::SeqCst),
            _ => 0,
        };
        if form != 0 {
            let request = format!("{} {}", request.method, request.path);
            closes.lock().expect("closed requests").push(request);
            return match form {
                1 => Response::unanswered(),
                _ => Response::reset(),
            };
        }
        crate::common::serve_sha256(&request.path, |path| files.get(path))
    });
    let url = format!("http://{}/maven/", server.addr());
    let sync = |retries: &str, args: &[&str]| {
        let project = lib_project(&url);
        let toml = std::fs::read_to_string(project.path().join("raeva.toml")).expect("raeva.toml");
        std::fs::write(
            project.path().join("raeva.toml"),
            format!("[network]\nconcurrency = 1\n{toml}"),
        )
        .expect("raeva.toml");
        let home = TempDir::new().expect("home");
        let (sent, answered) = (server.requests().len(), server.answered());
        let output = raeva_command(project.path(), home.path())
            .env("RAEVA_RETRIES", retries)
            .args(args)
            .arg("sync")
            .output()
            .expect("run raeva sync");
        assert_status(
            &output,
            0,
            &format!("sync {args:?}, RAEVA_RETRIES={retries}"),
        );
        let mut requests: Vec<String> = (server.requests()[sent..].iter())
            .map(|request| format!("{} {}", request.method, request.path))
            .collect();
        requests.sort();
        let lock = std::fs::read_to_string(project.path().join("raeva.lock")).expect("lock");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let unanswered = requests.len() - (server.answered() - answered);
        (lock, stderr, unanswered, requests)
    };

    let (plain_lock, _, unanswered, plain) = sync("3", &[]);
    assert_eq!(unanswered, 0);
    for (form, ended) in [(1, "closed"), (2, "reset")] {
        for retries in ["3", "0"] {
            for args in [&[][..], &["-v"]] {
                close.store(form, Ordering::SeqCst);
                let (lock, stderr, unanswered, mut requests) = sync(retries, args);
                assert_eq!(lock, plain_lock);
                assert!(!stderr.contains("Retrying"), "{stderr}");
                let note = format!("a connection {ended} before its request was answered");
                assert_eq!(stderr.matches(&note).count(), args.len(), "{stderr}");
                assert_eq!(unanswered, 1);
                let closed = closed.lock().expect("closed requests").pop();
                let closed = closed.expect("no connection was closed");
                let twice = (requests.iter().position(|line| *line == closed)).expect("closed");
                requests.remove(twice);
                assert_eq!(requests, plain);
                assert!(requests.contains(&closed), "{closed} was not sent again");
            }
        }
    }
}

/// A repository that closes every kept-alive connection on its second
/// request, without answering, leaves no pooled connection that will answer:
/// each request sent again goes out on a new connection, so the sync needs
/// no retry, even with retries off.
#[test]
fn a_pool_of_closed_connections_costs_no_retry() {
    let pom = |artifact: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
             <artifactId>{artifact}</artifactId><version>1.0</version></project>"
        )
    };
    let artifacts: Vec<String> = (0..10).map(|n| format!("lib{n}")).collect();
    let files: std::collections::HashMap<String, Vec<u8>> = (artifacts.iter())
        .flat_map(|artifact| {
            let base = format!("/maven/org/example/{artifact}/1.0/{artifact}-1.0");
            [
                (format!("{base}.pom"), pom(artifact).into_bytes()),
                (format!("{base}.jar"), b"PK\x03\x04jar".to_vec()),
            ]
        })
        .collect();
    let close = Arc::new(AtomicBool::new(false));
    let closing = close.clone();
    let server = StubServer::start(move |request| {
        if request.on_connection > 1 && closing.load(Ordering::SeqCst) {
            return Response::unanswered();
        }
        crate::common::serve_sha256(&request.path, |path| files.get(path))
    });
    let dependencies: String = (artifacts.iter())
        .map(|artifact| {
            format!(
                "<dependency><groupId>org.example</groupId><artifactId>{artifact}</artifactId>\
                 <version>1.0</version></dependency>"
            )
        })
        .collect();
    let sync = |retries: &str| {
        let project = lib_project(&format!("http://{}/maven/", server.addr()));
        std::fs::write(
            project.path().join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
                 <artifactId>app</artifactId><version>1.0</version>\
                 <dependencies>{dependencies}</dependencies></project>"
            ),
        )
        .expect("pom.xml");
        let home = TempDir::new().expect("home");
        let (sent, answered) = (server.requests().len(), server.answered());
        let output = raeva_command(project.path(), home.path())
            .env("RAEVA_RETRIES", retries)
            .arg("sync")
            .output()
            .expect("run raeva sync");
        assert_status(&output, 0, &format!("sync with RAEVA_RETRIES={retries}"));
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let unanswered = (server.requests().len() - sent) - (server.answered() - answered);
        let lock = std::fs::read_to_string(project.path().join("raeva.lock")).expect("lock");
        (lock, stderr, unanswered)
    };

    let (plain, _, _) = sync("3");
    close.store(true, Ordering::SeqCst);
    for retries in ["3", "0"] {
        let (lock, stderr, unanswered) = sync(retries);
        assert_eq!(lock, plain);
        assert!(!stderr.contains("Retrying"), "{stderr}");
        assert!(unanswered > 0, "no connection was closed");
    }
}

/// `org.example:lib:1.0`, a jar with `body` in its POM, under its parent
/// `mid` and that one's parent `top`, by request path.
fn parent_chain(body: &str) -> HashMap<String, Vec<u8>> {
    let pom = |artifact: &str, parent: Option<&str>, body: &str| {
        let parent = parent.map_or(String::new(), |parent| {
            format!(
                "<parent><groupId>org.example</groupId><artifactId>{parent}</artifactId>\
                 <version>1.0</version></parent>"
            )
        });
        format!(
            "<project><modelVersion>4.0.0</modelVersion>{parent}<groupId>org.example</groupId>\
             <artifactId>{artifact}</artifactId><version>1.0</version>{body}</project>"
        )
        .into_bytes()
    };
    let path = |artifact: &str, extension: &str| {
        format!("/maven/org/example/{artifact}/1.0/{artifact}-1.0.{extension}")
    };
    HashMap::from([
        (
            path("top", "pom"),
            pom("top", None, "<packaging>pom</packaging>"),
        ),
        (
            path("mid", "pom"),
            pom("mid", Some("top"), "<packaging>pom</packaging>"),
        ),
        (path("lib", "pom"), pom("lib", Some("mid"), body)),
        (path("lib", "jar"), b"PK\x03\x04lib".to_vec()),
    ])
}

/// `path` from `files`, with its `.sha1` and `.sha256` files, the
/// `.sha256` answered only after a minute when `held`.
fn serve_holding_sha256(files: &HashMap<String, Vec<u8>>, path: &str, held: bool) -> Response {
    match path.strip_suffix(".sha256").map(|file| files.get(file)) {
        Some(Some(body)) if held => {
            Response::new(200, sha256_hex(body)).delayed(Duration::from_secs(60))
        }
        Some(Some(body)) => Response::new(200, sha256_hex(body)),
        Some(None) => Response::new(404, ""),
        None => with_sha1(path, files),
    }
}

/// A repository that serves files and their `.sha1` but never answers a
/// `.sha256` request costs a sync one timeout: that `.sha256` request is not
/// retried, those already sent are not waited for once it times out, and
/// the repository is asked for no other `.sha256` in the run. The lock is
/// the one a repository that serves `.sha256` files gives, and the warning
/// names the repository, not the timeout setting.
#[test]
fn a_repository_that_never_answers_sha256_costs_one_timeout() {
    let files = parent_chain("");
    let timeout = Duration::from_secs(2);
    // lib's POM comes late, so the parents it names are asked for, with
    // their `.sha256` files, while lib's `.sha256` waits.
    let late = Duration::from_secs(1);
    let hold = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (holding, asking) = (hold.clone(), asked.clone());
    let server = StubServer::start(move |request| {
        let now = Instant::now();
        asking
            .lock()
            .expect("asked")
            .push((request.path.clone(), now));
        let response = serve_holding_sha256(&files, &request.path, holding.load(Ordering::SeqCst));
        match request.path.ends_with("/lib-1.0.pom") {
            true => response.delayed(late),
            false => response,
        }
    });
    let url = format!("http://{}/maven/", server.addr());
    let project = lib_project(&url);
    write_repo_toml(project.path(), "central", &url);
    let lock_path = project.path().join("raeva.lock");
    let sync = || {
        let home = TempDir::new().expect("home");
        asked.lock().expect("asked").clear();
        let start = Instant::now();
        let output = raeva_command(project.path(), home.path())
            .env("RAEVA_TIMEOUT", timeout.as_secs().to_string())
            .arg("sync")
            .output()
            .expect("run raeva sync");
        let elapsed = start.elapsed();
        assert_status(&output, 0, "sync");
        let lock = std::fs::read(&lock_path).expect("raeva.lock");
        std::fs::remove_file(&lock_path).expect("remove raeva.lock");
        let asked: HashMap<String, Vec<Instant>> =
            (asked.lock().expect("asked").iter()).fold(HashMap::new(), |mut asked, (path, at)| {
                asked.entry(path.clone()).or_default().push(*at);
                asked
            });
        (lock, elapsed, asked, crate::common::stderr(&output))
    };

    let (served_lock, served, _, stderr) = sync();
    assert!(!stderr.contains("SHA256_UNANSWERED"), "{stderr}");
    hold.store(true, Ordering::SeqCst);
    let (lock, held, asked, stderr) = sync();
    assert_eq!(lock, served_lock);
    assert!(
        held < served + 2 * timeout,
        "{held:?} against {served:?} with every .sha256 answered"
    );
    let file = |artifact: &str, extension: &str| {
        format!("/maven/org/example/{artifact}/1.0/{artifact}-1.0.{extension}")
    };
    let mut sha256: Vec<(&str, usize)> = (asked.iter())
        .filter(|(path, _)| path.ends_with(".sha256"))
        .map(|(path, at)| (path.as_str(), at.len()))
        .collect();
    sha256.sort();
    let poms = ["lib", "mid", "top"].map(|artifact| file(artifact, "pom.sha256"));
    assert_eq!(
        sha256,
        poms.iter().map(|pom| (pom.as_str(), 1)).collect::<Vec<_>>()
    );
    let first = |path: &str| asked.get(path).map(|at| at[0]).expect(path);
    let timed_out = first(&poms[0]) + timeout;
    for parent in ["mid", "top"] {
        let sha1 = first(&file(parent, "pom.sha1"));
        assert!(
            sha1 < timed_out + late / 2,
            "the .sha1 of {parent} {:?} after lib's .sha256 timed out",
            sha1.saturating_duration_since(timed_out)
        );
    }
    let warning = (stderr.lines())
        .find(|line| line.starts_with("warning: SHA256_UNANSWERED: "))
        .unwrap_or_else(|| panic!("no SHA256_UNANSWERED warning:\n{stderr}"));
    assert!(warning.contains(&url), "{warning}");
    assert!(warning.contains("within 2 s"), "{warning}");
    assert!(!warning.contains(" more ("), "{warning}");
    assert!(!stderr.contains("Retrying"), "{stderr}");
    assert!(!stderr.contains("RAEVA_TIMEOUT"), "{stderr}");
}

/// A `.sha256` request that times out after its file was accepted on the
/// `.sha1` asked for beside it, as one is where the repository lacks
/// another `.sha256` of the release, is warned of once, also where no file
/// of that repository is asked for after it: here mid's POM, whose
/// `.sha256` is missing, and its parent top's, whose `.sha256` never comes.
#[test]
fn a_late_sha256_timeout_warns_once() {
    let files = parent_chain("");
    let server = StubServer::start(move |request| match request.path.as_str() {
        path if path.ends_with("/mid-1.0.pom.sha256") => Response::new(404, ""),
        path => serve_holding_sha256(&files, path, true),
    });
    let url = format!("http://{}/maven/", server.addr());
    let project = lib_project(&url);
    std::fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
         <artifactId>app</artifactId><version>1.0</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>mid</artifactId><version>1.0</version>\
         <type>pom</type></dependency></dependencies></project>",
    )
    .expect("pom.xml");
    write_repo_toml(project.path(), "central", &url);
    let home = TempDir::new().expect("home");
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_TIMEOUT", "2")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    assert_status(&output, 0, "sync");
    let stderr = crate::common::stderr(&output);
    let asked: Vec<String> = (server.requests().into_iter())
        .map(|request| request.path)
        .filter(|path| path.contains(".sha"))
        .collect();
    let warnings = (stderr.lines())
        .filter(|line| line.starts_with("warning: SHA256_UNANSWERED: "))
        .count();
    assert_eq!(warnings, 1, "{asked:?}\n{stderr}");
}

/// A repository that sends the head of every `.sha256` answer and never
/// its body costs a sync one wait, as one that sends no head does.
#[test]
fn a_repository_that_never_sends_a_sha256_body_costs_one_wait() {
    let files = parent_chain("");
    let server = StubServer::start(move |request| match request.path.ends_with(".sha256") {
        true => Response::new(200, "").header("Content-Length", "64"),
        false => serve_holding_sha256(&files, &request.path, false),
    });
    let url = format!("http://{}/maven/", server.addr());
    let project = lib_project(&url);
    write_repo_toml(project.path(), "central", &url);
    let home = TempDir::new().expect("home");
    let start = Instant::now();
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_TIMEOUT", "2")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    let elapsed = start.elapsed();
    let sha256 = (server.requests().into_iter())
        .filter(|request| request.path.ends_with(".sha256"))
        .count();
    let stderr = crate::common::stderr(&output);
    assert_status(&output, 0, "sync");
    // Another request that a busy host lets time out is retried; the
    // `.sha256` requests are not.
    assert!(
        !(stderr.lines()).any(|line| line.starts_with("Retrying") && line.contains(".sha256")),
        "{stderr}"
    );
    assert!(stderr.contains("SHA256_UNANSWERED"), "{stderr}");
    assert!(sha256 <= 3, "{sha256} .sha256 requests");
    assert!(elapsed < Duration::from_secs(6), "{elapsed:?}");
}

/// A `.sha256` request one repository let time out leaves another
/// repository's `.sha256` files to decide there, also for its jar, which is
/// asked for once the first repository's `.sha256` has timed out.
#[test]
fn a_sha256_timeout_at_one_repository_leaves_another_asked_for_sha256() {
    let files = parent_chain(
        "<dependencies><dependency><groupId>org.other</groupId><artifactId>other</artifactId>\
         <version>1.0</version></dependency></dependencies>",
    );
    let holding =
        StubServer::start(move |request| serve_holding_sha256(&files, &request.path, true));
    let base = "/maven/org/other/other/1.0/other-1.0";
    let other = HashMap::from([
        (
            format!("{base}.pom"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.other</groupId>\
             <artifactId>other</artifactId><version>1.0</version></project>"
                .as_bytes()
                .to_vec(),
        ),
        (format!("{base}.jar"), b"PK\x03\x04other".to_vec()),
    ]);
    let serving =
        StubServer::start(move |request| serve_holding_sha256(&other, &request.path, false));
    let project = lib_project("http://unused.invalid/");
    std::fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"holding\"\nurl = \"http://{}/maven/\"\n\n\
             [[repositories]]\nid = \"serving\"\nurl = \"http://{}/maven/\"\n",
            holding.addr(),
            serving.addr()
        ),
    )
    .expect("raeva.toml");
    let home = TempDir::new().expect("home");
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_TIMEOUT", "1")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    assert_status(&output, 0, "sync");
    let asked: Vec<String> = (serving.requests().into_iter())
        .map(|request| request.path)
        .filter(|path| path.starts_with(base))
        .collect();
    for sha256 in [format!("{base}.pom.sha256"), format!("{base}.jar.sha256")] {
        assert!(asked.contains(&sha256), "{asked:?}");
    }
    assert!(
        !asked.iter().any(|path| path.ends_with(".sha1")),
        "{asked:?}"
    );
    let stderr = crate::common::stderr(&output);
    let warning = (stderr.lines())
        .find(|line| line.starts_with("warning: SHA256_UNANSWERED: "))
        .unwrap_or_else(|| panic!("no SHA256_UNANSWERED warning:\n{stderr}"));
    assert!(warning.contains(&holding.addr().to_string()), "{warning}");
    assert!(!warning.contains(" more ("), "{warning}");
}

/// What the `.sha256` of the file under test does.
#[derive(Clone, Copy, PartialEq)]
enum Sha256File {
    Right,
    Wrong,
    Held,
}

/// A sync at a repository that holds lib's POM `.sha256`, so that it lets a
/// `.sha256` request time out, and that serves `file`, lib's dependency
/// `other`'s POM or lib's jar, with a wrong `.sha1` and its `.sha256` as
/// `sha256` says, reached through a `settings.xml` mirror when `mirrored`:
/// the sync's output, how many times `file` and its `.sha256` were asked
/// for, and whether the sync wrote `raeva.lock`.
fn sync_with_a_wrong_sha1(
    file: &str,
    sha256: Sha256File,
    mirrored: bool,
) -> (std::process::Output, usize, usize, bool) {
    let mut files = parent_chain(
        "<dependencies><dependency><groupId>org.example</groupId><artifactId>other</artifactId>\
         <version>1.0</version></dependency></dependencies>",
    );
    let other = "/maven/org/example/other/1.0/other-1.0";
    files.insert(
        format!("{other}.pom"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
         <artifactId>other</artifactId><version>1.0</version></project>"
            .as_bytes()
            .to_vec(),
    );
    files.insert(format!("{other}.jar"), b"PK\x03\x04other".to_vec());
    let file = format!("/maven/org/example/{file}");
    let asked = Arc::new(Mutex::new((0, 0)));
    let (target, counted) = (file.clone(), asked.clone());
    let server = StubServer::start(move |request| {
        let path = request.path.as_str();
        if path == target {
            counted.lock().expect("asked").0 += 1;
        }
        match path.strip_suffix(".sha256") {
            Some(asked) if asked == target => {
                counted.lock().expect("asked").1 += 1;
                match sha256 {
                    Sha256File::Right => serve_holding_sha256(&files, path, false),
                    Sha256File::Wrong => Response::new(200, "0".repeat(64)),
                    Sha256File::Held => serve_holding_sha256(&files, path, true),
                }
            }
            _ if path == format!("{target}.sha1") => Response::new(200, "0".repeat(40)),
            _ => serve_holding_sha256(&files, path, path.ends_with("/lib-1.0.pom.sha256")),
        }
    });
    let url = format!("http://{}/maven/", server.addr());
    let project = lib_project(&url);
    let home = TempDir::new().expect("home");
    match mirrored {
        false => write_repo_toml(project.path(), "central", &url),
        true => {
            write_repo_toml(project.path(), "central", "http://unused.invalid/maven/");
            std::fs::create_dir_all(home.path().join(".m2")).expect(".m2");
            std::fs::write(
                home.path().join(".m2/settings.xml"),
                format!(
                    "<settings><mirrors><mirror><id>m</id><mirrorOf>*</mirrorOf>\
                     <url>{url}</url></mirror></mirrors></settings>"
                ),
            )
            .expect("settings.xml");
        }
    }
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_TIMEOUT", "1")
        .env("RAEVA_RETRIES", "1")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    let (fetched, asked) = *asked.lock().expect("asked");
    let locked = project.path().join("raeva.lock").exists();
    (output, fetched, asked, locked)
}

const WRONG_SHA1_FILES: [&str; 2] = ["other/1.0/other-1.0.pom", "lib/1.0/lib-1.0.jar"];

/// At a repository that let a `.sha256` request time out, a file whose
/// `.sha1` does not match is accepted on its `.sha256` when that one
/// matches, as where the repository answers every `.sha256` request: the
/// `.sha256` is asked for then, as often as timing has the file checked.
#[test]
fn a_wrong_sha1_is_overruled_by_a_right_sha256_after_a_sha256_timed_out() {
    for file in WRONG_SHA1_FILES {
        let (output, _, asked, _) = sync_with_a_wrong_sha1(file, Sha256File::Right, false);
        assert_status(&output, 0, &format!("sync with a wrong .sha1 for {file}"));
        assert!(asked >= 1, "the .sha256 of {file}, asked {asked} times");
    }
}

/// The same through a `settings.xml` mirror of the repository: the mirror
/// let the `.sha256` request time out, its `.sha256` decides, and the
/// warning names the mirror.
#[test]
fn a_wrong_sha1_at_a_mirror_is_overruled_by_a_right_sha256_after_a_sha256_timed_out() {
    for file in WRONG_SHA1_FILES {
        let (output, _, asked, _) = sync_with_a_wrong_sha1(file, Sha256File::Right, true);
        assert_status(
            &output,
            0,
            &format!("mirrored sync with a wrong .sha1 for {file}"),
        );
        assert!(asked >= 1, "the .sha256 of {file}, asked {asked} times");
        let stderr = crate::common::stderr(&output);
        let warning = (stderr.lines())
            .find(|line| line.starts_with("warning: SHA256_UNANSWERED: "))
            .unwrap_or_else(|| panic!("no SHA256_UNANSWERED warning:\n{stderr}"));
        assert!(warning.contains("'m' (http://127.0.0.1:"), "{warning}");
    }
}

/// A file whose `.sha1` and `.sha256` both disagree with it fails as where
/// the repository answers every `.sha256` request: on its `.sha256`.
#[test]
fn a_wrong_sha1_and_sha256_fail_on_the_sha256_after_a_sha256_timed_out() {
    for file in WRONG_SHA1_FILES {
        let (output, _, _, locked) = sync_with_a_wrong_sha1(file, Sha256File::Wrong, false);
        assert_status(&output, 9, &format!("sync with a wrong .sha256 for {file}"));
        assert!(!locked, "raeva.lock written after refusing {file}");
        let stderr = crate::common::stderr(&output);
        let name = file.rsplit('/').next().unwrap();
        let mismatch = (stderr.lines())
            .find(|line| line.contains("checksum mismatch for") && line.contains(name))
            .unwrap_or_else(|| panic!("no checksum mismatch for {name}:\n{stderr}"));
        assert!(
            mismatch.contains("expected sha256:0000")
                && mismatch.contains("(the repository's .sha256 file)"),
            "{mismatch}"
        );
    }
}

/// A file whose `.sha1` does not match fails on it where its `.sha256`,
/// asked for with retries, goes unanswered too, and the error says so.
#[test]
fn a_wrong_sha1_fails_on_it_where_the_files_sha256_goes_unanswered_too() {
    for file in WRONG_SHA1_FILES {
        let (output, fetched, asked, locked) =
            sync_with_a_wrong_sha1(file, Sha256File::Held, false);
        assert_status(&output, 9, &format!("sync with a held .sha256 for {file}"));
        assert!(!locked, "raeva.lock written after refusing {file}");
        // How often the file is fetched and checked depends on timing; the
        // `.sha256` that went unanswered was asked for once and once again.
        assert!(
            asked >= 2,
            "the .sha256 of {file}, fetched {fetched} times, asked {asked} times"
        );
        let stderr = crate::common::stderr(&output);
        let name = file.rsplit('/').next().unwrap();
        let mismatch = (stderr.lines())
            .find(|line| line.contains("checksum mismatch for") && line.contains(name))
            .unwrap_or_else(|| panic!("no checksum mismatch for {name}:\n{stderr}"));
        assert!(
            mismatch.contains("expected sha1:0000")
                && mismatch.contains("did not answer a request for its .sha256 file"),
            "{mismatch}"
        );
    }
}

/// A repository whose redirect to another origin raeva refuses is listed
/// under "Searched:" with that origin, never its path or query, though
/// another repository's failure is the one the error shows.
#[test]
fn a_refused_redirect_names_its_origin_in_the_search() {
    let target = StubServer::start(|_| Response::new(404, ""));
    let target_addr = target.addr();
    let redirecting = StubServer::start(move |request| {
        Response::new(302, "").header(
            "Location",
            format!(
                "http://{target_addr}/zqPATHzq{}?ticket=zqQUERYzq",
                request.path
            ),
        )
    });
    let central = StubServer::start(|_| Response::new(404, ""));
    let project = lib_project(&format!("http://{}/maven/", redirecting.addr()));
    std::fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"fixture\"\nurl = \"http://{}/maven/\"\n\n\
             [[repositories]]\nid = \"central\"\nurl = \"http://{}/\"\n",
            redirecting.addr(),
            central.addr()
        ),
    )
    .unwrap();
    let home = TempDir::new().expect("home");
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_RETRIES", "0")
        .arg("sync")
        .output()
        .expect("run raeva sync");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    let line = format!(
        "    - http://{}/maven/ (redirect to http://{target_addr} refused)",
        redirecting.addr()
    );
    assert!(stderr.contains(&line), "{line}\n{stderr}");
    assert!(
        !stderr.contains("zqPATHzq") && !stderr.contains("zqQUERYzq"),
        "{stderr}"
    );
    assert_eq!(target.answered(), 0);
}
