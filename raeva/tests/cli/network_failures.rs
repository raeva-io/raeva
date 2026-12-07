//! What a sync that cannot reach its repository tells the user: the cause
//! of the failure, each wait before a retry, and how many attempts it made.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::{assert_status, closing_server, lib_project, raeva_command};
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
