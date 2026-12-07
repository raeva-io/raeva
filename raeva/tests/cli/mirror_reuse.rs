//! A lock checked behind a mirror whose id or URL changed since the store
//! fetched its files. raeva takes a stored file only through the route that
//! fetched it, so the check fetches the pinned files again, and says so
//! once for them all: before it fetches them, and when it cannot.

use std::fs;
use std::path::Path;

use rv_maven_types::BlobId;
use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, envelope, raeva_command, run_raeva, stderr, write_repo_toml,
};
use crate::maven_build::fake_launcher;
use crate::plugin_lock::plugin_project;

/// The POM and the jar of `test:{artifact}:1`, by extension.
fn files(artifact: &str) -> [(&'static str, Vec<u8>); 2] {
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>{artifact}</artifactId><version>1</version></project>"
    );
    [
        ("pom", pom.into_bytes()),
        ("jar", format!("{artifact} jar").into_bytes()),
    ]
}

/// A repository serving `test:lib:1` and `test:other:1`, each file with
/// its `.sha256` file.
fn repository() -> (StubServer, String) {
    let server = StubServer::start(|request| {
        for artifact in ["lib", "other"] {
            for (extension, bytes) in files(artifact) {
                let path = format!("/test/{artifact}/1/{artifact}-1.{extension}");
                if request.path == path {
                    return Response::new(200, bytes);
                }
                if request.path == format!("{path}.sha256") {
                    return Response::new(200, BlobId::from_bytes(&bytes).to_string());
                }
            }
        }
        Response::new(404, "")
    });
    let url = format!("http://{}/", server.addr());
    (server, url)
}

/// A project that depends on `test:lib:1` and `test:other:1` from the
/// repository `repo` at `origin`, which only a mirror reaches.
fn project(origin: &str) -> (TempDir, TempDir) {
    let project = TempDir::new().unwrap();
    write_repo_toml(project.path(), "repo", origin);
    let dependencies: String = (["lib", "other"].iter())
        .map(|artifact| {
            format!(
                "<dependency><groupId>test</groupId><artifactId>{artifact}</artifactId>\
                 <version>1</version></dependency>"
            )
        })
        .collect();
    fs::write(
        project.path().join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version>\
             <dependencies>{dependencies}</dependencies></project>"
        ),
    )
    .unwrap();
    (project, TempDir::new().unwrap())
}

/// Settings in `home` with one mirror of everything, `id` at `url`.
fn mirror(home: &Path, id: &str, url: &str) {
    fs::create_dir_all(home.join(".m2")).unwrap();
    fs::write(
        home.join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>{id}</id><mirrorOf>*</mirrorOf>\
             <url>{url}</url></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
}

/// A URL nothing listens at, which no server takes for the rest of the
/// test's process.
fn refused() -> String {
    let refusing = rv_test_support::net::RefusingPort::bind();
    let url = format!("http://{}/", refusing.addr());
    std::mem::forget(refusing);
    url
}

/// The project synced behind the mirror `q07-mirror-b` at the returned
/// URL, whose server the caller holds.
fn synced() -> (StubServer, String, TempDir, TempDir) {
    let (server, url) = repository();
    let (project, home) = project(&refused());
    mirror(home.path(), "q07-mirror-b", &url);
    assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");
    (server, url, project, home)
}

/// Remove the stored files of `test:{artifact}:1` from the store in `home`.
fn forget(home: &Path, artifact: &str) {
    let blobs: Vec<String> = (files(artifact).iter())
        .map(|(_, bytes)| BlobId::from_bytes(bytes).to_string())
        .collect();
    let mut dirs = vec![home.to_path_buf()];
    let mut removed = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if (path.file_name())
                .is_some_and(|name| blobs.iter().any(|blob| name == blob.as_str()))
            {
                fs::remove_file(&path).unwrap();
                removed += 1;
            }
        }
    }
    assert_eq!(removed, 2, "the stored files of {artifact}");
}

/// How many files, not checksum files, `server` was asked for.
fn file_requests(server: &StubServer) -> usize {
    (server.requests().iter())
        .filter(|request| !request.path.ends_with(".sha256") && !request.path.ends_with(".sha1"))
        .count()
}

fn assert_says_once(stderr: &str, text: &str) {
    assert_eq!(stderr.matches(text).count(), 1, "{text}\n{stderr}");
}

/// No per-file lines: the files are named only by their count.
fn assert_no_file_lines(stderr: &str) {
    assert!(!stderr.contains("Failed:"), "{stderr}");
    assert!(!stderr.contains("test:other:1"), "{stderr}");
    assert!(!stderr.contains("is held only as"), "{stderr}");
}

/// The error `stderr` ends with, from its `error: `.
fn error(stderr: &str) -> &str {
    let start = stderr.find("error: ").unwrap_or_else(|| panic!("{stderr}"));
    stderr[start..].trim_end()
}

/// The whole error of a check that could not reach `url` for the `files`
/// pinned files the store holds as fetched through the mirror `q07-mirror-b`
/// at `url`, which these settings reach as `q07-mirror-c`.
fn unreached(files: usize, url: &str) -> String {
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    format!(
        "error: {files} pinned files are in the store but were fetched as q07-mirror-b at {url}; \
         these settings reach them as q07-mirror-c at {url}. raeva uses a stored file only \
         through the route that fetched it, and could not reach {host} to fetch them again \
         (connection refused). Run once with network access, or restore the earlier mirror id."
    )
}

/// A plain sync restores the lock as `sync --frozen` checks it, and says
/// the same: the note before the downloads, then the one count first and
/// nothing after it; `lock verify --download` warns with the same count.
#[test]
fn a_mirror_id_changed_without_network_says_once_the_store_holds_the_files() {
    let (server, url, project, home) = synced();
    mirror(home.path(), "q07-mirror-c", &url);
    let _closed = server.close();
    let note = format!(
        "Fetching 4 pinned files again: the store holds them as fetched through \
         q07-mirror-b at {url}, and these settings reach them as q07-mirror-c at {url}\n"
    );
    for args in [&["sync", "--frozen"][..], &["sync"]] {
        let check = run_raeva(project.path(), home.path(), args);
        assert_status(&check, 4, &args.join(" "));
        let stderr = stderr(&check);
        assert_eq!(error(&stderr), unreached(4, &url), "{args:?}\n{stderr}");
        assert_says_once(&stderr, &note);
        assert_no_file_lines(&stderr);
    }
    let verify = run_raeva(
        project.path(),
        home.path(),
        &["lock", "verify", "--download"],
    );
    let stderr = stderr(&verify);
    assert_says_once(&stderr, &note);
    let held = unreached(4, &url);
    let held = (held.strip_prefix("error: ").unwrap()).trim_end_matches('.');
    assert_says_once(
        &stderr,
        &format!(
            "raeva.lock did not resolve again as 'raeva sync --frozen' resolves it: {held}; \
             'raeva --offline sync --frozen' fails until it does"
        ),
    );
}

/// A file the store does not hold keeps its own report, after the message
/// for those it holds through the other route.
#[test]
fn a_mirror_id_changed_without_network_still_names_a_file_the_store_lacks() {
    let (server, url, project, home) = synced();
    forget(home.path(), "lib");
    mirror(home.path(), "q07-mirror-c", &url);
    let _closed = server.close();
    let check = run_raeva(project.path(), home.path(), &["sync", "--frozen"]);
    assert_status(&check, 4, "sync --frozen");
    let stderr = stderr(&check);
    let error = error(&stderr);
    let held = unreached(2, &url);
    assert!(
        error.starts_with(&format!("{held}\n\nfailed to download 1 artifact(s): ")),
        "{stderr}"
    );
    assert_says_once(error, "test:lib:1");
    assert_says_once(error, "q07-mirror-b at");
    assert!(!error.contains("test:other:1"), "{stderr}");
}

#[test]
fn a_mirror_id_changed_offline_says_once_the_store_holds_the_files() {
    let (_server, url, project, home) = synced();
    mirror(home.path(), "q07-mirror-c", &url);
    let check = run_raeva(
        project.path(),
        home.path(),
        &["--offline", "sync", "--frozen"],
    );
    assert_status(&check, 5, "--offline sync --frozen");
    let stderr = stderr(&check);
    assert_eq!(
        error(&stderr),
        format!(
            "error: 4 pinned files are in the store but were fetched as q07-mirror-b at {url}; \
             these settings reach them as q07-mirror-c at {url}. raeva uses a stored file only \
             through the route that fetched it. Run once without --offline, or restore the \
             earlier mirror id."
        ),
        "{stderr}"
    );
    assert_no_file_lines(&stderr);
}

/// A file the store does not hold keeps its own report, after the message
/// for those it holds through the other route.
#[test]
fn a_mirror_id_changed_offline_still_names_a_file_the_store_lacks() {
    let (_server, url, project, home) = synced();
    forget(home.path(), "lib");
    mirror(home.path(), "q07-mirror-c", &url);
    let check = run_raeva(
        project.path(),
        home.path(),
        &["--offline", "sync", "--frozen"],
    );
    assert_status(&check, 5, "--offline sync --frozen");
    let stderr = stderr(&check);
    let error = error(&stderr);
    let held = format!(
        "error: 2 pinned files are in the store but were fetched as q07-mirror-b at {url}; these \
         settings reach them as q07-mirror-c at {url}. raeva uses a stored file only through \
         the route that fetched it. Run once without --offline, or restore the earlier mirror \
         id.\n\n"
    );
    assert!(error.starts_with(&held), "{stderr}");
    assert_says_once(error, "test/lib/1/lib-1.pom");
    assert_says_once(error, "q07-mirror-b at");
}

/// Each command that fetches again the files the store holds as fetched
/// through another route says so once, before it does, and not again.
#[test]
fn a_mirror_url_changed_says_once_that_the_check_fetches_the_files_again() {
    let commands = [
        &["sync", "--frozen"][..],
        &["sync"],
        &["sync", "--update"],
        &["lock", "verify", "--download"],
    ];
    for args in commands {
        let (_server, url, project, home) = synced();
        let unchanged = run_raeva(project.path(), home.path(), args);
        assert_success(&unchanged, &format!("{args:?} with the same settings"));
        let (moved_server, moved) = repository();
        mirror(home.path(), "q07-mirror-b", &moved);
        let check = run_raeva(project.path(), home.path(), args);
        assert_success(&check, &format!("{args:?} behind the moved mirror"));
        assert_eq!(file_requests(&moved_server), 4, "{args:?}");
        assert_says_once(
            &stderr(&check),
            &format!(
                "Fetching 4 pinned files again: the store holds them as fetched through \
                 q07-mirror-b at {url}, and these settings reach them as q07-mirror-b at \
                 {moved}\n"
            ),
        );
        let again = run_raeva(project.path(), home.path(), args);
        assert_success(&again, &format!("{args:?} again"));
        for output in [&unchanged, &again] {
            let stderr = stderr(output);
            assert!(!stderr.contains("Fetching"), "{args:?}\n{stderr}");
            assert!(!stderr.contains("pinned file"), "{args:?}\n{stderr}");
        }
    }

    let (_server, _url, project, home) = synced();
    let (_third, third) = repository();
    mirror(home.path(), "q07-mirror-b", &third);
    let json = run_raeva(project.path(), home.path(), &["--json", "sync", "--frozen"]);
    assert_success(&json, "--json sync --frozen behind the moved mirror");
    assert_eq!(envelope(&json)["success"], true);
    assert!(!stderr(&json).contains("Fetching"), "{}", stderr(&json));
}

/// `raeva mvn` checks the lock as `sync --frozen` does, and says the same:
/// for a project with a dependency the dependencies' restore fails first, on
/// fewer files than the whole lock holds through the earlier id, its plugins'
/// among them, and the message counts the whole lock's, as the note before
/// the downloads does, with nothing after it.
#[test]
fn mvn_behind_a_changed_mirror_says_once_the_store_holds_the_files() {
    for dependency in [false, true] {
        let server = crate::plugin_lock::repository();
        let url = format!("http://{}/", server.addr());
        let (project, home) = plugin_project(&url);
        let root = project.path();
        if dependency {
            fs::write(
                root.join("pom.xml"),
                crate::common::pom(
                    "app",
                    "<packaging>pom</packaging><dependencies><dependency><groupId>t</groupId>\
                     <artifactId>lib</artifactId><version>1</version></dependency>\
                     </dependencies><build><plugins><plugin><groupId>t</groupId>\
                     <artifactId>demo-maven-plugin</artifactId><version>1</version>\
                     <executions><execution><phase>validate</phase><goals><goal>run</goal>\
                     </goals></execution></executions></plugin></plugins></build>",
                ),
            )
            .unwrap();
        }
        fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
        mirror(home.path(), "q07-mirror-b", &url);
        let raeva = |args: &[&str]| run_raeva(root, home.path(), args);
        assert_success(&raeva(&["sync", "--build", "test"]), "sync --build");
        let unchanged = raeva(&["mvn", "test"]);
        assert_success(&unchanged, "raeva mvn");
        assert!(
            !stderr(&unchanged).contains("pinned file"),
            "{}",
            stderr(&unchanged)
        );

        mirror(home.path(), "q07-mirror-c", &url);
        let _closed = server.close();
        let unreachable: Vec<_> = [&["mvn", "test"][..], &["sync", "--frozen"], &["sync"]]
            .into_iter()
            .map(|args| {
                let check = raeva(args);
                assert_status(&check, 4, &format!("{args:?} without network"));
                (args, stderr(&check))
            })
            .collect();

        let (_busy_server, busy) = busy();
        mirror(home.path(), "q07-mirror-c", &busy);
        let rate_limited = run_retrying_once(root, home.path(), &["mvn", "test"]);
        assert_status(
            &rate_limited,
            4,
            "raeva mvn behind a mirror that answers 429",
        );

        let moved_server = crate::plugin_lock::repository();
        let moved = format!("http://{}/", moved_server.addr());
        mirror(home.path(), "q07-mirror-c", &moved);
        let fetched = raeva(&["mvn", "test"]);
        assert_success(&fetched, "raeva mvn behind the moved mirror");
        let text = stderr(&fetched);
        assert_says_once(&text, "Fetching ");
        let line = (text.lines())
            .find(|line| line.starts_with("Fetching "))
            .unwrap_or_else(|| panic!("{text}"));
        // One line for the plugins from two repositories behind the one
        // mirror, and as many files as the check fetches.
        let files = file_requests(&moved_server);
        assert_eq!(
            line,
            format!(
                "Fetching {files} pinned files again: the store holds them as fetched through \
                 q07-mirror-b at {url}, and these settings reach them as q07-mirror-c at {moved}"
            ),
            "{text}"
        );
        let text = stderr(&rate_limited);
        assert_eq!(
            error(&text),
            answered(files, ("q07-mirror-b", &url), ("q07-mirror-c", &busy)),
            "{text}"
        );
        for (args, text) in &unreachable {
            assert_eq!(error(text), unreached(files, &url), "{args:?}\n{text}");
            assert_says_once(
                text,
                &format!(
                    "Fetching {files} pinned files again: the store holds them as fetched \
                     through q07-mirror-b at {url}, and these settings reach them as \
                     q07-mirror-c at {url}\n"
                ),
            );
        }
        let again = raeva(&["mvn", "test"]);
        assert_success(&again, "raeva mvn again");
        assert!(!stderr(&again).contains("Fetching "), "{}", stderr(&again));
    }
}

/// A server that answers every request with 429, and its URL.
fn busy() -> (StubServer, String) {
    let server = StubServer::start(|_| Response::new(429, "").header("Retry-After", "0"));
    let url = format!("http://{}/", server.addr());
    (server, url)
}

/// `args` run once with one retry, behind a server that answers 429.
fn run_retrying_once(root: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    let mut command = raeva_command(root, home);
    command.env("RAEVA_RETRIES", "1").args(args);
    command.output().unwrap()
}

/// The whole error of a check that `busy` answered with 429 for the `files`
/// pinned files the store holds as fetched through the mirror `stored` at
/// `url`, which these settings reach as `current` at `busy`, another URL.
fn answered(files: usize, (stored, url): (&str, &str), (current, busy): (&str, &str)) -> String {
    let host = busy.trim_start_matches("http://").trim_end_matches('/');
    format!(
        "error: {files} pinned files are in the store but were fetched as {stored} at {url}; \
         these settings reach them as {current} at {busy}. raeva uses a stored file only \
         through the route that fetched it, and {host} answered 429 Too Many Requests when \
         asked for them again. Try again later, or restore the earlier mirror."
    )
}

/// A mirror that answers 429 was reached: the one message names its answer
/// and lists no file.
#[test]
fn a_mirror_that_answers_429_is_named_once_by_its_answer() {
    let (_server, url, project, home) = synced();
    let (_busy_server, busy) = busy();
    mirror(home.path(), "q07-mirror-b", &busy);
    for args in [&["sync", "--frozen"][..], &["sync"]] {
        let check = run_retrying_once(project.path(), home.path(), args);
        assert_status(&check, 4, &args.join(" "));
        let stderr = stderr(&check);
        assert_eq!(
            error(&stderr),
            answered(4, ("q07-mirror-b", &url), ("q07-mirror-b", &busy)),
            "{args:?}\n{stderr}"
        );
        assert_no_file_lines(&stderr);
    }
}
