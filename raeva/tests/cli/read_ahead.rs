//! A resolution reads the POMs of the dependencies a POM declares ahead of
//! its walk. What it reads ahead and the walk never reads leaves nothing
//! behind: no kept miss a later run takes, no lock row and no message but
//! the count `-v` shows. A lineage that declares repositories is not read
//! below, a check of raeva.lock and an offline run read nothing ahead, and
//! the walk waits for fewer POMs one after another than it reads.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{assert_success, run_raeva, sha1_hex, sha256_hex, write_repo_toml};

#[derive(Clone)]
struct Asked {
    path: String,
    at: Instant,
    served: bool,
}

type Files = Arc<Mutex<HashMap<String, String>>>;

/// A repository that serves `files` by request path, each with its
/// SHA-256 file, answering each file `delay` gives a delay for that much
/// later, and the requests it was asked, in order.
fn repository(
    files: &Files,
    delay: impl Fn(&str) -> Option<Duration> + Send + Sync + 'static,
) -> (StubServer, Arc<Mutex<Vec<Asked>>>) {
    let (files, log) = (Arc::clone(files), Arc::<Mutex<Vec<Asked>>>::default());
    let asked = Arc::clone(&log);
    let server = StubServer::start(move |request| {
        let (path, sidecar) = match request.path.strip_suffix(".sha256") {
            Some(path) => (path, true),
            None => (request.path.as_str(), false),
        };
        let body = files.lock().unwrap().get(path).cloned();
        asked.lock().unwrap().push(Asked {
            path: request.path.clone(),
            at: Instant::now(),
            served: body.is_some(),
        });
        match body {
            Some(body) if sidecar => Response::new(200, sha256_hex(body.as_bytes())),
            Some(body) => match delay(path) {
                Some(delay) => Response::new(200, body).delayed(delay),
                None => Response::new(200, body),
            },
            None => Response::new(404, ""),
        }
    });
    (server, log)
}

fn pom_of(artifact: &str, version: &str, body: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
<artifactId>{artifact}</artifactId><version>{version}</version>{body}</project>"
    )
}

fn dependency(artifact: &str, version: &str) -> String {
    format!(
        "<dependency><groupId>t</groupId><artifactId>{artifact}</artifactId>\
<version>{version}</version></dependency>"
    )
}

fn file(artifact: &str, version: &str, extension: &str) -> String {
    format!("/t/{artifact}/{version}/{artifact}-{version}.{extension}")
}

/// `artifact` at `version`, a POM with `body` and a jar, under `prefix`.
fn publish(files: &mut HashMap<String, String>, prefix: &str, artifact: &str, body: &str) {
    let version = "1";
    let pom = format!("{prefix}{}", file(artifact, version, "pom"));
    files.insert(pom, pom_of(artifact, version, body));
    let jar = format!("{prefix}{}", file(artifact, version, "jar"));
    files.insert(jar, format!("{artifact} jar"));
}

/// A project `t:app:1` that depends on `dependencies`, at version 1, from
/// the repository at `url`.
fn project(url: &str, dependencies: &[&str]) -> TempDir {
    let dir = TempDir::new().unwrap();
    let declared: String = dependencies
        .iter()
        .map(|name| dependency(name, "1"))
        .collect();
    let body = format!("<dependencies>{declared}</dependencies>");
    fs::write(dir.path().join("pom.xml"), pom_of("app", "1", &body)).unwrap();
    write_repo_toml(dir.path(), "central", url);
    dir
}

/// `a` declares `c` at the version its `c.version` gives, 1, which the
/// profile `a` turns on by default changes to 2: the walk reads `c` 2, and
/// the read-ahead, which takes versions from the text without profiles,
/// reads `c` 1, whose POM is there when `c1`. `c` 2, and `z`, which a home
/// that read `c` 2 lacks, are answered late enough that the read-ahead asks
/// for `c` 1 before the walk ends.
fn profile_shifted(c1: bool) -> (Files, StubServer, Arc<Mutex<Vec<Asked>>>) {
    let mut files = HashMap::new();
    let a = format!(
        "<properties><c.version>1</c.version></properties><dependencies>{}</dependencies>\
<profiles><profile><id>two</id><activation><activeByDefault>true</activeByDefault>\
</activation><properties><c.version>2</c.version></properties></profile></profiles>",
        dependency("c", "${c.version}")
    );
    publish(&mut files, "", "a", &a);
    files.insert(file("c", "2", "pom"), pom_of("c", "2", ""));
    files.insert(file("c", "2", "jar"), "c 2 jar".to_string());
    publish(&mut files, "", "z", "");
    let files = Arc::new(Mutex::new(files));
    if c1 {
        add_c1(&files);
    }
    let late = [file("c", "2", "pom"), file("z", "1", "pom")];
    let (server, log) = repository(&files, move |path| {
        late.iter()
            .any(|late| path == late)
            .then_some(Duration::from_millis(500))
    });
    (files, server, log)
}

fn add_c1(files: &Files) {
    let mut files = files.lock().unwrap();
    files.insert(file("c", "1", "pom"), pom_of("c", "1", ""));
    files.insert(file("c", "1", "jar"), "c 1 jar".to_string());
}

/// Whether `text` names `c` 1 or one of its files.
fn names_c1(text: &str) -> bool {
    [
        "c-1.",
        "/c/1/",
        "t:c:1",
        "artifact = \"c\"\nversion = \"1\"",
    ]
    .iter()
    .any(|name| text.contains(name))
}

fn asked_since(log: &Mutex<Vec<Asked>>, start: usize) -> Vec<Asked> {
    log.lock().unwrap()[start..].to_vec()
}

fn sorted_paths(asked: &[Asked]) -> Vec<String> {
    let mut paths: Vec<String> = asked.iter().map(|asked| asked.path.clone()).collect();
    paths.sort();
    paths
}

struct Run {
    lock: String,
    said: String,
    asked: Vec<Asked>,
}

/// `raeva --json -v <args>` for a new copy of the project on `home`.
fn run(url: &str, dependencies: &[&str], home: &Path, log: &Mutex<Vec<Asked>>) -> Run {
    let project = project(url, dependencies);
    let start = log.lock().unwrap().len();
    let output = run_raeva(project.path(), home, &["--json", "-v", "sync"]);
    assert_success(&output, "sync");
    Run {
        lock: fs::read_to_string(project.path().join("raeva.lock")).unwrap(),
        said: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        asked: asked_since(log, start),
    }
}

/// A POM read ahead that the first repository lacks leaves no kept miss:
/// once it is there, the next run on the same home, with a dependency the
/// first run did not read, asks for it as a run on a new home does, and
/// asks for nothing else a new home would that the first run did not
/// download. No run's lock nor output names it, but for the count of POMs
/// read ahead and not read.
#[test]
fn a_pom_read_ahead_and_never_read_leaves_nothing_behind() {
    let (files, server, log) = profile_shifted(false);
    let url = format!("http://{}/", server.addr());
    let home = TempDir::new().unwrap();
    let first = run(&url, &["a"], home.path(), &log);
    let c1 = file("c", "1", "pom");
    assert!(
        first.asked.iter().any(|asked| asked.path == c1),
        "the read-ahead asks for c 1: {:?}",
        sorted_paths(&first.asked)
    );
    assert!(
        first.lock.contains("artifact = \"c\"\nversion = \"2\""),
        "{}",
        first.lock
    );

    add_c1(&files);
    let second = run(&url, &["a", "z"], home.path(), &log);
    let new_home = TempDir::new().unwrap();
    let fresh = run(&url, &["a", "z"], new_home.path(), &log);
    assert_eq!(second.lock, fresh.lock);
    let downloaded: HashSet<&str> = (first.asked.iter())
        .filter(|asked| asked.served)
        .map(|asked| asked.path.as_str())
        .collect();
    let expected: Vec<String> = (sorted_paths(&fresh.asked).into_iter())
        .filter(|path| !downloaded.contains(path.as_str()))
        .collect();
    assert_eq!(sorted_paths(&second.asked), expected);
    assert!(expected.contains(&c1), "{expected:?}");

    for run in [&first, &second, &fresh] {
        assert!(!names_c1(&run.lock), "{}", run.lock);
        assert!(run.said.contains("unread=1"), "{}", run.said);
        let unread = run.said.lines().filter(|line| !line.contains("unread=1"));
        for line in unread {
            assert!(!names_c1(line), "{line}");
        }
    }
}

/// A dependency's POM whose lineage declares repositories, in its own text
/// or in a profile, is not read below: the POMs of its dependencies are
/// asked for, from any repository, only once the walk has read it, after
/// the sibling before it, which is answered late.
#[test]
fn a_lineage_that_declares_repositories_is_not_read_below() {
    const LATE: Duration = Duration::from_millis(1500);
    for in_profile in [false, true] {
        let files: Files = Arc::default();
        let (server, log) = repository(&files, |path| path.ends_with("/x-1.pom").then_some(LATE));
        let extra = format!("http://{}/extra/", server.addr());
        let repositories = format!(
            "<repositories><repository><id>extra</id><url>{extra}</url></repository>\
</repositories>"
        );
        let declared = match in_profile {
            false => repositories,
            true => format!(
                "<profiles><profile><id>p</id><activation><activeByDefault>true\
</activeByDefault></activation>{repositories}</profile></profiles>"
            ),
        };
        {
            let mut files = files.lock().unwrap();
            publish(&mut files, "/main", "x", "");
            let a = format!(
                "{declared}<dependencies>{}</dependencies>",
                dependency("d", "1")
            );
            publish(&mut files, "/main", "a", &a);
            publish(&mut files, "/extra", "d", "");
        }
        let home = TempDir::new().unwrap();
        fs::write(
            home.path().join("config.toml"),
            "[security]\nallow_transitive_repositories = true\n",
        )
        .unwrap();
        let url = format!("http://{}/main/", server.addr());
        let run = run(&url, &["x", "a"], home.path(), &log);
        assert!(run.lock.contains("artifact = \"d\""), "{}", run.lock);

        let x = (run.asked.iter())
            .find(|asked| asked.path.ends_with("/x-1.pom"))
            .expect("x asked for")
            .at;
        let d: Vec<&Asked> = (run.asked.iter())
            .filter(|asked| asked.path.contains("/t/d/"))
            .collect();
        assert!(
            d.iter().any(|asked| asked.path.starts_with("/extra/")),
            "the walk asks the declared repository: {:?}",
            sorted_paths(&run.asked)
        );
        for asked in d {
            let after = asked.at.duration_since(x);
            assert!(
                after >= LATE - Duration::from_millis(300),
                "{} asked {after:?} after x, in profile: {in_profile}",
                asked.path
            );
        }
    }
}

/// What the walk would not follow below a dependency is not read ahead
/// while the walk waits on its sibling: what a `war` carries, the root's own
/// or one below, a snapshot or `LATEST` its text names, one the root's
/// management excludes, and what a relocated POM declares. What it would
/// follow is.
#[test]
fn what_the_walk_would_not_follow_is_not_read_ahead() {
    const LATE: Duration = Duration::from_millis(1500);
    let files: Files = Arc::default();
    {
        let mut files = files.lock().unwrap();
        publish(&mut files, "", "x", "");
        // The text names a snapshot of `s` and `LATEST` of `l`; the profile
        // on by default names 1 of each, which the walk reads.
        let shifted = "<properties><s.version>1-SNAPSHOT</s.version>\
<l.version>LATEST</l.version></properties><profiles><profile><id>one</id><activation>\
<activeByDefault>true</activeByDefault></activation><properties><s.version>1</s.version>\
<l.version>1</l.version></properties></profile></profiles>";
        let war = "<dependency><groupId>t</groupId><artifactId>w</artifactId>\
<version>1</version><type>war</type></dependency>";
        let a = format!(
            "{shifted}<dependencies>{war}{}{}{}{}{}</dependencies>",
            dependency("s", "${s.version}"),
            dependency("l", "${l.version}"),
            dependency("e", "1"),
            dependency("r", "1"),
            dependency("k", "1"),
        );
        publish(&mut files, "", "a", &a);
        let child = |name: &str| format!("<dependencies>{}</dependencies>", dependency(name, "1"));
        for war in ["w", "tw"] {
            publish(&mut files, "", war, &child(&format!("{war}c")));
            files.insert(file(war, "1", "war"), format!("{war} war"));
        }
        for leaf in ["s", "l", "ee", "r2", "kc", "wc", "twc", "rc"] {
            publish(&mut files, "", leaf, "");
        }
        publish(&mut files, "", "e", &child("ee"));
        publish(&mut files, "", "k", &child("kc"));
        let relocation = "<distributionManagement><relocation><artifactId>r2</artifactId>\
</relocation></distributionManagement>";
        publish(&mut files, "", "r", &format!("{relocation}{}", child("rc")));
    }
    let (server, log) = repository(&files, |path| path.ends_with("/x-1.pom").then_some(LATE));
    let url = format!("http://{}/", server.addr());
    let project = project(&url, &["x", "a"]);
    let managed = "<dependencyManagement><dependencies>\
<dependency><groupId>t</groupId><artifactId>e</artifactId><version>1</version>\
<exclusions><exclusion><groupId>t</groupId><artifactId>ee</artifactId></exclusion>\
</exclusions></dependency></dependencies></dependencyManagement>";
    let pom = project.path().join("pom.xml");
    let text = fs::read_to_string(&pom).unwrap();
    let war = "<dependency><groupId>t</groupId><artifactId>tw</artifactId>\
<version>1</version><type>war</type></dependency></dependencies>";
    let text = (text.replace("<dependencies>", &format!("{managed}<dependencies>")))
        .replace("</dependencies></project>", &format!("{war}</project>"));
    fs::write(&pom, text).unwrap();
    // A repository that serves snapshots, which a guess could ask.
    let toml = format!("[[repositories]]\nid = \"central\"\nurl = \"{url}\"\nsnapshots = true\n");
    fs::write(project.path().join("raeva.toml"), toml).unwrap();
    let home = TempDir::new().unwrap();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    assert_success(&output, "sync");
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    assert!(lock.contains("artifact = \"r2\""), "{lock}");

    let asked = log.lock().unwrap().clone();
    let x = (asked.iter())
        .find(|asked| asked.path.ends_with("/x-1.pom"))
        .expect("x asked for")
        .at;
    let kc = (asked.iter())
        .find(|asked| asked.path.ends_with("/kc-1.pom"))
        .expect("kc asked for");
    assert!(kc.at.duration_since(x) < LATE / 2, "kc is read ahead");
    for path in ["/wc/", "/twc/", "SNAPSHOT", "LATEST", "/ee/", "/rc/"] {
        assert!(
            !asked.iter().any(|asked| asked.path.contains(path)),
            "{path}: {:?}",
            sorted_paths(&asked)
        );
    }
}

/// A module's dependency on another module of the reactor is read from the
/// project, so nothing is read ahead for it from a repository.
#[test]
fn a_dependency_on_a_reactor_module_is_not_read_ahead() {
    let files: Files = Arc::default();
    publish(
        &mut files.lock().unwrap(),
        "",
        "a",
        &format!("<dependencies>{}</dependencies>", dependency("m2", "1")),
    );
    let (server, log) = repository(&files, |_| None);
    let url = format!("http://{}/", server.addr());
    let dir = TempDir::new().unwrap();
    let parent = "<parent><groupId>t</groupId><artifactId>root</artifactId>\
<version>1</version></parent>";
    fs::write(
        dir.path().join("pom.xml"),
        pom_of(
            "root",
            "1",
            "<packaging>pom</packaging><modules><module>m1</module><module>m2</module></modules>",
        ),
    )
    .unwrap();
    for (module, body) in [
        (
            "m1",
            format!(
                "{parent}<dependencies>{}</dependencies>",
                dependency("a", "1")
            ),
        ),
        ("m2", parent.to_string()),
    ] {
        fs::create_dir(dir.path().join(module)).unwrap();
        fs::write(
            dir.path().join(module).join("pom.xml"),
            pom_of(module, "1", &body),
        )
        .unwrap();
    }
    write_repo_toml(dir.path(), "central", &url);
    let home = TempDir::new().unwrap();
    assert_success(&run_raeva(dir.path(), home.path(), &["sync"]), "sync");
    let asked = sorted_paths(&log.lock().unwrap());
    assert!(asked.iter().any(|path| path.contains("/t/a/")), "{asked:?}");
    assert!(!asked.iter().any(|path| path.contains("/m2/")), "{asked:?}");
}

/// `lock verify --download` that resolves to trust a repository only a
/// dependency's POM declares reads nothing ahead: it asks for no `c` 1,
/// which a sync of the same project reads ahead.
#[test]
fn a_verify_that_resolves_for_trust_reads_nothing_ahead() {
    let (files, server, log) = profile_shifted(true);
    let extra = format!("http://{}/extra/", server.addr());
    {
        let mut files = files.lock().unwrap();
        let q = format!(
            "<repositories><repository><id>extra</id><url>{extra}</url></repository>\
</repositories><dependencies>{}</dependencies>",
            dependency("d", "1")
        );
        publish(&mut files, "", "q", &q);
        publish(&mut files, "/extra", "d", "");
    }
    let url = format!("http://{}/", server.addr());
    let project = project(&url, &["a", "q"]);
    let home = || {
        let home = TempDir::new().unwrap();
        let config = "[security]\nallow_transitive_repositories = true\n";
        fs::write(home.path().join("config.toml"), config).unwrap();
        home
    };
    let c1 = file("c", "1", "pom");
    let asks_c1 = |since: usize| {
        asked_since(&log, since)
            .iter()
            .any(|asked| asked.path == c1)
    };
    assert_success(&run_raeva(project.path(), home().path(), &["sync"]), "sync");
    assert!(asks_c1(0), "the sync reads c 1 ahead");

    let since = log.lock().unwrap().len();
    let verify = run_raeva(
        project.path(),
        home().path(),
        &["lock", "verify", "--download"],
    );
    assert_success(&verify, "lock verify --download");
    let asked = sorted_paths(&asked_since(&log, since));
    assert!(
        asked.iter().any(|path| path.starts_with("/extra/t/d/")),
        "{asked:?}"
    );
    assert!(
        asked.contains(&file("a", "1", "pom")),
        "it resolves: {asked:?}"
    );
    assert!(!asks_c1(since), "{asked:?}");
}

/// POMs whose parents name each other in a cycle do not hold the sync: the
/// read-ahead, which waits on parents, follows them no further than a
/// lineage goes.
#[test]
fn a_parent_cycle_does_not_hold_the_read_ahead() {
    let files: Files = Arc::default();
    {
        let mut files = files.lock().unwrap();
        let parent = |name: &str| {
            format!(
                "<parent><groupId>t</groupId><artifactId>{name}</artifactId><version>1</version></parent>"
            )
        };
        publish(&mut files, "", "a", &parent("p"));
        publish(
            &mut files,
            "",
            "p",
            &format!("<packaging>pom</packaging>{}", parent("a")),
        );
    }
    let (server, _log) = repository(&files, |_| None);
    let url = format!("http://{}/", server.addr());
    let project = project(&url, &["a"]);
    let home = TempDir::new().unwrap();
    let started = Instant::now();
    run_raeva(project.path(), home.path(), &["sync"]);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
}

/// A POM whose text names 600 dependencies at a version the walk never
/// reads, each naming three more and the first importing 300 BOMs, is read
/// ahead only until 256 POMs read ahead are unread, while the walk waits on
/// its sibling; the walk still locks every dependency at the version it
/// reads.
#[test]
fn the_read_ahead_stops_at_its_cap_of_unread_poms() {
    const WIDE: usize = 600;
    const CAP: usize = 256;
    let files: Files = Arc::default();
    {
        let mut files = files.lock().unwrap();
        publish(&mut files, "", "x", "");
        let declared: String = (0..WIDE)
            .map(|i| dependency(&format!("c{i}"), "${v}"))
            .collect();
        let a = format!(
            "<properties><v>1</v></properties><dependencies>{declared}</dependencies>\
<profiles><profile><id>two</id><activation><activeByDefault>true</activeByDefault>\
</activation><properties><v>2</v></properties></profile></profiles>"
        );
        publish(&mut files, "", "a", &a);
        for i in 0..WIDE {
            let c = format!("c{i}");
            files.insert(file(&c, "2", "pom"), pom_of(&c, "2", ""));
            files.insert(file(&c, "2", "jar"), format!("{c} 2 jar"));
            let below: Vec<String> = (0..3).map(|j| format!("g{i}x{j}")).collect();
            let declared: String = below.iter().map(|g| dependency(g, "1")).collect();
            let mut body = format!("<dependencies>{declared}</dependencies>");
            if i == 0 {
                let imports: String = (0..300)
                    .map(|b| {
                        format!(
                            "<dependency><groupId>t</groupId><artifactId>b{b}</artifactId>\
<version>1</version><type>pom</type><scope>import</scope></dependency>"
                        )
                    })
                    .collect();
                body.push_str(&format!(
                    "<dependencyManagement><dependencies>{imports}</dependencies>\
</dependencyManagement>"
                ));
                for b in 0..300 {
                    publish(
                        &mut files,
                        "",
                        &format!("b{b}"),
                        "<packaging>pom</packaging>",
                    );
                }
            }
            files.insert(file(&c, "1", "pom"), pom_of(&c, "1", &body));
            for g in &below {
                publish(&mut files, "", g, "");
            }
        }
    }
    let (server, log) = repository(&files, |path| {
        path.ends_with("/x-1.pom").then_some(Duration::from_secs(2))
    });
    let url = format!("http://{}/", server.addr());
    let home = TempDir::new().unwrap();
    let run = run(&url, &["x", "a"], home.path(), &log);

    // Every POM below `a` at version 1, every `g` and every BOM is a guess.
    let guessed = (run.asked.iter())
        .filter(|asked| asked.path.ends_with(".pom"))
        .filter(|asked| {
            asked.path.starts_with("/t/g")
                || asked.path.starts_with("/t/b")
                || (asked.path.starts_with("/t/c") && asked.path.contains("/1/"))
        })
        .count();
    assert!(
        (CAP - 56..=CAP + 16).contains(&guessed),
        "{guessed} POMs read ahead"
    );
    for i in 0..WIDE {
        let locked = |version: &str| format!("artifact = \"c{i}\"\nversion = \"{version}\"");
        assert!(run.lock.contains(&locked("2")), "c{i} 2 is locked");
        assert!(!run.lock.contains(&locked("1")), "c{i} 1 is not");
    }
    assert!(
        !run.lock.contains("artifact = \"g"),
        "nothing below a guess is locked"
    );
}

/// A POM read ahead whose row in the metadata cache is damaged leaves the
/// row as it was, unreported: the run that reads `c` 2 and reads `c` 1
/// ahead neither warns of `c` 1's row nor drops it.
#[test]
fn a_pom_read_ahead_leaves_a_damaged_cache_row_alone() {
    let (_files, server, log) = profile_shifted(true);
    let url = format!("http://{}/", server.addr());
    let home = TempDir::new().unwrap();
    run(&url, &["c"], home.path(), &log);
    let damaged = pom_of("c", "1", "<!-- damaged -->");
    let db = rusqlite::Connection::open(home.path().join("metadata.db")).unwrap();
    let row = "FROM pom_cache WHERE path = 't/c/1/c-1.pom'";
    let update = "UPDATE pom_cache SET content = ?1 WHERE path = 't/c/1/c-1.pom'";
    let edited = db.execute(update, [damaged.as_bytes()]).unwrap();
    assert_eq!(edited, 1);

    let guessing = run(&url, &["a"], home.path(), &log);
    let c1 = file("c", "1", "pom");
    assert!(
        guessing.asked.iter().any(|asked| asked.path == c1),
        "c 1 is read ahead"
    );
    assert!(
        !guessing.said.contains("CACHE_ENTRY_DAMAGED"),
        "{}",
        guessing.said
    );
    let kept: Vec<u8> =
        (db.query_row(&format!("SELECT content {row}"), [], |row| row.get(0))).unwrap();
    assert_eq!(kept, damaged.as_bytes());
}

/// A stub of `files`, each with its SHA-256 file, whose answer to a request
/// `answer` may give instead, from the request path and how many times it
/// was asked before.
fn answering(
    files: &Files,
    answer: impl Fn(&str, usize) -> Option<Response> + Send + Sync + 'static,
) -> StubServer {
    let (files, asked) = (Arc::clone(files), Mutex::new(HashMap::new()));
    StubServer::start(move |request| {
        let before = {
            let mut asked = asked.lock().unwrap();
            let times: &mut usize = asked.entry(request.path.clone()).or_default();
            *times += 1;
            *times - 1
        };
        if let Some(response) = answer(&request.path, before) {
            return response;
        }
        let (path, sidecar) = match request.path.strip_suffix(".sha256") {
            Some(path) => (path, true),
            None => (request.path.as_str(), false),
        };
        match files.lock().unwrap().get(path).cloned() {
            Some(body) if sidecar => Response::new(200, sha256_hex(body.as_bytes())),
            Some(body) => Response::new(200, body),
            None => Response::new(404, ""),
        }
    })
}

/// A POM read ahead that gets a busy answer, every time it is asked, has no
/// effect on the walk: whether the answer is a lone 503, a 503 that asks
/// for a short wait, or a 429 that asks for longer than raeva waits, the
/// sync locks what it locks without the read-ahead, waits for none of it,
/// and prints no retry notice. Nor does it count toward the server's busy
/// answers in a row: a lone 503 to the walk's own request after it is
/// asked again after a quarter second, not held back for 5 s. The same
/// holds for a `.sha256` still pending once the `.sha1` vouched for the
/// POM read ahead, and for a `.sha1` asked for beside the `.sha256`, as
/// both are once the server lacked another `.sha256`.
#[test]
fn a_busy_answer_to_a_pom_read_ahead_leaves_the_walk_alone() {
    let rows = [
        (503, None, 0, false, None),
        (503, Some("4"), 0, false, None),
        (429, Some("600"), 0, false, None),
        (503, None, 200, true, None),
        (503, None, 300, false, Some("sha256")),
        (429, Some("600"), 0, false, Some("sha1")),
    ];
    for (status, retry_after, guess_delay, walk_busy, busy_sidecar) in rows {
        let what = format!("{status} {retry_after:?} {walk_busy} {busy_sidecar:?}");
        let (files, _first, _log) = profile_shifted(false);
        let poms = Arc::clone(&files);
        // Measure the gap at the repository. Process startup and committing
        // files to the local store can each take seconds on a busy disk.
        let (sent, elapsed) = std::sync::mpsc::channel();
        let first_busy = std::sync::OnceLock::new();
        let server = answering(&files, move |path, before| {
            let (a, c1) = (file("a", "1", "pom"), file("c", "1", "pom"));
            if path == file("c", "2", "jar")
                && let Some(start) = first_busy.get()
            {
                sent.send(Instant::elapsed(start)).unwrap();
            }
            let busy = || {
                first_busy.get_or_init(Instant::now);
                let busy = Response::new(status, "").delayed(Duration::from_millis(guess_delay));
                match retry_after {
                    Some(seconds) => busy.header("Retry-After", seconds),
                    None => busy,
                }
            };
            if let Some(busy_sidecar) = busy_sidecar {
                let c1_body = pom_of("c", "1", "");
                let sha1 = |body: &str| Response::new(200, sha1_hex(body.as_bytes()));
                if path == format!("{a}.sha256") {
                    return Some(Response::new(404, ""));
                }
                if path == format!("{a}.sha1") {
                    return Some(sha1(&poms.lock().unwrap()[&a]));
                }
                if path == c1 {
                    return Some(Response::new(200, c1_body));
                }
                return match path.strip_prefix(&format!("{c1}.")) {
                    Some(sidecar) if sidecar == busy_sidecar => Some(busy()),
                    Some("sha1") => Some(sha1(&c1_body)),
                    Some(_) => Some(Response::new(404, "")),
                    // The walk outlasts the answers to `c` 1.
                    None => (path == file("c", "2", "pom")).then(|| {
                        let late = Duration::from_millis(1500);
                        Response::new(200, pom_of("c", "2", "")).delayed(late)
                    }),
                };
            }
            if path.strip_suffix(".sha256").unwrap_or(path) == c1 {
                return Some(busy());
            }
            let late = Duration::from_millis(500);
            (path == file("c", "2", "pom")).then(|| match (walk_busy, before) {
                (true, 0) => Response::new(503, "").delayed(Duration::from_millis(400)),
                _ => Response::new(200, pom_of("c", "2", "")).delayed(late),
            })
        });
        let url = format!("http://{}/", server.addr());
        let project = project(&url, &["a"]);
        let home = TempDir::new().unwrap();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, &what);
        let took = elapsed
            .try_recv()
            .expect("no jar request after busy answer");
        let said = String::from_utf8_lossy(&output.stderr);
        let asked: Vec<String> = (server.requests().iter())
            .map(|request| request.path.clone())
            .collect();
        assert!(asked.contains(&file("c", "1", "pom")), "{what}: {asked:?}");
        let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
        assert!(
            lock.contains("artifact = \"c\"\nversion = \"2\""),
            "{what}: {lock}"
        );
        assert!(
            took < Duration::from_secs(3),
            "{what}: took {took:?}: {said}"
        );
        assert!(!names_c1(&said), "{what}: {said}");
        let retries = said.matches("Retrying").count();
        assert_eq!(retries, usize::from(walk_busy), "{what}: {said}");
    }
}

/// A POM read ahead that the walk goes on to read, and that is answered 503
/// once, then served, is read by the walk with a request of its own: the
/// sync locks it and prints no retry notice, and the read-ahead does not
/// ask the next repository for it. `z`, declared first and answered late,
/// holds the walk back so that the read-ahead asks for `d` first.
#[test]
fn a_pom_read_ahead_that_met_a_busy_answer_is_asked_again_by_the_walk() {
    let mut files = HashMap::new();
    let names = |name: &str| format!("<dependencies>{}</dependencies>", dependency(name, "1"));
    publish(&mut files, "", "a", &names("b"));
    publish(&mut files, "", "b", &names("d"));
    publish(&mut files, "", "d", "");
    publish(&mut files, "", "z", "");
    let files = Arc::new(Mutex::new(files));
    let late = Arc::clone(&files);
    let server = answering(&files, move |path, before| {
        if path == file("d", "1", "pom") && before == 0 {
            return Some(Response::new(503, ""));
        }
        (path == file("z", "1", "pom")).then(|| {
            let body = late.lock().unwrap()[path].clone();
            Response::new(200, body).delayed(Duration::from_secs(1))
        })
    });
    let next = answering(&files, |_, _| None);
    let url = format!("http://{}/", server.addr());
    let project = project(&url, &["z", "a"]);
    let toml = project.path().join("raeva.toml");
    let declared = fs::read_to_string(&toml).unwrap();
    let second = format!(
        "[[repositories]]\nid = \"next\"\nurl = \"http://{}/\"\n",
        next.addr()
    );
    fs::write(&toml, format!("{declared}\n{second}")).unwrap();
    let home = TempDir::new().unwrap();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    assert_success(&output, "sync");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!said.contains("Retrying"), "{said}");
    let asked_next: Vec<String> = (next.requests().iter())
        .map(|request| request.path.clone())
        .filter(|path| path.starts_with("/t/d/"))
        .collect();
    assert_eq!(asked_next, Vec::<String>::new(), "{said}");
    let asked = (server.requests().iter())
        .filter(|request| request.path == file("d", "1", "pom"))
        .count();
    assert!(asked >= 2, "{asked}: {said}");
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    assert!(lock.contains("artifact = \"d\"\nversion = \"1\""), "{lock}");
}

/// A POM read ahead whose `.sha256` is answered 503 once is not taken on
/// its `.sha1`: the walk asks for it again and finds, as it would alone,
/// that the `.sha256` holds another digest, and says so. So it is when the
/// read ahead takes the POM on its `.sha1` while the `.sha256` is still
/// asked for, as it does once the repository has lacked another one. A
/// `.sha256` refused for ten minutes each time holds back only other
/// checksum files, as the walk's own would, so the POM is taken on its
/// `.sha1`.
#[test]
fn a_pom_read_ahead_leaves_a_busy_checksum_file_to_the_walk() {
    for (late, refused) in [(false, false), (true, false), (true, true)] {
        let mut files = HashMap::new();
        let names = |name: &str| format!("<dependencies>{}</dependencies>", dependency(name, "1"));
        publish(&mut files, "", "a", &names("b"));
        publish(&mut files, "", "b", &names("d"));
        publish(&mut files, "", "d", "");
        publish(&mut files, "", "z", "");
        let files = Arc::new(Mutex::new(files));
        let known = Arc::clone(&files);
        let server = answering(&files, move |path, before| {
            let d = file("d", "1", "pom");
            let body = |path: &str| known.lock().unwrap().get(path).cloned();
            if path == format!("{d}.sha256") {
                return Some(match before {
                    _ if refused => Response::new(503, "")
                        .header("Retry-After", "600")
                        .delayed(Duration::from_millis(300)),
                    0 => Response::new(503, "").delayed(Duration::from_millis(300)),
                    _ => Response::new(200, sha256_hex(b"other bytes")),
                });
            }
            if let Some(file) = path.strip_suffix(".sha1")
                && (late || file == d)
            {
                return Some(Response::new(200, sha1_hex(body(file)?.as_bytes())));
            }
            if late && path.ends_with(".sha256") {
                return Some(Response::new(404, ""));
            }
            let z = (path == file("z", "1", "pom"))
                .then(|| body(path))
                .flatten()?;
            Some(Response::new(200, z).delayed(Duration::from_secs(1)))
        });
        let url = format!("http://{}/", server.addr());
        let project = project(&url, &["z", "a"]);
        let home = TempDir::new().unwrap();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        let row = format!("late {late}, refused {refused}");
        assert_success(&output, &row);
        let said = String::from_utf8_lossy(&output.stderr);
        let mismatch = said.contains("SHA256_FILE_MISMATCH") && said.contains("d-1.pom");
        assert_eq!(mismatch, !refused, "{row}: {said}");
        assert!(!said.contains("Retrying"), "{row}: {said}");
    }
}

/// A POM read ahead again from a nearer dependency, after a busy answer
/// ended the first guess, is still a guess: `d`, three generations below
/// `x`, and then a dependency of `y`, answered late, is asked for once each
/// time, and the walk asks for it itself.
#[test]
fn a_pom_read_ahead_again_from_nearer_is_still_a_guess() {
    let mut files = HashMap::new();
    let names = |name: &str| format!("<dependencies>{}</dependencies>", dependency(name, "1"));
    publish(&mut files, "", "x", &names("x2"));
    publish(&mut files, "", "x2", &names("x3"));
    publish(&mut files, "", "x3", &names("d"));
    publish(&mut files, "", "y", &names("d"));
    publish(&mut files, "", "d", "");
    publish(&mut files, "", "z", "");
    let files = Arc::new(Mutex::new(files));
    let known = Arc::clone(&files);
    let server = answering(&files, move |path, before| {
        let body = |path: &str| known.lock().unwrap()[path].clone();
        let late = |ms| Some(Response::new(200, body(path)).delayed(Duration::from_millis(ms)));
        match path {
            _ if path == file("d", "1", "pom") && before < 2 => Some(Response::new(503, "")),
            _ if path == file("y", "1", "pom") => late(500),
            _ if path == file("z", "1", "pom") => late(1000),
            _ => None,
        }
    });
    let url = format!("http://{}/", server.addr());
    let project = project(&url, &["z", "x", "y"]);
    let home = TempDir::new().unwrap();
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    assert_success(&output, "sync");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!said.contains("Retrying"), "{said}");
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    assert!(lock.contains("artifact = \"d\"\nversion = \"1\""), "{lock}");
}

/// A POM read ahead leaves a damaged row of a kept miss as it was,
/// unreported, as it leaves a damaged POM row: `first` lacks every file, and
/// its miss for `c` 1, kept by a run that read `c` 1, is damaged before a
/// run that reads `c` 2 and reads `c` 1 ahead.
#[test]
fn a_pom_read_ahead_leaves_a_damaged_kept_miss_alone() {
    let (files, _server, _log) = profile_shifted(true);
    let found = answering(&files, |_, _| None);
    let lacking = answering(&Arc::default(), |_, _| None);
    let home = TempDir::new().unwrap();
    let sync = |dependency: &str| {
        let project = project("http://unused.invalid/", &[dependency]);
        let toml = format!(
            "[[repositories]]\nid = \"first\"\nurl = \"http://{}/\"\n\n\
[[repositories]]\nid = \"central\"\nurl = \"http://{}/\"\n",
            lacking.addr(),
            found.addr()
        );
        fs::write(project.path().join("raeva.toml"), toml).unwrap();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, dependency);
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    sync("c");
    let db = rusqlite::Connection::open(home.path().join("metadata.db")).unwrap();
    let first = format!(
        "path = 't/c/1/c-1.pom' AND repo_url LIKE 'http://{}/%'",
        lacking.addr()
    );
    let rows = format!("FROM miss_cache WHERE {first}");
    let damaged = b"damaged".to_vec();
    let update = format!("UPDATE miss_cache SET content = ?1 WHERE {first}");
    let edited = db.execute(&update, [&damaged]).unwrap();
    assert!(edited > 0);
    let before = lacking.requests().len();

    let said = sync("a");
    let c1 = file("c", "1", "pom");
    assert!(
        lacking.requests()[before..]
            .iter()
            .any(|asked| asked.path == c1),
        "c 1 is read ahead"
    );
    assert!(!said.contains("CACHE_ENTRY_DAMAGED"), "{said}");
    let mut kept = db.prepare(&format!("SELECT content {rows}")).unwrap();
    let kept: Vec<Vec<u8>> = (kept.query_map([], |row| row.get(0)).unwrap())
        .map(Result::unwrap)
        .collect();
    assert_eq!(kept, vec![damaged; edited]);
}

/// What a POM read ahead asks of a repository carries the credential the
/// walk's own requests there carry: none, from a repository the project's
/// fetched parent declares, or a dependency's POM, or the project itself at
/// a URL the fetched parent completes, which the walk keeps the stored
/// credential for its id from. `b` names `c` at 1, which the read-ahead
/// asks for, and its profile makes it 2, which the walk reads; both are
/// there alone.
#[test]
fn a_pom_read_ahead_carries_no_credential_the_walk_would_not_send() {
    for row in ["parent", "dependency", "expression"] {
        let prefix = if row == "expression" { "/m2" } else { "" };
        let shifted = format!(
            "<properties><c.version>1</c.version></properties><dependencies>{}</dependencies>\
<profiles><profile><id>two</id><activation><activeByDefault>true</activeByDefault>\
</activation><properties><c.version>2</c.version></properties></profile></profiles>",
            dependency("c", "${c.version}")
        );
        let mut own = HashMap::new();
        publish(&mut own, prefix, "b", &shifted);
        publish(&mut own, prefix, "c", "");
        own.insert(
            format!("{prefix}{}", file("c", "2", "pom")),
            pom_of("c", "2", ""),
        );
        own.insert(
            format!("{prefix}{}", file("c", "2", "jar")),
            "c 2 jar".to_string(),
        );
        let read = format!("{prefix}{}", file("c", "2", "pom"));
        let late = read.clone();
        let corp = answering(&Arc::new(Mutex::new(own)), move |path, _| {
            let body = pom_of("c", "2", "");
            (path == late).then(|| Response::new(200, body).delayed(Duration::from_millis(500)))
        });
        let corp_url = format!("http://{}{prefix}/", corp.addr());
        let declares = |url: &str| {
            format!(
                "<repositories><repository><id>corp</id><url>{url}</url></repository>\
</repositories>"
            )
        };
        let mut central = HashMap::new();
        let parent = match row {
            "parent" => declares(&corp_url),
            "expression" => "<properties><corp.path>m2</corp.path></properties>".to_string(),
            _ => String::new(),
        };
        publish(
            &mut central,
            "",
            "p",
            &format!("<packaging>pom</packaging>{parent}"),
        );
        let a = format!(
            "{}<dependencies>{}</dependencies>",
            declares(&corp_url),
            dependency("b", "1")
        );
        publish(&mut central, "", "a", &a);
        let central = answering(&Arc::new(Mutex::new(central)), |_, _| None);
        let project = TempDir::new().unwrap();
        let parent = "<parent><groupId>t</groupId><artifactId>p</artifactId><version>1</version>\
<relativePath/></parent>";
        let body = match row {
            "parent" => format!(
                "{parent}<dependencies>{}</dependencies>",
                dependency("b", "1")
            ),
            "dependency" => format!("<dependencies>{}</dependencies>", dependency("a", "1")),
            _ => format!(
                "{parent}{}<dependencies>{}</dependencies>",
                declares(&format!("http://{}/${{corp.path}}/", corp.addr())),
                dependency("b", "1")
            ),
        };
        fs::write(project.path().join("pom.xml"), pom_of("app", "1", &body)).unwrap();
        write_repo_toml(
            project.path(),
            "central",
            &format!("http://{}/", central.addr()),
        );
        let home = TempDir::new().unwrap();
        fs::create_dir(home.path().join(".m2")).unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            "<settings><servers><server><id>corp</id><username>ci</username>\
<password>made-up-password</password></server></servers></settings>",
        )
        .unwrap();
        // `corp` is on a private address, which a fetched POM declares only
        // with this.
        let allow = "[security]\nallow_transitive_repositories = true\n";
        fs::write(home.path().join("config.toml"), allow).unwrap();
        let output = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&output, row);
        let said = String::from_utf8_lossy(&output.stderr);
        let carried = |path: &str| -> Vec<bool> {
            (corp.requests().iter())
                .filter(|request| request.path == path)
                .map(|request| request.header("authorization").is_some())
                .collect()
        };
        let guessed = carried(&format!("{prefix}{}", file("c", "1", "pom")));
        let read = carried(&read);
        assert!(
            !guessed.is_empty() && !read.is_empty(),
            "{row}: {guessed:?} {read:?}"
        );
        let walk = read[0];
        assert!(
            guessed.iter().chain(&read).all(|&sent| sent == walk),
            "{row}: {guessed:?} {read:?}: {said}"
        );
        assert!(
            !walk && said.contains("ID_CREDENTIAL_WITHHELD"),
            "{row}: {said}"
        );
    }
}

/// A frozen check reads nothing ahead, whether it takes the lock's choices
/// or, after an edit of the project's POM, resolves from scratch; nor does
/// an offline run, which asks nothing. A plain sync of the same project
/// reads `c` 1 ahead.
#[test]
fn a_frozen_check_and_an_offline_run_read_nothing_ahead() {
    let (_files, server, log) = profile_shifted(true);
    let url = format!("http://{}/", server.addr());
    let c1 = file("c", "1", "pom");
    let project = project(&url, &["a"]);
    let synced = TempDir::new().unwrap();
    let start = log.lock().unwrap().len();
    assert_success(&run_raeva(project.path(), synced.path(), &["sync"]), "sync");
    let asked = asked_since(&log, start);
    assert!(
        asked.iter().any(|asked| asked.path == c1),
        "{:?}",
        sorted_paths(&asked)
    );

    let frozen = |what: &str| {
        let home = TempDir::new().unwrap();
        let start = log.lock().unwrap().len();
        let output = run_raeva(project.path(), home.path(), &["sync", "--frozen"]);
        assert_success(&output, what);
        let asked = asked_since(&log, start);
        assert!(!asked.is_empty(), "{what} asks for something");
        assert!(
            !asked.iter().any(|asked| names_c1(&asked.path)),
            "{what}: {:?}",
            sorted_paths(&asked)
        );
    };
    frozen("a frozen check");
    let pom = project.path().join("pom.xml");
    let edited = fs::read_to_string(&pom).unwrap().replace(
        "<dependencies>",
        "<properties><unused>1</unused></properties><dependencies>",
    );
    fs::write(&pom, edited).unwrap();
    frozen("a frozen check of an edited POM");

    fs::remove_file(project.path().join("raeva.lock")).unwrap();
    let start = log.lock().unwrap().len();
    let output = run_raeva(project.path(), synced.path(), &["sync", "--offline"]);
    assert_success(&output, "offline sync");
    assert_eq!(
        sorted_paths(&asked_since(&log, start)),
        Vec::<String>::new()
    );
}

/// Three dependencies, each the top of a chain of four POMs, the second
/// POMs sharing a parent, every POM answered after a delay. The walk reads
/// them depth first, each one's dependency only once it has read it, so it
/// would wait for them one after another, chain after chain. Read ahead,
/// every POM at one depth is asked for together, and the parent after the
/// depth that names it: five waits.
#[test]
fn reading_ahead_waits_once_per_depth() {
    const DELAY: Duration = Duration::from_millis(400);
    let files: Files = Arc::default();
    {
        let mut files = files.lock().unwrap();
        // Each b has the same parent, which one read ahead fetches and the
        // others wait for.
        publish(&mut files, "", "p", "<packaging>pom</packaging>");
        let parent = "<parent><groupId>t</groupId><artifactId>p</artifactId>\
<version>1</version></parent>";
        for chain in 1..=3 {
            let names = ["a", "b", "c", "d"].map(|level| format!("{level}{chain}"));
            for (level, name) in names.iter().enumerate() {
                let mut body = match names.get(level + 1) {
                    Some(next) => format!("<dependencies>{}</dependencies>", dependency(next, "1")),
                    None => String::new(),
                };
                if level == 1 {
                    body.push_str(parent);
                }
                publish(&mut files, "", name, &body);
            }
        }
    }
    let (server, log) = repository(&files, |path| path.ends_with(".pom").then_some(DELAY));
    let url = format!("http://{}/", server.addr());
    let home = TempDir::new().unwrap();
    let run = run(&url, &["a1", "a2", "a3"], home.path(), &log);
    assert!(run.lock.contains("artifact = \"d3\""), "{}", run.lock);

    // A wait ends when the POMs asked for in it arrive, so each POM asked
    // for more than half a delay after the first of a wait starts the next.
    let mut poms: Vec<&Asked> = (run.asked.iter())
        .filter(|asked| asked.path.ends_with(".pom"))
        .collect();
    poms.sort_by_key(|asked| asked.at);
    let mut waits: Vec<Vec<&str>> = Vec::new();
    let mut started = None;
    for asked in poms {
        match started {
            Some(at) if asked.at.duration_since(at) < DELAY / 2 => {}
            _ => {
                started = Some(asked.at);
                waits.push(Vec::new());
            }
        }
        waits.last_mut().unwrap().push(asked.path.as_str());
    }
    assert_eq!(waits.len(), 5, "{waits:?}");
}
