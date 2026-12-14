//! `raeva store gc` removes the stored files that no project's raeva.lock
//! or recent use needs, and leaves every build those locks describe able
//! to run without the network.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rv_test_support::http::{Response, StubServer};
use rv_test_support::launcher::FakeMaven;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, envelope, pom, run_raeva, sha1_hex, sha256_hex,
};
use crate::maven_releases::maven_release_jar;
use crate::plugin_lock::JAR;

/// The Maven release P2's launcher runs: a 3.9.x raeva carries no data of,
/// so the sync fetches its jars from the repository.
const MAVEN: &str = "3.9.14";
/// The builds of `t:snap:1-SNAPSHOT` its metadata names for the jar and
/// for the POM.
const SNAPSHOT_JAR: &str = "1-20260101.010101-1";
const SNAPSHOT_POM: &str = "1-20260102.020202-2";
/// The jar `t:lib-w:1`, which the repositories serve with a `.sha1` file
/// only.
const WEAK_JAR: &str = "t/lib-w/1/lib-w-1.jar";

/// What the file at `path` of the repository `repo` holds. `central`, the
/// mirror of Maven Central, holds the jars of Maven releases. `one` and
/// `two` hold the `t:lib-*:1` libraries, `t:snap:1-SNAPSHOT` and a plugin
/// for every other coordinate. Each coordinate has its own bytes, the same
/// in both repositories but for the jar of `t:lib-d:1`.
fn file(repo: &str, path: &str) -> Option<Vec<u8>> {
    if repo == "central" {
        return maven_release_jar(path);
    }
    let parts: Vec<&str> = path.split('/').collect();
    let body = match parts.as_slice() {
        ["t", "snap", "1-SNAPSHOT", "maven-metadata.xml"] => snapshot_metadata(),
        ["t", "snap", "1-SNAPSHOT", name] if *name == format!("snap-{SNAPSHOT_JAR}.jar") => {
            format!("snap jar of {SNAPSHOT_JAR}").into_bytes()
        }
        ["t", "snap", "1-SNAPSHOT", name] if *name == format!("snap-{SNAPSHOT_POM}.pom") => {
            artifact_pom("t", "snap", "1-SNAPSHOT", "")
        }
        ["t", artifact, "1", name] if artifact.starts_with("lib-") => {
            if *name == format!("{artifact}-1.pom") {
                artifact_pom("t", artifact, "1", "")
            } else if *name == format!("{artifact}-1.jar") && *artifact == "lib-d" {
                format!("lib-d jar of repository {repo}").into_bytes()
            } else if *name == format!("{artifact}-1.jar") {
                format!("{artifact} jar").into_bytes()
            } else {
                return None;
            }
        }
        [group @ .., artifact, version, name] if *group != ["t"] || *artifact != "snap" => {
            if *name == format!("{artifact}-{version}.pom") {
                let group = group.join(".");
                let packaging = "<packaging>maven-plugin</packaging>";
                artifact_pom(&group, artifact, version, packaging)
            } else if *name == format!("{artifact}-{version}.jar") {
                plugin_jar(path)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(body)
}

fn artifact_pom(group: &str, artifact: &str, version: &str, body: &str) -> Vec<u8> {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>{group}</groupId>\
         <artifactId>{artifact}</artifactId><version>{version}</version>{body}</project>"
    )
    .into_bytes()
}

/// An empty jar with `note` for its comment: a jar of its own bytes.
fn plugin_jar(note: &str) -> Vec<u8> {
    let mut jar = JAR[..JAR.len() - 2].to_vec();
    jar.extend_from_slice(&u16::try_from(note.len()).unwrap().to_le_bytes());
    jar.extend_from_slice(note.as_bytes());
    jar
}

fn snapshot_metadata() -> Vec<u8> {
    let entry = |extension: &str, value: &str| {
        let updated = value[2..17].replace('.', "");
        format!(
            "<snapshotVersion><extension>{extension}</extension><value>{value}</value>\
             <updated>{updated}</updated></snapshotVersion>"
        )
    };
    format!(
        "<metadata modelVersion=\"1.1.0\"><groupId>t</groupId><artifactId>snap</artifactId>\
         <version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260102.020202\
         </timestamp><buildNumber>2</buildNumber></snapshot><lastUpdated>20260102020202\
         </lastUpdated><snapshotVersions>{}{}</snapshotVersions></versioning></metadata>",
        entry("jar", SNAPSHOT_JAR),
        entry("pom", SNAPSHOT_POM)
    )
    .into_bytes()
}

/// One stub that serves the repositories `/central/`, `/one/` and `/two/`
/// from [`file`], with `.sha256` and `.sha1` files, and answers 503 to
/// everything once it is down.
struct Repositories {
    server: StubServer,
    down: Arc<AtomicBool>,
    /// The SHA-256 of each file it answered with, by `repo/path`.
    served: Arc<Mutex<BTreeMap<String, String>>>,
}

impl Repositories {
    fn start() -> Self {
        let down = Arc::new(AtomicBool::new(false));
        let served = Arc::new(Mutex::new(BTreeMap::new()));
        let (is_down, log) = (Arc::clone(&down), Arc::clone(&served));
        let server = StubServer::start(move |request| {
            if is_down.load(Ordering::SeqCst) {
                return Response::new(503, "");
            }
            let path = request.path.trim_start_matches('/');
            let Some((repo, path)) = path.split_once('/') else {
                return Response::new(404, "");
            };
            let (path, sidecar) = match path.rsplit_once('.') {
                Some((path, sidecar @ ("sha256" | "sha1"))) => (path, Some(sidecar)),
                _ => (path, None),
            };
            let Some(body) = file(repo, path) else {
                return Response::new(404, "");
            };
            match sidecar {
                Some("sha256") if path == WEAK_JAR => Response::new(404, ""),
                Some("sha256") => Response::new(200, sha256_hex(&body)),
                Some(_) => Response::new(200, sha1_hex(&body)),
                None => {
                    if !path.ends_with("maven-metadata.xml") {
                        let mut log = log.lock().unwrap();
                        log.insert(format!("{repo}/{path}"), sha256_hex(&body));
                    }
                    Response::new(200, body)
                }
            }
        });
        Self {
            server,
            down,
            served,
        }
    }

    fn url(&self, repo: &str) -> String {
        format!("http://{}/{repo}/", self.server.addr())
    }

    /// The paths of the requests it has had.
    fn requests(&self) -> Vec<String> {
        (self.server.requests().into_iter())
            .map(|request| request.path)
            .collect()
    }

    /// The SHA-256 of each file it answered with.
    fn served(&self) -> BTreeSet<String> {
        self.served.lock().unwrap().values().cloned().collect()
    }
}

/// A `t:{name}:1` project with the `dependencies`, as (artifactId,
/// version), and `build`, whose repository and plugin repository is `repo`
/// of `repos`.
fn project_pom(
    name: &str,
    repos: &Repositories,
    repo: &str,
    dependencies: &[(&str, &str)],
    build: &str,
) -> String {
    let url = repos.url(repo);
    let dependencies: String = (dependencies.iter())
        .map(|(artifact, version)| {
            format!(
                "<dependency><groupId>t</groupId><artifactId>{artifact}</artifactId>\
                 <version>{version}</version></dependency>"
            )
        })
        .collect();
    pom(
        name,
        &format!(
            "<packaging>pom</packaging><repositories><repository><id>{repo}</id>\
             <url>{url}</url><snapshots><enabled>true</enabled></snapshots></repository>\
             </repositories><pluginRepositories><pluginRepository><id>{repo}</id>\
             <url>{url}</url></pluginRepository></pluginRepositories>\
             <dependencies>{dependencies}</dependencies>{build}"
        ),
    )
}

/// The build of P2: `t:demo-maven-plugin:1` bound to `validate`.
const PLUGIN_BUILD: &str = "<build><plugins><plugin><groupId>t</groupId>\
    <artifactId>demo-maven-plugin</artifactId><version>1</version><executions><execution>\
    <phase>validate</phase><goals><goal>run</goal></goals></execution></executions>\
    </plugin></plugins></build>";

/// A Raeva home whose settings.xml mirrors Maven Central to the `central`
/// of `repos`, so no request leaves the stub.
fn raeva_home(repos: &Repositories) -> TempDir {
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>central-mirror</id><url>{}</url>\
             <mirrorOf>central</mirrorOf></mirror></mirrors></settings>",
            repos.url("central")
        ),
    )
    .unwrap();
    home
}

/// A project directory `dir` with the POM `pom`.
fn write_project(dir: &Path, pom: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("pom.xml"), pom).unwrap();
}

/// `./mvnw` in `root`, a launcher of Maven [`MAVEN`] whose home beside it
/// holds the jars the Central mirror serves for that release.
fn write_mvnw(root: &Path) {
    let lib = root.join(format!("maven {MAVEN}")).join("lib");
    fs::create_dir_all(&lib).unwrap();
    for artifact in ["maven-core", "maven-model-builder"] {
        let jar = maven_release_jar(&release_jar(artifact)).unwrap();
        fs::write(lib.join(format!("{artifact}-{MAVEN}.jar")), jar).unwrap();
    }
    FakeMaven::maven("mvnw", MAVEN).write(&root.join("mvnw"));
}

/// The repository path of the `artifact` jar of Maven [`MAVEN`].
fn release_jar(artifact: &str) -> String {
    format!("org/apache/maven/{artifact}/{MAVEN}/{artifact}-{MAVEN}.jar")
}

/// The repository paths of the jar and POM of each `t:{artifact}:1`.
fn jar_and_pom(artifacts: &[&str]) -> Vec<String> {
    (artifacts.iter())
        .flat_map(|artifact| {
            ["jar", "pom"].map(|extension| format!("t/{artifact}/1/{artifact}-1.{extension}"))
        })
        .collect()
}

/// The SHA-256 of what the repository `repo` serves at `path`.
fn served_sha256(repo: &str, path: &str) -> String {
    sha256_hex(&file(repo, path).unwrap_or_else(|| panic!("{repo}/{path}")))
}

fn run(root: &Path, home: &Path, args: &[&str]) {
    let output = run_raeva(root, home, args);
    assert_success(&output, &format!("{} {}", root.display(), args.join(" ")));
}

/// Start the store's record of lock uses 40 days ago, so GC may remove.
fn age_registry(home: &Path) {
    let conn = rusqlite::Connection::open(home.join("store").join("index.sqlite")).unwrap();
    let aged = conn
        .execute(
            "UPDATE gc_registry SET started_at = started_at - 40 * 86400",
            [],
        )
        .unwrap();
    assert_eq!(aged, 1);
}

/// The data of `raeva --json store gc` with `args`, which found the record
/// of lock uses old enough to remove and every file it removed movable.
fn gc(home: &Path, args: &[&str]) -> Value {
    let output = run_raeva(home, home, &[&["--json", "store", "gc"], args].concat());
    assert_success(&output, &format!("store gc {}", args.join(" ")));
    let data = envelope(&output)["data"].clone();
    assert!(data["removes_from"].is_null(), "{data}");
    assert_eq!(data["refused"], json!([]), "{data}");
    assert_eq!(data["left_in_trash"], 0, "{data}");
    data
}

/// The SHA-256 of each file `data` lists as removed, with its coordinates,
/// after checking its totals.
fn removed(data: &Value) -> BTreeMap<String, Vec<String>> {
    let removed = data["removed"].as_array().unwrap();
    let bytes: u64 = removed
        .iter()
        .map(|file| file["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(data["files"], removed.len(), "{data}");
    assert_eq!(data["bytes"], bytes, "{data}");
    (removed.iter())
        .map(|file| {
            let coordinates = (file["coordinates"].as_array().unwrap().iter())
                .map(|coordinate| coordinate.as_str().unwrap().to_string())
                .collect();
            (file["sha256"].as_str().unwrap().to_string(), coordinates)
        })
        .collect()
}

/// The store file of `home` with SHA-256 `sha256`.
fn blob(home: &Path, sha256: &str) -> PathBuf {
    (home.join("store/blobs"))
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256)
}

fn stored(home: &Path, sha256: &str) -> bool {
    blob(home, sha256).is_file()
}

/// Set the store file's modification time 40 days back, past the default
/// keep period.
fn backdate(home: &Path, sha256: &str) {
    let path = blob(home, sha256);
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&path, permissions).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86_400);
    file.set_modified(past).unwrap();
}

/// The files `raeva mvn` gave the fake Maven, as `./path` lines.
fn mvn_files(root: &Path, home: &Path) -> Vec<String> {
    let listing = root.join("mvnw.files");
    let _ = fs::remove_file(&listing);
    run(root, home, &["mvn", "validate"]);
    let listing = fs::read_to_string(listing).unwrap();
    listing.lines().map(str::to_string).collect()
}

/// The files `raeva export-m2` writes for the project at `root`, as
/// `./path` lines, and the SHA-256 of its jars and POMs.
fn export_m2(root: &Path, home: &Path) -> (Vec<String>, BTreeSet<String>) {
    let m2 = TempDir::new().unwrap();
    run(
        root,
        home,
        &["export-m2", "--m2-path", m2.path().to_str().unwrap()],
    );
    let (mut listing, mut sha256s) = (Vec::new(), BTreeSet::new());
    let mut pending = vec![m2.path().to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let parts: Vec<_> = (path.strip_prefix(m2.path()).unwrap().iter())
                .map(|part| part.to_string_lossy())
                .collect();
            listing.push(format!("./{}", parts.join("/")));
            if (path.extension()).is_some_and(|extension| extension == "jar" || extension == "pom")
            {
                sha256s.insert(sha256_hex(&fs::read(&path).unwrap()));
            }
        }
    }
    listing.sort();
    (listing, sha256s)
}

/// The two-project proof. P1 and P2 share a store and `t:lib-a`; P1 alone
/// has `t:lib-y`; P2 has `t:lib-x`, a locked plugin, the jars of a Maven
/// release raeva carries no data of, a SNAPSHOT whose jar and POM are two
/// builds, `t:lib-w` from a repository that gives a `.sha1` file only, and
/// `t:lib-d`, whose jar P1 locks from one repository and P2 from another
/// that serves other bytes. Once P1 drops lib-a and lib-y, GC keeps lib-y
/// while P1's earlier use is recent, though its files are old, and `--keep
/// 0` removes exactly lib-y's jar and POM. Every other file the
/// repositories served stays; with them down, each lock passes `sync
/// --frozen` online and offline and P2's build gets the same files, also
/// from a second Raeva home whose store is a link to the first's. A second
/// GC removes nothing, and nor does a third once P2's lock pins lib-w's
/// jar by SHA-1 alone, a hand edit every reader refuses: the files of
/// P2's last recorded use stay.
///
/// Windows: the second home's store is a symbolic link, made on Unix only;
/// that part needs a real Windows run.
#[test]
fn gc_removes_only_what_no_lock_needs_and_each_lock_still_builds_offline() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let (p1, p2) = (base.path().join("p1"), base.path().join("p2"));

    let p2_dependencies = [
        ("lib-a", "1"),
        ("lib-x", "1"),
        ("lib-w", "1"),
        ("lib-d", "1"),
        ("snap", "1-SNAPSHOT"),
    ];
    let p2_pom = project_pom("p2", &repos, "two", &p2_dependencies, PLUGIN_BUILD);
    write_project(&p2, &p2_pom);
    fs::write(
        p2.join("raeva.toml"),
        format!("[plugins]\nlock = true\n\n[lock]\nmaven = \"{MAVEN}\"\n"),
    )
    .unwrap();
    write_mvnw(&p2);
    // A plain sync fetches the release's jars; sync --build then finds
    // the same jars in the launcher's home.
    run(&p2, home, &["sync"]);
    run(&p2, home, &["sync", "--build", "validate"]);
    let lock = fs::read_to_string(p2.join("raeva.lock")).unwrap();
    let release = format!(
        "[maven_release]\nversion = \"{MAVEN}\"\nmaven_core_sha256 = \"{}\"\n",
        served_sha256("central", &release_jar("maven-core"))
    );
    assert!(lock.contains(&release), "{lock}");
    // A sync pins the SHA-256 it hashed even where the repository gives a
    // `.sha1` only.
    let weak = file("two", WEAK_JAR).unwrap();
    let sha256_pin = format!("algorithm = \"sha256\"\ndigest = \"{}\"", sha256_hex(&weak));
    let sha1_pin = format!("algorithm = \"sha1\"\ndigest = \"{}\"", sha1_hex(&weak));
    assert!(lock.contains(&sha256_pin), "{lock}");

    let p1_pom = |dependencies: &[(&str, &str)]| project_pom("p1", &repos, "one", dependencies, "");
    write_project(
        &p1,
        &p1_pom(&[("lib-a", "1"), ("lib-y", "1"), ("lib-d", "1")]),
    );
    run(&p1, home, &["sync"]);

    #[cfg(unix)]
    let linked = {
        let linked = raeva_home(&repos);
        std::os::unix::fs::symlink(home.join("store"), linked.path().join("store")).unwrap();
        run(&p2, linked.path(), &["sync", "--frozen"]);
        linked
    };
    let given = mvn_files(&p2, home);

    age_registry(home);
    write_project(&p1, &p1_pom(&[("lib-d", "1")]));
    run(&p1, home, &["sync"]);

    let lib_y = jar_and_pom(&["lib-y"]);
    let lib_y_sha256: BTreeSet<String> = lib_y
        .iter()
        .map(|path| served_sha256("one", path))
        .collect();
    let served = repos.served();
    assert!(lib_y_sha256.is_subset(&served));
    let needed: BTreeSet<String> = served.difference(&lib_y_sha256).cloned().collect();
    let mut named: Vec<(&str, String)> = vec![("one", "t/lib-d/1/lib-d-1.jar".to_string())];
    let p2_files = jar_and_pom(&["lib-a", "lib-x", "lib-w", "lib-d", "demo-maven-plugin"]);
    named.extend(p2_files.into_iter().map(|path| ("two", path)));
    named.extend([
        ("two", format!("t/snap/1-SNAPSHOT/snap-{SNAPSHOT_JAR}.jar")),
        ("two", format!("t/snap/1-SNAPSHOT/snap-{SNAPSHOT_POM}.pom")),
        ("central", release_jar("maven-core")),
        ("central", release_jar("maven-model-builder")),
    ]);
    for (repo, path) in &named {
        assert!(needed.contains(&served_sha256(repo, path)), "{repo}/{path}");
    }
    let lib_d = |repo: &str| served_sha256(repo, "t/lib-d/1/lib-d-1.jar");
    assert_ne!(lib_d("one"), lib_d("two"));

    // Older than the default keep period, lib-y's files stay by P1's
    // earlier use alone.
    for sha256 in &lib_y_sha256 {
        backdate(home, sha256);
    }
    let kept = gc(home, &["--dry-run"]);
    assert_eq!(removed(&kept), BTreeMap::new());
    let listed = gc(home, &["--dry-run", "--keep", "0"]);
    let lib_y_removed: BTreeMap<String, Vec<String>> = ["jar", "pom"]
        .map(|extension| {
            let path = format!("t/lib-y/1/lib-y-1.{extension}");
            (
                served_sha256("one", &path),
                vec![format!("t:lib-y:1:{extension}")],
            )
        })
        .into();
    assert_eq!(removed(&listed), lib_y_removed);
    let lib_y_bytes: usize = lib_y
        .iter()
        .map(|path| file("one", path).unwrap().len())
        .sum();
    assert_eq!(listed["bytes"], lib_y_bytes);
    assert!(
        lib_y_sha256.iter().all(|sha256| stored(home, sha256)),
        "the dry run removed a file"
    );
    let projects: BTreeMap<PathBuf, u64> = (listed["projects"].as_array().unwrap().iter())
        .map(|project| {
            assert_eq!(project["lock"], "raeva.lock", "{project}");
            let path = PathBuf::from(project["path"].as_str().unwrap());
            (path, project["files"].as_u64().unwrap())
        })
        .collect();
    // P1 keeps lib-d's jar from one and its POM; P2 the rest.
    let p2_kept = u64::try_from(needed.len()).unwrap() - 1;
    let canonical = |dir: &Path| dunce::canonicalize(dir).unwrap();
    let expected = BTreeMap::from([(canonical(&p1), 2), (canonical(&p2), p2_kept)]);
    assert_eq!(projects, expected);

    let done = gc(home, &["--keep", "0"]);
    assert_eq!(removed(&done), lib_y_removed);
    assert!(!lib_y_sha256.iter().any(|sha256| stored(home, sha256)));
    let missing: Vec<&String> = needed
        .iter()
        .filter(|sha256| !stored(home, sha256))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");

    repos.down.store(true, Ordering::SeqCst);
    let asked = repos.requests().len();
    run(&p2, home, &["sync", "--frozen"]);
    run(&p2, home, &["--offline", "sync", "--frozen"]);
    assert_eq!(mvn_files(&p2, home), given);
    // The export holds what raeva mvn gives Maven, and its bytes are those
    // the repositories served for P2.
    let (exported, exported_sha256) = export_m2(&p2, home);
    assert_eq!(exported, given);
    let mut p2_sha256 = needed.clone();
    p2_sha256.remove(&lib_d("one"));
    for artifact in ["maven-core", "maven-model-builder"] {
        p2_sha256.remove(&served_sha256("central", &release_jar(artifact)));
    }
    assert_eq!(exported_sha256, p2_sha256);
    run(&p1, home, &["sync", "--frozen"]);
    run(&p1, home, &["--offline", "sync", "--frozen"]);
    #[cfg(unix)]
    {
        run(&p2, linked.path(), &["--offline", "sync", "--frozen"]);
        assert_eq!(mvn_files(&p2, linked.path()), given);
        let store = fs::symlink_metadata(linked.path().join("store")).unwrap();
        assert!(store.file_type().is_symlink());
    }
    let requests = repos.requests();
    assert_eq!(requests.len(), asked, "{:?}", &requests[asked..]);

    let again = gc(home, &["--keep", "0"]);
    assert_eq!(removed(&again), BTreeMap::new());
    fs::write(p2.join("raeva.lock"), lock.replace(&sha256_pin, &sha1_pin)).unwrap();
    let verify = run_raeva(&p2, home, &["lock", "verify"]);
    assert_eq!(verify.status.code(), Some(3), "{verify:?}");
    let sha1_pinned = gc(home, &["--keep", "0"]);
    assert_eq!(removed(&sha1_pinned), BTreeMap::new());
    assert_eq!(sha1_pinned["warnings"][0]["code"], "GC_LOCK_UNREADABLE");
    assert!(stored(home, &sha256_hex(&weak)));
}

/// A recorded project whose directory is gone keeps nothing: `store gc
/// --keep 0` removes the files only its lock pinned and keeps the one
/// another project's lock pins too. `sync --frozen` of the moved project
/// stores them again, downloading the jar, and passes, and its offline
/// check passes after.
#[test]
fn the_files_of_a_moved_project_go_and_a_frozen_sync_fetches_them_again() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let (gone, other) = (base.path().join("gone"), base.path().join("other"));
    let dependencies = [("lib-q", "1"), ("lib-s", "1")];
    write_project(
        &gone,
        &project_pom("gone", &repos, "one", &dependencies, ""),
    );
    write_project(
        &other,
        &project_pom("other", &repos, "one", &dependencies[1..], ""),
    );
    run(&gone, home, &["sync"]);
    run(&other, home, &["sync"]);
    age_registry(home);
    let moved = base.path().join("moved");
    fs::rename(&gone, &moved).unwrap();

    let lib_q = jar_and_pom(&["lib-q"]);
    let expected: BTreeMap<String, Vec<String>> = (lib_q.iter())
        .map(|path| {
            let extension = &path[path.len() - 3..];
            (
                served_sha256("one", path),
                vec![format!("t:lib-q:1:{extension}")],
            )
        })
        .collect();
    assert_eq!(removed(&gc(home, &["--keep", "0"])), expected);
    assert!(!expected.keys().any(|sha256| stored(home, sha256)));
    for path in jar_and_pom(&["lib-s"]) {
        assert!(stored(home, &served_sha256("one", &path)), "{path}");
    }

    // The POM comes back from the home's metadata cache, which GC leaves.
    let jar = format!("/one/{}", lib_q[0]);
    let fetched = || {
        (repos.requests().iter())
            .filter(|path| **path == jar)
            .count()
    };
    let before = fetched();
    run(&moved, home, &["sync", "--frozen"]);
    assert_eq!(fetched(), before + 1);
    assert!(expected.keys().all(|sha256| stored(home, sha256)));
    run(&moved, home, &["--offline", "sync", "--frozen"]);
}

/// A project synced on `home`, its record of lock uses `aged` or not.
fn synced(repos: &Repositories, base: &Path, home: &Path, aged: bool) -> PathBuf {
    let root = base.join("p");
    write_project(
        &root,
        &project_pom("p", repos, "one", &[("lib-q", "1")], ""),
    );
    run(&root, home, &["sync"]);
    if aged {
        age_registry(home);
    }
    root
}

/// What `raeva store gc` with `args` printed, after checking it succeeded.
fn gc_text(home: &Path, args: &[&str]) -> String {
    let output = run_raeva(home, home, &[&["store", "gc"], args].concat());
    assert_success(&output, &format!("store gc {}", args.join(" ")));
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

/// A store reached through a symbolic link, as one under macOS's `/var` or
/// `/tmp` is, is collected by a run as its dry run says.
#[cfg(unix)]
#[test]
fn a_store_behind_a_link_is_collected_as_its_dry_run_says() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let real = raeva_home(&repos);
    let home = base.path().join("linked");
    std::os::unix::fs::symlink(real.path(), &home).unwrap();
    let root = synced(&repos, base.path(), &home, true);
    fs::remove_dir_all(&root).unwrap();

    let planned = removed(&gc(&home, &["--dry-run", "--keep", "0"]));
    assert!(!planned.is_empty());
    assert!(planned.keys().all(|sha256| stored(&home, sha256)));
    assert_eq!(removed(&gc(&home, &["--keep", "0"])), planned);
    assert!(!planned.keys().any(|sha256| stored(&home, sha256)));
}

#[test]
fn a_store_with_no_recorded_use_says_it_waits_for_the_first() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    synced(&repos, base.path(), home, false);
    let conn = rusqlite::Connection::open(home.join("store").join("index.sqlite")).unwrap();
    conn.execute("DELETE FROM gc_registry", []).unwrap();
    drop(conn);

    let output = run_raeva(home, home, &["--json", "store", "gc", "--dry-run"]);
    assert_success(&output, "store gc --dry-run");
    let data = &envelope(&output)["data"];
    assert!(data["recording_since"].is_null(), "{data}");
    assert!(data["removes_from"].is_null(), "{data}");
    let text = gc_text(home, &["--dry-run"]);
    assert!(text.contains("has recorded no project's use yet"), "{text}");
}

/// Before GC may remove anything, a dry run lists what a run would remove
/// and says from when a run removes it; a run then removes nothing, and
/// once the record of uses is old enough, removes what the dry run listed.
#[test]
fn a_dry_run_before_gc_may_remove_lists_what_a_run_would_remove() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let root = synced(&repos, base.path(), home, false);
    fs::remove_dir_all(&root).unwrap();
    let data = |args: &[&str]| {
        let output = run_raeva(home, home, &[&["--json", "store", "gc"], args].concat());
        assert_success(&output, &format!("store gc {}", args.join(" ")));
        envelope(&output)["data"].clone()
    };

    let listed = data(&["--dry-run", "--keep", "0"]);
    assert!(listed["recording_since"].is_string(), "{listed}");
    assert!(listed["removes_from"].is_string(), "{listed}");
    let planned = removed(&listed);
    assert!(planned.contains_key(&served_sha256("one", "t/lib-q/1/lib-q-1.jar")));
    let text = gc_text(home, &["--dry-run", "--keep", "0"]);
    assert!(
        text.contains(&format!("Would remove {} files", planned.len()))
            && text.contains(
                "days after this store began recording which projects use it, and \
                 a run before then removes nothing"
            ),
        "{text}"
    );

    let waited = data(&["--keep", "0"]);
    assert!(waited["removes_from"].is_string(), "{waited}");
    assert_eq!(waited["removed"], json!([]), "{waited}");
    assert!(planned.keys().all(|sha256| stored(home, sha256)));
    age_registry(home);
    assert_eq!(removed(&gc(home, &["--keep", "0"])), planned);
}

/// A store file gone while the index still lists it, as a removal cut
/// short leaves it, is downloaded again with a warning that says it is
/// missing, not that its bytes are wrong.
#[test]
fn a_missing_store_file_is_reported_as_missing() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let root = synced(&repos, base.path(), home, false);
    let jar = served_sha256("one", "t/lib-q/1/lib-q-1.jar");
    fs::remove_file(blob(home, &jar)).unwrap();
    fs::remove_file(root.join("raeva.lock")).unwrap();
    let output = run_raeva(&root, home, &["sync"]);
    assert_success(&output, "sync");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("the store's copy of t:lib-q:1:jar is missing; downloading it again"),
        "{said}"
    );
    assert!(stored(home, &jar));
}

/// A sync says it downloads the locked artifacts only when the store
/// lacks one of them.
#[test]
fn a_sync_says_it_downloads_the_locked_artifacts_only_when_it_does() {
    const STEP: &str = "Downloading the locked artifacts...";
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let root = synced(&repos, base.path(), home.path(), false);
    for args in [
        &["sync"][..],
        &["sync", "--frozen"],
        &["--offline", "sync", "--frozen"],
    ] {
        let output = run_raeva(&root, home.path(), args);
        assert_success(&output, &args.join(" "));
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!said.contains(STEP), "{}: {said}", args.join(" "));
    }
    fs::remove_file(blob(
        home.path(),
        &served_sha256("one", "t/lib-q/1/lib-q-1.jar"),
    ))
    .unwrap();
    let output = run_raeva(&root, home.path(), &["sync"]);
    assert_success(&output, "sync without the jar");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains(STEP), "{said}");
    // A home that has not checked the lock resolves it, which downloads
    // them.
    let fresh = raeva_home(&repos);
    let output = run_raeva(&root, fresh.path(), &["sync"]);
    assert_success(&output, "sync in a new home");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("Resolving dependencies") && !said.contains(STEP),
        "{said}"
    );
}

/// A start of the record of lock uses that no date shows is a damaged
/// index, which gc names, in text and JSON alike.
#[test]
fn a_record_start_no_date_shows_is_refused() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    synced(&repos, base.path(), home, false);
    for started in [10_000_000_000_000_i64, -1] {
        let conn = rusqlite::Connection::open(home.join("store").join("index.sqlite")).unwrap();
        conn.execute("UPDATE gc_registry SET started_at = ?1", [started])
            .unwrap();
        drop(conn);
        for json in [false, true] {
            let args = [
                &["--json"][..usize::from(json)],
                &["store", "gc", "--dry-run"],
            ]
            .concat();
            let output = run_raeva(home, home, &args);
            assert_status(&output, 1, &format!("{started} {args:?}"));
            let text = String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr);
            assert!(text.contains("index.sqlite is damaged"), "{text}");
            assert!(
                text.contains(&format!("started {started} seconds")),
                "{text}"
            );
        }
    }
}

#[test]
fn a_keep_beyond_a_century_is_refused() {
    let home = TempDir::new().unwrap();
    let output = run_raeva(
        home.path(),
        home.path(),
        &["store", "gc", "--keep", "4294967295"],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--keep"), "{stderr}");
}

/// Windows: no FIFO stands in a project there.
#[cfg(unix)]
#[test]
fn a_lock_that_is_a_fifo_keeps_its_last_recorded_use() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let root = synced(&repos, base.path(), home, true);
    let lock = root.join("raeva.lock");
    fs::remove_file(&lock).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&lock)
        .status()
        .unwrap();
    assert!(made.success());

    let mut child = crate::common::raeva_command(home, home)
        .args(["--json", "store", "gc", "--keep", "0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("store gc blocked reading a FIFO lock");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    assert_success(&output, "store gc --keep 0");
    let data = &envelope(&output)["data"];
    assert_eq!(data["removed"], json!([]), "{data}");
    assert_eq!(data["warnings"][0]["code"], "GC_LOCK_UNREADABLE", "{data}");
}

/// Windows: a file another program has open refuses the move there; the
/// test stands a directory in its way on both.
#[test]
fn a_run_whose_every_move_is_refused_says_what_it_kept() {
    let repos = Repositories::start();
    let base = TempDir::new().unwrap();
    let home = raeva_home(&repos);
    let home = home.path();
    let root = synced(&repos, base.path(), home, true);
    fs::remove_dir_all(&root).unwrap();
    let trash = home.join("store").join("gc-trash");
    let mut blobs = Vec::new();
    let mut dirs = vec![home.join("store").join("blobs")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(entry.path());
            } else {
                blobs.push(entry.file_name());
            }
        }
    }
    for name in &blobs {
        fs::create_dir_all(trash.join(name).join("in-the-way")).unwrap();
    }

    let text = gc_text(home, &["--keep", "0"]);
    assert!(!text.contains("nothing to remove"), "{text}");
    let kept = format!("Kept {} files that could not be moved", blobs.len());
    assert!(text.contains(&kept), "{text}");
}
