//! A lock written behind one mirror setup and checked by `sync --frozen`
//! behind another, as a CI home often is. Behind a `<mirrorOf>*</mirrorOf>`
//! mirror every request reaches one server, so the lock records the first
//! repository searched for each file and every repository a range listed.
//! The check passes where Maven builds the same thing and fails where the
//! bytes or the versions differ.

use std::fs;
use std::path::Path;

use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, envelope, publish, run_raeva, stderr, write_with_sha256,
};

/// Serves the files below `root`, each with its `.sha256` file.
fn serve(root: &Path) -> (StubServer, String) {
    let root = root.to_path_buf();
    let server = StubServer::start(move |request| {
        match fs::read(root.join(request.path.trim_start_matches('/'))) {
            Ok(bytes) => Response::new(200, bytes),
            Err(_) => Response::new(404, ""),
        }
    });
    let url = format!("http://{}/", server.addr());
    (server, url)
}

fn list(repository: &Path, group: &str, artifact: &str, versions: &[&str]) {
    let versions: String = (versions.iter())
        .map(|version| format!("<version>{version}</version>"))
        .collect();
    let body = format!(
        "<metadata><groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
         <versioning><versions>{versions}</versions></versioning></metadata>"
    );
    let path = repository.join(group.replace('.', "/")).join(artifact);
    write_with_sha256(&path.join("maven-metadata.xml"), body.as_bytes());
}

/// A user home whose settings.xml has one mirror of `mirror_of` at `url`,
/// with `config` as its config.toml.
fn home(mirror_of: &str, url: &str, config: &str) -> TempDir {
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>m</id><mirrorOf>{mirror_of}</mirrorOf>\
             <url>{url}</url></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    fs::write(home.path().join("config.toml"), config).unwrap();
    home
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The exit code of `sync --frozen` behind `ci` for a lock `sync` wrote
/// behind `locked`, each a mirror's `mirrorOf` and URL. A check that passes
/// passes offline after it too.
fn frozen_after(project: &Path, config: &str, locked: (&str, &str), ci: (&str, &str)) -> i32 {
    let lock_home = home(locked.0, locked.1, config);
    assert_success(&run_raeva(project, lock_home.path(), &["sync"]), "sync");
    let ci_home = home(ci.0, ci.1, config);
    let frozen = run_raeva(project, ci_home.path(), &["sync", "--frozen"]);
    let code = frozen.status.code().unwrap();
    if code == 0 {
        let offline = ["--offline", "sync", "--frozen"];
        let offline = run_raeva(project, ci_home.path(), &offline);
        assert_success(&offline, "offline sync --frozen after the frozen check");
        // An offline Maven reads what the export writes from this lock.
        let m2 = ci_home.path().join("exported");
        let export = run_raeva(
            project,
            ci_home.path(),
            &["--offline", "export-m2", "--m2-path", m2.to_str().unwrap()],
        );
        assert_success(&export, "export-m2");
    } else {
        assert_status(&frozen, 7, "sync --frozen");
    }
    code
}

/// How the servers the two homes reach differ.
#[derive(Clone, Copy, PartialEq)]
enum Manager {
    Same,
    /// A file has other bytes.
    OtherBytes,
    /// Only the lock home's server lists `x:lib` 1.7, which CI's servers
    /// hold unlisted, so Maven takes 1.5 there. A version listed only in
    /// CI is no drift: the lock caps a range at its version.
    HigherVersion,
}

/// An imported BOM declares repository `first`, which alone holds the
/// BOM's parent. Written with a Central-only mirror, the lock records the
/// parent from `first`; behind a `*` mirror to a manager that has
/// everything, Maven reads it there for the BOM's build.
/// With `reactor`, two modules import the BOM, and the second reuses the
/// first one's build of it.
fn bom_parent_from_its_own_repository(manager: Manager, reactor: bool) -> i32 {
    let repos = TempDir::new().unwrap();
    let (central, first, all) = (
        repos.path().join("central"),
        repos.path().join("first"),
        repos.path().join("all"),
    );
    let (_first, first_url) = serve(&first);
    let bom = format!(
        "<packaging>pom</packaging><parent><groupId>d</groupId>\
         <artifactId>bom-parent</artifactId><version>1.0</version><relativePath/></parent>\
         <repositories><repository><id>first</id><url>{first_url}</url></repository>\
         </repositories><dependencyManagement><dependencies><dependency><groupId>c</groupId>\
         <artifactId>common</artifactId><version>1.0</version></dependency></dependencies>\
         </dependencyManagement>"
    );
    publish(&central, "d:bom:1.0", &bom);
    publish(&central, "c:common:1.0", "");
    publish(&first, "d:bom-parent:1.0", "<packaging>pom</packaging>");
    fs::create_dir_all(&all).unwrap();
    copy_tree(&central, &all);
    copy_tree(&first, &all);
    if manager == Manager::OtherBytes {
        publish(
            &all,
            "d:bom-parent:1.0",
            "<packaging>pom</packaging><description>other</description>",
        );
    }
    let (_central, central_url) = serve(&central);
    let (_all, all_url) = serve(&all);
    let project = TempDir::new().unwrap();
    let module = |artifact: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version><dependencyManagement>\
             <dependencies><dependency><groupId>d</groupId><artifactId>bom</artifactId>\
             <version>1.0</version><type>pom</type><scope>import</scope></dependency>\
             </dependencies></dependencyManagement><dependencies><dependency>\
             <groupId>c</groupId><artifactId>common</artifactId></dependency></dependencies>\
             </project>"
        )
    };
    if reactor {
        fs::write(
            project.path().join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>a</module><module>b</module></modules></project>",
        )
        .unwrap();
        for artifact in ["a", "b"] {
            fs::create_dir_all(project.path().join(artifact)).unwrap();
            fs::write(
                project.path().join(artifact).join("pom.xml"),
                module(artifact),
            )
            .unwrap();
        }
    } else {
        fs::write(project.path().join("pom.xml"), module("app")).unwrap();
    }
    frozen_after(
        project.path(),
        "[security]\nallow_transitive_repositories = true\n",
        ("central", &central_url),
        ("*", &all_url),
    )
}

#[test]
fn a_bom_parent_from_the_boms_own_repository_passes_behind_a_star_mirror() {
    for reactor in [false, true] {
        assert_eq!(
            bom_parent_from_its_own_repository(Manager::Same, reactor),
            0,
            "reactor: {reactor}"
        );
    }
}

#[test]
fn a_bom_parent_with_other_bytes_behind_a_star_mirror_is_drift() {
    for reactor in [false, true] {
        assert_eq!(
            bom_parent_from_its_own_repository(Manager::OtherBytes, reactor),
            7,
            "reactor: {reactor}"
        );
    }
}

/// A `file:` repository in the project holds `x:lib` 1.0 and 1.5, which
/// `[1.0,2.0)` reads; `c:common` comes from Central. The lock home's mirror
/// of `mirror_of` reaches a manager that has everything; CI mirrors Central
/// to a server that has only `c:common`. Maven takes 1.5 from the file
/// repository either way, unless the manager lists a higher version.
fn file_repository_range(mirror_of: &str, manager: Manager) -> i32 {
    let repos = TempDir::new().unwrap();
    let (central, all) = (repos.path().join("central"), repos.path().join("all"));
    let project = TempDir::new().unwrap();
    let local = project.path().join("repo");
    for version in ["1.0", "1.5"] {
        publish(&local, &format!("x:lib:{version}"), "");
        publish(&all, &format!("x:lib:{version}"), "");
    }
    list(&local, "x", "lib", &["1.0", "1.5"]);
    list(&all, "x", "lib", &["1.0", "1.5"]);
    publish(&central, "c:common:1.0", "");
    match manager {
        Manager::Same => publish(&all, "c:common:1.0", ""),
        Manager::OtherBytes => publish(&all, "c:common:1.0", "<description>other</description>"),
        Manager::HigherVersion => {
            publish(&all, "c:common:1.0", "");
            publish(&all, "x:lib:1.7", "");
            publish(&central, "x:lib:1.7", "");
            list(&all, "x", "lib", &["1.0", "1.5", "1.7"]);
        }
    }
    let (_central, central_url) = serve(&central);
    let (_all, all_url) = serve(&all);
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>shared</id><url>file://${project.basedir}/repo</url></repository></repositories>\
         <dependencies><dependency><groupId>c</groupId><artifactId>common</artifactId>\
         <version>1.0</version></dependency><dependency><groupId>x</groupId>\
         <artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency></dependencies>\
         </project>",
    )
    .unwrap();
    frozen_after(
        project.path(),
        "",
        (mirror_of, &all_url),
        ("central", &central_url),
    )
}

#[test]
fn a_file_repository_range_locked_behind_a_star_mirror_passes_behind_a_central_one() {
    assert_eq!(file_repository_range("*", Manager::Same), 0);
}

#[test]
fn a_range_listed_by_central_only_where_the_lock_was_written_passes() {
    assert_eq!(file_repository_range("central", Manager::Same), 0);
}

/// A frozen check reads no listing: one that names a higher version
/// leaves the version the lock took, whose files are still served.
#[test]
fn a_listing_that_would_change_the_pick_holds_the_locked_version() {
    assert_eq!(file_repository_range("*", Manager::HigherVersion), 0);
    assert_eq!(file_repository_range("central", Manager::HigherVersion), 0);
}

#[test]
fn a_file_with_other_bytes_through_the_star_mirror_is_drift() {
    assert_eq!(file_repository_range("*", Manager::OtherBytes), 7);
}

/// `y:mid` from Central asks `x:lib` `[1.0,2.0)`, which loses to the
/// project's own `x:lib` 1.0 from its `file:` repository. Behind the star
/// mirror both repositories list the losing range's versions; behind the
/// Central one only the `file:` repository does, and Maven builds the same.
#[test]
fn a_range_that_lost_locked_behind_a_star_mirror_passes_behind_a_central_one() {
    let repos = TempDir::new().unwrap();
    let (central, all) = (repos.path().join("central"), repos.path().join("all"));
    let project = TempDir::new().unwrap();
    let local = project.path().join("repo");
    for repository in [&local, &all] {
        publish(repository, "x:lib:1.0", "");
        publish(repository, "x:lib:1.5", "");
        list(repository, "x", "lib", &["1.0", "1.5"]);
    }
    let mid = "<dependencies><dependency><groupId>x</groupId><artifactId>lib</artifactId>\
               <version>[1.0,2.0)</version></dependency></dependencies>";
    for repository in [&central, &all] {
        publish(repository, "c:common:1.0", "");
        publish(repository, "y:mid:1.0", mid);
    }
    let (_central, central_url) = serve(&central);
    let (_all, all_url) = serve(&all);
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>shared</id><url>file://${project.basedir}/repo</url></repository></repositories>\
         <dependencies><dependency><groupId>x</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency><dependency><groupId>y</groupId>\
         <artifactId>mid</artifactId><version>1.0</version></dependency></dependencies>\
         </project>",
    )
    .unwrap();
    let code = frozen_after(
        project.path(),
        "",
        ("*", &all_url),
        ("central", &central_url),
    );
    assert_eq!(code, 0);
}

/// The remote parent declares an empty repository `first`, which the
/// allowlist admits. Behind a `*` mirror the lock records `first` for each
/// file and for the range's list; CI mirrors Central alone, asks `first`
/// itself, and takes everything from Central.
fn remote_parent_repository_range(ci: Manager) -> i32 {
    let repos = TempDir::new().unwrap();
    let (first, locked, checked) = (
        repos.path().join("first"),
        repos.path().join("locked"),
        repos.path().join("checked"),
    );
    fs::create_dir_all(&first).unwrap();
    let (_first, first_url) = serve(&first);
    let higher = ci == Manager::HigherVersion;
    for repository in [&locked, &checked] {
        publish(
            repository,
            "p:parent:1.0",
            &format!(
                "<packaging>pom</packaging><repositories><repository><id>first</id>\
                 <url>{first_url}</url></repository></repositories>"
            ),
        );
        publish(repository, "c:common:1.0", "");
        publish(repository, "x:lib:1.0", "");
        publish(repository, "x:lib:1.5", "");
        list(repository, "x", "lib", &["1.0", "1.5"]);
        if higher {
            publish(repository, "x:lib:1.7", "");
        }
    }
    match ci {
        Manager::Same => {}
        Manager::OtherBytes => publish(&checked, "x:lib:1.5", "<description>other</description>"),
        Manager::HigherVersion => list(&locked, "x", "lib", &["1.0", "1.5", "1.7"]),
    }
    let (_locked, locked_url) = serve(&locked);
    let (_checked, checked_url) = serve(&checked);
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>p</groupId>\
         <artifactId>parent</artifactId><version>1.0</version><relativePath/></parent>\
         <groupId>app</groupId><artifactId>app</artifactId><version>1</version><dependencies>\
         <dependency><groupId>c</groupId><artifactId>common</artifactId><version>1.0</version>\
         </dependency><dependency><groupId>x</groupId><artifactId>lib</artifactId>\
         <version>[1.0,2.0)</version></dependency></dependencies></project>",
    )
    .unwrap();
    frozen_after(
        project.path(),
        &format!("[security]\ntransitive_repository_allowlist = [\"{first_url}\"]\n"),
        ("*", &locked_url),
        ("central", &checked_url),
    )
}

#[test]
fn a_range_through_a_remote_parents_repository_passes_without_the_star_mirror() {
    assert_eq!(remote_parent_repository_range(Manager::Same), 0);
}

#[test]
fn a_range_through_a_remote_parents_repository_with_other_bytes_is_drift() {
    assert_eq!(remote_parent_repository_range(Manager::OtherBytes), 7);
}

/// Where the lock was written a list named a higher version than CI's
/// does; CI still serves its files, and the check reads no list.
#[test]
fn a_range_through_a_remote_parents_repository_holds_a_version_ci_does_not_list() {
    assert_eq!(remote_parent_repository_range(Manager::HigherVersion), 0);
}

/// The lock took `x:lib` 1.5. CI's mirror also lists 1.7, which a fresh
/// resolution takes, and fails to serve 1.5's POM: that is the server's
/// failure, not a locked version no longer listed, so it is no drift.
#[test]
fn a_replay_the_server_fails_keeps_its_error() {
    let repos = TempDir::new().unwrap();
    let (locked, ci) = (repos.path().join("locked"), repos.path().join("ci"));
    for version in ["1.0", "1.5"] {
        publish(&locked, &format!("x:lib:{version}"), "");
    }
    list(&locked, "x", "lib", &["1.0", "1.5"]);
    copy_tree(&locked, &ci);
    publish(&ci, "x:lib:1.7", "");
    list(&ci, "x", "lib", &["1.0", "1.5", "1.7"]);
    let (_locked, locked_url) = serve(&locked);
    let ci_root = ci.clone();
    let ci_server = StubServer::start(move |request| {
        if request.path == "/x/lib/1.5/lib-1.5.pom" {
            return Response::new(503, "");
        }
        match fs::read(ci_root.join(request.path.trim_start_matches('/'))) {
            Ok(bytes) => Response::new(200, bytes),
            Err(_) => Response::new(404, ""),
        }
    });
    let ci_url = format!("http://{}/", ci_server.addr());
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>x</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    let config = "[network]\nretries = 0\n";
    let lock_home = home("central", &locked_url, config);
    assert_success(
        &run_raeva(project.path(), lock_home.path(), &["sync"]),
        "sync",
    );
    let ci_home = home("central", &ci_url, config);
    let frozen = run_raeva(project.path(), ci_home.path(), &["sync", "--frozen"]);
    assert_status(&frozen, 4, "frozen check behind a server that fails");
    assert!(stderr(&frozen).contains("503"), "{}", stderr(&frozen));
    let frozen = run_raeva(
        project.path(),
        ci_home.path(),
        &["--json", "sync", "--frozen"],
    );
    assert_status(
        &frozen,
        4,
        "frozen check behind a server that fails, in JSON",
    );
    assert_eq!(envelope(&frozen)["code"], "NETWORK");
}

/// The project's parent is a range. A frozen check in a fresh home reads
/// no list for it, and an offline export from that home, which reads the
/// modules' plugins, takes the version raeva.lock recorded too, without a
/// warning, as from the home that wrote the lock.
#[test]
fn an_offline_export_after_a_frozen_check_takes_the_locked_parent() {
    let repos = TempDir::new().unwrap();
    let repo = repos.path().join("repo");
    publish(&repo, "x:parent:1", "<packaging>pom</packaging>");
    list(&repo, "x", "parent", &["1"]);
    publish(&repo, "x:lib:1", "");
    let (_server, url) = serve(&repo);
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>x</groupId>\
         <artifactId>parent</artifactId><version>[1,2)</version></parent>\
         <groupId>app</groupId><artifactId>app</artifactId><version>1</version>\
         <dependencies><dependency><groupId>x</groupId><artifactId>lib</artifactId>\
         <version>1</version></dependency></dependencies></project>",
    )
    .unwrap();
    let config = "[network]\nretries = 0\n";
    let wrote = home("central", &url, config);
    assert_success(&run_raeva(project.path(), wrote.path(), &["sync"]), "sync");
    let fresh = home("central", &url, config);
    assert_success(
        &run_raeva(project.path(), fresh.path(), &["sync", "--frozen"]),
        "frozen check in a fresh home",
    );
    for (name, home) in [
        ("the home that wrote the lock", &wrote),
        ("the fresh home", &fresh),
    ] {
        let m2 = repos.path().join("m2");
        let _ = fs::remove_dir_all(&m2);
        let export = run_raeva(
            project.path(),
            home.path(),
            &["--offline", "export-m2", "--m2-path", m2.to_str().unwrap()],
        );
        assert_success(&export, name);
        assert!(
            !stderr(&export).contains("warning"),
            "{name}: {}",
            stderr(&export)
        );
        assert!(m2.join("x/lib/1/lib-1.jar").is_file(), "{name}");
    }
}

/// How the plugin or project repository `r` answers a home that reaches it
/// itself, not through a `*` mirror.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reached {
    Answers,
    /// Refuses connections, so each file comes from Central.
    Refuses,
    /// Answers 404 for every file.
    Lacks,
    /// Answers 404 for POMs only.
    LacksPoms,
    /// Answers 404 for jars only.
    LacksJars,
    /// Serves other bytes for `t:dep:1`'s jar than the mirror does.
    OtherBytes,
}

/// What reads the files the project takes through `r`: `t:dep:1` and the
/// parents `t:rich-parent:1` and `t:grand:1` below it.
#[derive(Clone, Copy, Debug)]
enum Read {
    /// The plugin `t:demo-maven-plugin:1`, from `r` as a plugin repository.
    Plugin,
    /// The dependency `t:lib:1`, from `r` as a project repository.
    Dependency,
    /// The plugin, and the modules `t:dep:1`.
    SharedFile,
    /// The plugin, and the modules `t:lib:1`, which shares its parents.
    SharedParent,
    /// The plugin's own tree takes `t:dep:2` over the `t:dep:1` of its
    /// dependency `t:mid:1`, reading only the POM of `t:dep:1`, whose file
    /// and POM the modules pin.
    LosingVersion,
    /// [`Read::SharedParent`], with the modules' `t:lib:1` from a project
    /// repository `m` apart from the plugin repository, which answers as
    /// `r` does.
    SharedParentApart,
    /// The plugin, whose POM takes `t:dep` by the range `[1,2)`, which the
    /// repositories' lists of its versions resolve to 1.
    PluginRange,
}

/// The POMs of `t:demo-maven-plugin:1` and `t:lib:1`, each with the parent
/// `t:rich-parent:1` and the dependency `t:dep:1`, and of those parents.
/// With `losing`, the plugin depends on `t:dep:2` and `t:mid:1` instead,
/// and `t:mid:1` on `t:dep:1`; with `ranged`, on `t:dep:[1,2)`.
fn parented_pom(path: &str, losing: bool, ranged: bool) -> Option<String> {
    let parent = |artifact: &str| {
        format!(
            "<parent><groupId>t</groupId><artifactId>{artifact}</artifactId>\
             <version>1</version></parent>"
        )
    };
    let project =
        |body: String| format!("<project><modelVersion>4.0.0</modelVersion>{body}</project>");
    let dependency = |artifact: &str, version: &str| {
        format!(
            "<dependency><groupId>t</groupId><artifactId>{artifact}</artifactId>\
             <version>{version}</version></dependency>"
        )
    };
    Some(match path {
        "/t/demo-maven-plugin/1/demo-maven-plugin-1.pom" if losing => project(format!(
            "<groupId>t</groupId><artifactId>demo-maven-plugin</artifactId><version>1</version>\
             <packaging>maven-plugin</packaging><dependencies>{}{}</dependencies>",
            dependency("dep", "2"),
            dependency("mid", "1")
        )),
        "/t/mid/1/mid-1.pom" => project(format!(
            "<groupId>t</groupId><artifactId>mid</artifactId><version>1</version>\
             <dependencies>{}</dependencies>",
            dependency("dep", "1")
        )),
        "/t/demo-maven-plugin/1/demo-maven-plugin-1.pom" | "/t/lib/1/lib-1.pom" => {
            let artifact = path.split('/').nth(2)?;
            let packaging = if artifact == "lib" {
                "jar"
            } else {
                "maven-plugin"
            };
            let version = if ranged && artifact != "lib" {
                "[1,2)"
            } else {
                "1"
            };
            project(format!(
                "{}<artifactId>{artifact}</artifactId><packaging>{packaging}</packaging>\
                 <dependencies>{}</dependencies>",
                parent("rich-parent"),
                dependency("dep", version)
            ))
        }
        "/t/rich-parent/1/rich-parent-1.pom" => project(format!(
            "{}<artifactId>rich-parent</artifactId><packaging>pom</packaging>",
            parent("grand")
        )),
        "/t/grand/1/grand-1.pom" => project(
            "<groupId>t</groupId><artifactId>grand</artifactId><version>1</version>\
             <packaging>pom</packaging>"
                .to_string(),
        ),
        _ => return None,
    })
}

/// A repository with [`parented_pom`]'s POMs and, for every other file, what
/// the plugin tests' stub serves, `t:dep`'s jar as `dep_jar`.
fn parented_answer(
    request: &rv_test_support::http::Request,
    (losing, ranged): (bool, bool),
    dep_jar: &'static [u8],
) -> Response {
    use crate::plugin_lock::{JAR, serve};
    let path = request.path.trim_end_matches(".sha256");
    if let Some((group, artifact)) = (path.strip_suffix("/maven-metadata.xml"))
        .and_then(|dir| dir.trim_start_matches('/').rsplit_once('/'))
    {
        let body = format!(
            "<metadata><groupId>{}</groupId><artifactId>{artifact}</artifactId><versioning>\
             <release>1</release><versions><version>1</version></versions></versioning>\
             </metadata>",
            group.replace('/', ".")
        );
        return match request.path.ends_with(".sha256") {
            true => Response::new(200, crate::common::sha256_hex(body.as_bytes())),
            false => Response::new(200, body),
        };
    }
    match parented_pom(path, losing, ranged) {
        Some(body) if request.path.ends_with(".sha256") => {
            Response::new(200, crate::common::sha256_hex(body.as_bytes()))
        }
        Some(body) => Response::new(200, body),
        None => serve(
            request,
            None,
            move |artifact| (if artifact == "dep" { dep_jar } else { JAR }, true),
            |_| false,
        ),
    }
}

/// The URL of the row of `artifact` in group `t` in `lock`.
fn recorded(lock: &str, artifact: &str) -> String {
    let at = lock
        .find(&format!("group = \"t\"\nartifact = \"{artifact}\"\n"))
        .unwrap_or_else(|| panic!("no row of t:{artifact}:\n{lock}"));
    let line = lock[..at].rfind("repo_url = \"").unwrap();
    let url = &lock[line + "repo_url = \"".len()..];
    url[..url.find('"').unwrap()].to_string()
}

/// A project that takes `read`'s files through `r` at `r_url`, its lock
/// written behind a `*` mirror and, in a copy, behind a Central-only one,
/// each checked by `sync --frozen` behind the other. Returns both locks and
/// both exit codes, the `*` home's lock first.
fn two_homes(read: Read, reached: Reached) -> [(String, i32); 2] {
    let losing = (
        matches!(read, Read::LosingVersion),
        matches!(read, Read::PluginRange),
    );
    let mirror =
        StubServer::start(move |request| parented_answer(request, losing, crate::plugin_lock::JAR));
    let repository = || {
        StubServer::start(move |request| {
            let path = request.path.trim_end_matches(".sha256");
            match reached {
                Reached::Lacks => Response::new(404, ""),
                Reached::LacksPoms if path.ends_with(".pom") => Response::new(404, ""),
                Reached::LacksJars if path.ends_with(".jar") => Response::new(404, ""),
                Reached::OtherBytes => {
                    parented_answer(request, losing, crate::plugin_lock::OTHER_JAR)
                }
                _ => parented_answer(request, losing, crate::plugin_lock::JAR),
            }
        })
    };
    // Port 1 takes root to listen on, so no stub of a test running beside
    // this one answers there.
    let url = |server: &StubServer, name: &str| match reached {
        Reached::Refuses => format!("http://127.0.0.1:1/{name}/"),
        _ => format!("http://{}/", server.addr()),
    };
    let (r, m) = (repository(), repository());
    let r_url = url(&r, "r");
    let m_url = match read {
        Read::SharedParentApart => url(&m, "m"),
        _ => r_url.clone(),
    };
    let mirror_url = format!("http://{}/", mirror.addr());
    let plugin = format!(
        "<pluginRepositories><pluginRepository><id>r</id><url>{r_url}</url>\
         </pluginRepository></pluginRepositories><build><plugins><plugin><groupId>t</groupId>\
         <artifactId>demo-maven-plugin</artifactId><version>1</version><executions>\
         <execution><phase>validate</phase><goals><goal>run</goal></goals></execution>\
         </executions></plugin></plugins></build>"
    );
    let dependency = |artifact: &str| {
        let id = if m_url == r_url { "r" } else { "m" };
        format!(
            "<repositories><repository><id>{id}</id><url>{m_url}</url></repository>\
             </repositories><dependencies><dependency><groupId>t</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version></dependency>\
             </dependencies>"
        )
    };
    let body = match read {
        Read::Plugin | Read::PluginRange => format!("<packaging>pom</packaging>{plugin}"),
        Read::Dependency => dependency("lib"),
        Read::SharedFile | Read::LosingVersion => {
            format!("<packaging>pom</packaging>{}{plugin}", dependency("dep"))
        }
        Read::SharedParent | Read::SharedParentApart => {
            format!("<packaging>pom</packaging>{}{plugin}", dependency("lib"))
        }
    };
    let config = match read {
        Read::Dependency => "",
        _ => "[plugins]\nlock = true\n",
    };
    let homes = [("*", "central"), ("central", "*")];
    homes.map(|(locked, ci)| {
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId>\
                 <artifactId>app</artifactId><version>1</version>{body}</project>"
            ),
        )
        .unwrap();
        fs::write(project.path().join("raeva.toml"), config).unwrap();
        let code = frozen_after(project.path(), "", (locked, &mirror_url), (ci, &mirror_url));
        let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
        (lock.replace(&r_url, "<r>/").replace(&m_url, "<r>/"), code)
    })
}

/// Two homes that differ only in their mirror and in whether `r` answers
/// them pass each other's locks where the pins hold, though the locks
/// record other repositories: behind a `*` mirror each file is `r`'s, the
/// first repository searched, and behind a Central-only one Central's
/// where `r` did not serve it. Other bytes still fail both ways.
fn each_reach(read: Read) {
    each_of(
        read,
        &[
            Reached::Answers,
            Reached::Refuses,
            Reached::Lacks,
            Reached::LacksPoms,
            Reached::LacksJars,
            Reached::OtherBytes,
        ],
    );
}

/// [`each_reach`] for the ways `reached` that `r` answers.
fn each_of(read: Read, reached: &[Reached]) {
    let central = |url: &str| {
        [
            "https://repo1.maven.org/maven2/",
            "https://repo.maven.apache.org/maven2/",
        ]
        .contains(&url)
    };
    for &reached in reached {
        let [(star, from_star), (only, from_only)] = two_homes(read, reached);
        let cell = format!("{read:?} {reached:?}");
        let expected = match reached {
            Reached::OtherBytes => 7,
            _ => 0,
        };
        assert_eq!(
            from_star, expected,
            "{cell}: the * lock behind Central only"
        );
        assert_eq!(
            from_only, expected,
            "{cell}: the Central-only lock behind *"
        );
        assert_eq!(recorded(&star, "dep"), "<r>/", "{cell}");
        let dep = recorded(&only, "dep");
        // A jar is asked of `r` before Central, wherever its POM came from.
        match reached {
            Reached::Answers | Reached::OtherBytes | Reached::LacksPoms => {
                assert_eq!(dep, "<r>/", "{cell}")
            }
            Reached::Refuses | Reached::Lacks | Reached::LacksJars => {
                assert!(central(&dep), "{cell}: {dep}")
            }
        }
        assert_eq!(star == only, reached == Reached::Answers, "{cell}");
    }
}

#[test]
fn a_plugin_file_passes_between_two_mirror_setups() {
    each_reach(Read::Plugin);
}

#[test]
fn a_dependency_passes_between_two_mirror_setups() {
    each_reach(Read::Dependency);
}

#[test]
fn a_file_the_modules_and_a_plugin_read_passes_between_two_mirror_setups() {
    each_reach(Read::SharedFile);
}

#[test]
fn a_parent_the_modules_and_a_plugin_read_passes_between_two_mirror_setups() {
    each_reach(Read::SharedParent);
}

#[test]
fn a_pom_a_plugin_reads_of_a_file_the_modules_pin_passes_between_two_mirror_setups() {
    each_reach(Read::LosingVersion);
}

#[test]
fn a_parent_from_two_repositories_passes_between_two_mirror_setups() {
    each_of(
        Read::SharedParentApart,
        // A sync behind Central only refuses the jars' 404: the plugins
        // read the POM from `r`, the modules from `m`. Where they lack only
        // the POMs, the plugins take the jar from `r` and the modules from
        // `m`, each its POM from Central, which raeva.lock cannot record
        // for each build.
        &[
            Reached::Answers,
            Reached::Refuses,
            Reached::Lacks,
            Reached::OtherBytes,
        ],
    );
}

/// A range in a plugin's dependencies passes between two mirror setups,
/// also where `r` listed no version in one home: the lock records the list
/// under Central there, the export lists the version under the recorded
/// repository for every set, and the check reads no list. Not where `r`
/// lists the version and lacks its jar: Maven asks the jar of the
/// repository that listed it alone, and fails.
#[test]
fn a_plugin_range_passes_between_two_mirror_setups_where_another_repository_listed_it() {
    each_of(
        Read::PluginRange,
        &[Reached::Answers, Reached::LacksPoms, Reached::OtherBytes],
    );
    for reached in [Reached::Refuses, Reached::Lacks] {
        let [(_, from_star), (_, from_only)] = two_homes(Read::PluginRange, reached);
        assert_eq!((from_star, from_only), (0, 0), "{reached:?}");
    }
}
