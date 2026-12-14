//! Projects whose effective model Maven 3.9.16 and 3.10.2 build otherwise
//! than raeva once did: each test locks one from a file repository inside
//! the project and checks the versions Maven takes.

use std::fs;

use crate::common::assert_success;
use crate::offline_project::Project;

/// The project's `repository/`, by absolute path, which a remote parent's
/// lookup can use offline.
fn repositories(project: &Project) -> String {
    format!(
        "<repositories><repository><id>project-local</id>\
         <url>file://{}/repository/</url></repository></repositories>",
        project.root().display()
    )
}

fn dependency(artifact: &str, extra: &str) -> String {
    format!(
        "<dependency><groupId>org.test</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"
    )
}

fn managed(entries: &[String]) -> String {
    format!(
        "<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>",
        entries.concat()
    )
}

/// Each module's `packages` rows of the lock, `path: row`.
fn packages(project: &Project) -> Vec<String> {
    let text = fs::read_to_string(project.root().join("raeva.lock")).expect("raeva.lock");
    let lock: toml::Value = toml::from_str(&text).expect("raeva.lock parses");
    let mut rows = Vec::new();
    for platform in lock["platforms"].as_array().expect("platforms") {
        for module in platform["modules"].as_array().expect("modules") {
            let path = module["path"].as_str().expect("path");
            let packages = module["packages"].as_str().unwrap_or_default();
            rows.extend(
                (packages.lines()).map(|row| format!("{path}: {}", row.replace('\t', " "))),
            );
        }
    }
    rows
}

/// A parent that manages `lib` twice hands the child its first entry, as
/// Maven's model merger keeps the first of the parent's when the child
/// manages anything, an imported BOM included.
#[test]
fn a_parent_managing_an_artifact_twice_hands_down_the_first() {
    let project = Project::with(&[]);
    for version in ["1", "2"] {
        project.publish(&format!("org.test:lib:{version}"), "");
    }
    project.publish("org.test:other:1", "");
    let lib = |version: &str| dependency("lib", &format!("<version>{version}</version>"));
    project.publish(
        "org.test:par:1",
        &format!(
            "<packaging>pom</packaging>{}",
            managed(&[lib("1"), lib("2")])
        ),
    );
    project.publish(
        "org.test:bom:1",
        &format!(
            "<packaging>pom</packaging>{}",
            managed(&[dependency("other", "<version>1</version>")])
        ),
    );
    let import = dependency(
        "bom",
        "<version>1</version><type>pom</type><scope>import</scope>",
    );
    for own in [dependency("other", "<version>1</version>"), import] {
        let pom = format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>par</artifactId><version>1</version><relativePath/></parent>\
             <artifactId>app</artifactId>{}{}<dependencies>{}</dependencies></project>",
            repositories(&project),
            managed(&[own]),
            dependency("lib", ""),
        );
        fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
        assert_success(&project.raeva(&["sync", "--offline"]), "sync");
        assert_eq!(packages(&project), ["pom.xml: org.test:lib:1 jar compile"]);
    }
}

/// Maven refuses a project whose parent is not written with `pom`
/// packaging, and reads a dependency whose parent is so as an invalid POM
/// that brings none of its dependencies.
#[test]
fn a_parent_not_packaged_as_pom_fails_the_project_and_empties_a_dependency() {
    let project = Project::with(&[]);
    project.publish("org.test:shared:1", "");
    project.publish("org.test:x:1", "");
    let shared = "<parent><groupId>org.test</groupId><artifactId>shared</artifactId>\
                  <version>1</version><relativePath/></parent>";
    project.publish(
        "org.test:a:1",
        &format!(
            "{shared}<dependencies>{}</dependencies>",
            dependency("x", "<version>1</version>")
        ),
    );
    let write = |head: &str, artifact: &str| {
        let pom = format!(
            "<project><modelVersion>4.0.0</modelVersion>{head}<groupId>org.test</groupId>\
             <artifactId>app</artifactId><version>1</version>{}<dependencies>{}</dependencies>\
             </project>",
            repositories(&project),
            dependency(artifact, "<version>1</version>"),
        );
        fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
    };
    write(shared, "lib");
    let output = project.raeva(&["sync", "--offline"]);
    assert!(!output.status.success(), "a jar-packaged parent is refused");
    assert!(
        crate::common::stderr(&output).contains(
            "Invalid packaging for parent POM org.test:shared:1, must be \"pom\" but is \"jar\""
        ),
        "{}",
        crate::common::stderr(&output)
    );
    write("", "a");
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    assert_eq!(packages(&project), ["pom.xml: org.test:a:1 jar compile"]);
}

/// Maven 3.10.2 reads `-P ?extras` as `extras`, as Maven 4 marks an
/// optional profile; Maven 3.9 takes `?extras` for an id no POM has and
/// warns about it.
#[test]
fn a_question_mark_before_a_profile_id_selects_it_from_maven_310_2() {
    let project = Project::with(&[]);
    project.publish("org.test:extra:1", "");
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version>{}<profiles><profile><id>extras</id>\
         <dependencies>{}</dependencies></profile></profiles></project>",
        repositories(&project),
        dependency("extra", "<version>1</version>"),
    );
    fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
    for (line, expected, warned) in [
        (
            "3.10",
            &["pom.xml: org.test:extra:1 jar compile"][..],
            false,
        ),
        ("3.9", &[], true),
    ] {
        let toml = format!("[lock]\nmaven = \"{line}\"\n");
        fs::write(project.root().join("raeva.toml"), toml).expect("write raeva.toml");
        let output = project.raeva(&["sync", "--offline", "-P", "?extras"]);
        assert_success(&output, line);
        assert_eq!(packages(&project), expected, "{line}");
        let err = crate::common::stderr(&output);
        assert_eq!(
            err.contains("PROFILE_NOT_FOUND: requested profile '?extras'"),
            warned,
            "{err}"
        );
    }
}

/// A child's `${project.groupId}:common:2` and a parent's `org.test:common`
/// are two dependencies until interpolation makes them one key: Maven
/// manages only the parent's, the later, and resolves each with its
/// exclusions, so `common:2` keeps its compile scope and loses `extra`.
#[test]
fn a_dependency_written_two_ways_takes_management_once() {
    let project = Project::with(&[]);
    project.publish("org.test:extra:1", "");
    project.publish("org.test:common:1", "");
    project.publish(
        "org.test:common:2",
        &format!(
            "<dependencies>{}</dependencies>",
            dependency("extra", "<version>1</version>")
        ),
    );
    let excluding = "<scope>runtime</scope><exclusions><exclusion><groupId>org.test</groupId>\
                     <artifactId>extra</artifactId></exclusion></exclusions>";
    project.publish(
        "org.test:par:1",
        &format!(
            "<packaging>pom</packaging>{}<dependencies>{}</dependencies>",
            managed(&[dependency(
                "common",
                &format!("<version>1</version>{excluding}")
            )]),
            dependency("common", ""),
        ),
    );
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
         <artifactId>par</artifactId><version>1</version><relativePath/></parent>\
         <artifactId>app</artifactId>{}<dependencies><dependency>\
         <groupId>${{project.groupId}}</groupId><artifactId>common</artifactId>\
         <version>2</version></dependency></dependencies></project>",
        repositories(&project),
    );
    fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    assert_eq!(
        packages(&project),
        ["pom.xml: org.test:common:2 jar compile"]
    );
}

/// A missing handler jar points at the launcher's extension declaration.
#[test]
fn a_missing_core_extension_names_its_declaration() {
    let project = Project::with(&[]);
    project.publish("org.test:x:1", "");
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version>{}<dependencies>{}</dependencies>\
         </project>",
        repositories(&project),
        dependency("x", "<version>1</version><type>custom</type>"),
    );
    fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
    fs::create_dir_all(project.root().join(".mvn")).expect("create .mvn");
    fs::write(
        project.root().join(".mvn/extensions.xml"),
        "<extensions><extension><groupId>org.test</groupId><artifactId>myext</artifactId>\
         <version>2</version></extension></extensions>",
    )
    .expect("write extensions.xml");
    let central = url::Url::from_directory_path(project.root().join("repository")).unwrap();
    let toml = format!("[[repositories]]\nid = \"central\"\nurl = \"{central}\"\n");
    fs::write(project.root().join("raeva.toml"), toml).expect("write raeva.toml");
    let output = project.raeva(&["sync", "--offline"]);
    assert!(!output.status.success());
    let err = crate::common::stderr(&output);
    assert!(err.contains("org.test:myext:2"), "{err}");
    assert!(err.contains(".mvn/extensions.xml"), "{err}");
    assert!(!err.contains("x-1.custom"), "{err}");
}

/// Maven reads the parent `base:1` from the repository and takes the
/// `<module>` path `${service.dir}` from its properties; raeva finds the
/// modules from the checkout alone, so it refuses the entry, naming it and
/// its POM, instead of reporting a module that does not exist.
#[test]
fn a_module_entry_reading_a_property_of_a_parent_outside_the_checkout_is_refused() {
    let project = Project::with(&[]);
    project.publish(
        "org.test:base:1",
        "<packaging>pom</packaging><properties><service.dir>services/api</service.dir>\
         </properties>",
    );
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
         <artifactId>base</artifactId><version>1</version><relativePath/></parent>\
         <artifactId>reactor</artifactId><packaging>pom</packaging>{}<modules>\
         <module>${{service.dir}}</module></modules></project>",
        repositories(&project),
    );
    fs::write(project.root().join("pom.xml"), pom).expect("write pom.xml");
    let api = project.root().join("services/api");
    fs::create_dir_all(&api).expect("create services/api");
    fs::write(
        api.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>api</artifactId><version>1</version></project>",
    )
    .expect("write services/api/pom.xml");
    let output = project.raeva(&["sync", "--offline"]);
    assert!(!output.status.success());
    let err = crate::common::stderr(&output);
    assert!(
        err.contains("module `${service.dir}` declared by pom.xml reads a property"),
        "{err}"
    );
    assert!(!err.contains("does not exist"), "{err}");
}

/// A settings.xml profile activated by `${basedir}/marker`, which only the
/// module `app` has: Maven 3.9.16 and 3.10.2 build `app` with the profile's
/// `lib.version` 2. raeva activates settings.xml profiles once, from the
/// reactor root, so it refuses the module, naming the profile and its
/// `<activation><file>`; `-P sp` selects it for the whole build, as Maven does.
#[test]
fn a_settings_profile_activated_apart_in_a_module_is_refused() {
    let project = Project::with(&[]);
    project.publish("org.test:lib:1", "");
    project.publish("org.test:lib:2", "");
    let root = project.root();
    fs::write(
        root.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>agg</artifactId><version>1</version><packaging>pom</packaging>\
         <modules><module>app</module></modules></project>",
    )
    .expect("write pom.xml");
    fs::create_dir_all(root.join("app")).expect("create app");
    fs::write(root.join("app/marker"), "").expect("write marker");
    let app = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version>{}<properties>\
         <lib.version>1</lib.version></properties><dependencies>{}</dependencies></project>",
        repositories(&project),
        dependency("lib", "<version>${lib.version}</version>"),
    );
    fs::write(root.join("app/pom.xml"), app).expect("write app/pom.xml");
    fs::write(
        root.join("settings.xml"),
        "<settings><profiles><profile><id>sp</id><activation><file>\
         <exists>${basedir}/marker</exists></file></activation><properties>\
         <lib.version>2</lib.version></properties></profile></profiles></settings>",
    )
    .expect("write settings.xml");
    let settings = root.join("settings.xml").display().to_string();
    let output = project.raeva(&["sync", "--offline", "-s", &settings]);
    assert!(!output.status.success());
    let err = crate::common::stderr(&output);
    assert!(err.replace('\\', "/").contains("app/pom.xml"), "{err}");
    assert!(
        err.contains("<activation><file> of the settings.xml"),
        "{err}"
    );
    assert!(err.contains("profile 'sp'"), "{err}");
    let selected = project.raeva(&["sync", "--offline", "-s", &settings, "-P", "sp"]);
    assert_success(&selected, "sync -P sp");
    assert_eq!(
        packages(&project),
        ["app/pom.xml: org.test:lib:2 jar compile"]
    );
}

/// `published-child` reads `base:1` from the repository and
/// `workspace-child`, built after it, names a local copy: Maven 3.9.16 and
/// 3.10.2 give both the repository's `lib.version` 1, since Maven keeps a
/// parent by its coordinates. raeva refuses the layout, naming both modules
/// and the file, instead of locking `lib:2` for `workspace-child`.
#[test]
fn a_parent_read_from_the_repository_first_refuses_its_local_copy() {
    let project = Project::with(&[]);
    project.publish("org.test:lib:1", "");
    project.publish("org.test:lib:2", "");
    project.publish(
        "org.test:base:1",
        "<packaging>pom</packaging><properties><lib.version>1</lib.version></properties>",
    );
    let root = project.root();
    let write = |path: &str, text: &str| {
        let file = root.join(path);
        fs::create_dir_all(file.parent().expect("a directory")).expect("create directory");
        fs::write(file, text).expect("write POM");
    };
    write(
        "pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>agg</artifactId><version>1</version><packaging>pom</packaging><modules>\
         <module>published-child</module><module>workspace-child</module></modules></project>",
    );
    write(
        "local-base/pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>base</artifactId><version>1</version><packaging>pom</packaging>\
         <properties><lib.version>2</lib.version></properties></project>",
    );
    for (name, relative) in [
        ("published-child", ""),
        ("workspace-child", "../local-base/pom.xml"),
    ] {
        let pom = format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>base</artifactId><version>1</version><relativePath>{relative}\
             </relativePath></parent><artifactId>{name}</artifactId>{}<dependencies>{}\
             </dependencies></project>",
            repositories(&project),
            dependency("lib", "<version>${lib.version}</version>"),
        );
        write(&format!("{name}/pom.xml"), &pom);
    }
    let output = project.raeva(&["sync", "--offline"]);
    assert!(!output.status.success());
    let err = crate::common::stderr(&output);
    assert!(
        err.contains(
            "the parent org.test:base:1 that workspace-child/pom.xml reads from \
             local-base/pom.xml is one Maven reads from a repository for published-child/pom.xml"
        ),
        "{err}"
    );
}
