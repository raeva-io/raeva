//! How the Maven line changes the models raeva builds.

use super::*;
use crate::{ModelEnvironment, PropertySource};
use rv_maven_types::MavenMode;

fn context(
    mode: MavenMode,
    source: PropertySource,
    properties: &[(&str, &str)],
) -> ActivationContext {
    let environment = ModelEnvironment::builder()
        .env("RAEVA_MODE_TEST", Some("env"))
        .build()
        .with_maven_mode(mode);
    let mut ctx = ActivationContext::new(environment);
    let properties = properties
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()));
    ctx.set_external_properties(properties.collect(), source);
    ctx
}

const VERSIONS: [&str; 6] = [
    "${foo}",
    "${revision}",
    "${env.RAEVA_MODE_TEST}",
    "${RAEVA_MODE_TEST}",
    "${packaging}",
    "${maven.repo.central}",
];

fn versions(project: &Project) -> Vec<String> {
    (project.dependencies.iter())
        .map(|dep| dep.version.clone().unwrap_or_default())
        .collect()
}

/// Maven 3.10 interpolates a model it reads from a repository with only
/// the JVM's, Maven's and the CI-friendly properties, and no environment
/// variable, unless `maven.model.dependencyInterpolation.full` is `true`.
#[test]
fn maven_310_interpolates_repository_models_with_safe_properties_only() {
    let deps: String = (VERSIONS.iter().enumerate())
        .map(|(i, version)| {
            dep(
                "g",
                &format!("d{i}"),
                &format!("<version>{version}</version>"),
            )
        })
        .collect();
    let pom = || project_pom("lib", &format!("<dependencies>{deps}</dependencies>"));
    let user = [("foo", "bar"), ("revision", "7")];
    let full = [
        ("foo", "bar"),
        ("revision", "7"),
        ("maven.model.dependencyInterpolation.full", "TRUE"),
    ];
    let built = |mode, source, properties: &[(&str, &str)]| {
        versions(
            &build(
                pom(),
                MemorySource::new(),
                &context(mode, source, properties),
            )
            .unwrap(),
        )
    };
    let all = ["bar", "7", "env", "env", "jar", "${maven.repo.central}"];
    let central = "https://repo.maven.apache.org/maven2";
    for source in [PropertySource::System, PropertySource::User] {
        assert_eq!(built(MavenMode::Maven39, source, &user), all, "{source:?}");
    }
    assert_eq!(
        built(MavenMode::Maven310, PropertySource::System, &user),
        // `${packaging}` still reads the model's own field.
        [
            "${foo}",
            "7",
            "${env.RAEVA_MODE_TEST}",
            "${RAEVA_MODE_TEST}",
            "jar",
            central
        ]
    );
    assert_eq!(
        built(MavenMode::Maven310, PropertySource::System, &full),
        ["bar", "7", "env", "env", "jar", central]
    );
    assert_eq!(
        built(MavenMode::Maven310, PropertySource::User, &user),
        ["bar", "7", "env", "env", "jar", central]
    );
}

/// A BOM a project imports is a repository model too: the project's user
/// properties no longer reach it, and its own properties win again.
#[test]
fn maven_310_imports_a_bom_without_the_projects_user_properties() {
    let bom = project_pom(
        "bom",
        &format!(
            "<properties><foo>own</foo></properties><dependencyManagement><dependencies>{}{}\
             </dependencies></dependencyManagement>",
            dep("g", "a", "<version>${foo}</version>"),
            dep("g", "b", "<version>${bar}</version>"),
        ),
    );
    let app = project_pom(
        "app",
        &format!(
            "<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>",
            import("bom", "1")
        ),
    );
    let managed = |mode| {
        let ctx = context(
            mode,
            PropertySource::User,
            &[("foo", "user"), ("bar", "user")],
        );
        let source = MemorySource::new().with_import("g", "bom", "1", bom.clone());
        let project = build_with(app.clone(), &source, ModelPolicy::PROJECT, &ctx).unwrap();
        summary(&project.dependency_management.dependencies)
    };
    assert_eq!(managed(MavenMode::Maven39), ["a:user", "b:user"]);
    assert_eq!(managed(MavenMode::Maven310), ["a:own", "b:${bar}"]);
}

/// Maven 3.10 activates the profiles of a model it reads from a repository
/// without its `<file>` profiles and with the POM's own properties below the
/// system properties, which hold every `-D` but not the `packaging` Maven
/// adds.
#[test]
fn maven_310_activates_repository_model_profiles_apart() {
    let profile = |id: &str, activation: &str| {
        format!(
            "<profile><id>{id}</id><activation>{activation}</activation><dependencies>{}\
             </dependencies></profile>",
            dep("g", id, "<version>1</version>")
        )
    };
    let property = |name: &str, value: &str| {
        format!("<property><name>{name}</name><value>{value}</value></property>")
    };
    let existing = env!("CARGO_MANIFEST_DIR");
    let profiles = [
        profile("file", &format!("<file><exists>{existing}</exists></file>")),
        profile("own", &property("own", "yes")),
        profile("user", &property("user", "yes")),
        profile("packaging", &property("packaging", "jar")),
        profile("java", &property("java.version", "own")),
        profile("jdk", &property("jdk.version", "own")),
        profile("os", &property("os.detected.name", "own")),
        profile("home", &property("os.name", "own")),
    ]
    .concat();
    let pom_of = |profiles: &str| {
        project_pom(
            "lib",
            &format!(
                "<properties><own>yes</own><java.version>own</java.version>\
                 <jdk.version>own</jdk.version><os.detected.name>own</os.detected.name>\
                 <os.name>own</os.name></properties><profiles>{profiles}</profiles>"
            ),
        )
    };
    // No measured JVM sets `jdk.version`, so Maven 3.9, which does not
    // read the POM's own, finds it unset.
    let pom = pom_of(&profiles);
    let active = |mode, source| {
        let mut ctx = context(mode, source, &[("user", "yes")]);
        // From 3.10.1 a dependency's own properties decide none.
        if mode == MavenMode::Maven310 {
            let release = crate::MavenRelease::of_version("3.10.0").unwrap();
            ctx.environment = ctx.environment.with_maven_release(release);
        }
        let pom = pom.clone();
        let project = build(pom, MemorySource::new(), &ctx).unwrap();
        (project.dependencies.iter())
            .map(|dep| dep.artifact_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        active(MavenMode::Maven39, PropertySource::System),
        ["file", "user", "packaging"]
    );
    assert_eq!(
        active(MavenMode::Maven39, PropertySource::Import),
        ["file", "user", "packaging"]
    );
    // Of the POM's own properties, only those the JVM sets lose to the
    // system ones.
    for source in [PropertySource::System, PropertySource::Import] {
        assert_eq!(
            active(MavenMode::Maven310, source),
            ["own", "user", "jdk", "os"]
        );
    }
    assert_eq!(
        active(MavenMode::Maven310, PropertySource::User),
        ["file", "user", "packaging"]
    );
}

/// Before Maven 3.9.7 only a `<file>` condition is interpolated, and before
/// 3.9.5 it does not read `${project.basedir}`; measured with Maven 3.9.1
/// to 3.9.8 on `test-fixtures/maven-parity/activation-interpolation`, run
/// with `-Dx=val`.
#[test]
fn a_project_interpolates_its_conditions_as_its_release_does() {
    let base = tempfile::tempdir().unwrap();
    std::fs::write(base.path().join("marker.txt"), b"").unwrap();
    let profile = |id: &str, activation: &str| {
        format!(
            "<profile><id>{id}</id><activation>{activation}</activation><dependencies>{}\
             </dependencies></profile>",
            dep("g", id, "<version>1</version>")
        )
    };
    let profiles = [
        profile(
            "own-value",
            "<property><name>x</name><value>${own}</value></property>",
        ),
        profile(
            "basedir-file",
            "<file><exists>${basedir}/marker.txt</exists></file>",
        ),
        profile(
            "project-basedir-file",
            "<file><exists>${project.basedir}/marker.txt</exists></file>",
        ),
    ]
    .concat();
    let pom = project_pom(
        "child",
        &format!("<properties><own>val</own></properties><profiles>{profiles}</profiles>"),
    );
    let active = |version: &str| {
        let release = crate::MavenRelease::of_version(version).unwrap();
        let mut ctx = context(release.mode(), PropertySource::User, &[("x", "val")]);
        ctx.environment = ctx.environment.with_maven_release(release);
        ctx.base_dir = Some(base.path().to_path_buf());
        let project = build(pom.clone(), MemorySource::new(), &ctx).unwrap();
        (project.dependencies.iter())
            .map(|dep| dep.artifact_id.clone())
            .collect::<Vec<_>>()
    };
    for (version, expected) in [
        ("3.9.4", vec!["basedir-file"]),
        ("3.9.5", vec!["basedir-file", "project-basedir-file"]),
        ("3.9.6", vec!["basedir-file", "project-basedir-file"]),
        (
            "3.9.7",
            vec!["own-value", "basedir-file", "project-basedir-file"],
        ),
    ] {
        assert_eq!(active(version), expected, "{version}");
    }
}

/// Maven 3.9.7 compares `<os>` values as written, and looks a family it does
/// not know up in `os.name` lowercased; measured with Maven 3.9.6 to 3.9.8
/// on `test-fixtures/maven-parity/os-activation`.
#[test]
fn an_os_condition_is_compared_as_its_release_does() {
    let profiles = [
        ("name-Linux", "<name>Linux</name>"),
        ("family-UNIX", "<family>UNIX</family>"),
        ("family-Linux", "<family>Linux</family>"),
        ("arch-AMD64", "<arch>AMD64</arch>"),
    ]
    .map(|(id, os)| {
        format!(
            "<profile><id>{id}</id><activation><os>{os}</os></activation><dependencies>{}\
             </dependencies></profile>",
            dep("g", id, "<version>1</version>")
        )
    })
    .concat();
    let pom = project_pom("os", &format!("<profiles>{profiles}</profiles>"));
    let active = |version: &str| {
        let release = crate::MavenRelease::of_version(version).unwrap();
        let mut ctx = context(release.mode(), PropertySource::User, &[]);
        ctx.environment = ctx.environment.with_maven_release(release);
        ctx.set_platform("linux", "x86_64");
        let project = build(pom.clone(), MemorySource::new(), &ctx).unwrap();
        (project.dependencies.iter())
            .map(|dep| dep.artifact_id.clone())
            .collect::<Vec<_>>()
    };
    let all = ["name-Linux", "family-UNIX", "family-Linux", "arch-AMD64"];
    assert_eq!(active("3.9.6"), all);
    assert_eq!(active("3.9.7"), ["family-Linux"]);
    assert_eq!(active("3.9.8"), all);
}

/// raeva refuses an `<os>` `<version>` for Maven 3.9.0 to 3.9.6, which
/// plexus-utils decides, and repeated profile ids for 3.9.7, which gives
/// each the last one's activation, naming the construct and the releases
/// it follows.
#[test]
fn a_construct_its_release_reads_otherwise_is_refused() {
    let profile = |id: &str, activation: &str| {
        format!("<profile><id>{id}</id><activation>{activation}</activation></profile>")
    };
    let os_version = profile("v", "<os><version>1</version></os>");
    let repeated = [
        profile("twice", "<property><name>a</name></property>"),
        profile("twice", "<property><name>b</name></property>"),
    ]
    .concat();
    let outcome = |profiles: &str, version: &str| {
        let release = crate::MavenRelease::of_version(version).unwrap();
        let mut ctx = context(release.mode(), PropertySource::User, &[]);
        ctx.environment = ctx.environment.with_maven_release(release);
        ctx.set_platform("linux", "x86_64");
        let pom = project_pom("refused", &format!("<profiles>{profiles}</profiles>"));
        build(pom, MemorySource::new(), &ctx)
            .map(|_| ())
            .map_err(|error| match error {
                MemorySourceError::Model(PomError::Unlockable(message)) => message,
                other => panic!("{other}"),
            })
    };
    let refused = outcome(&os_version, "3.9.6").unwrap_err();
    assert!(
        refused.starts_with(
            "Maven 3.9.6 reads the <os> <version> of profile v unlike Maven 3.9.7 and later"
        ),
        "{refused}"
    );
    assert_eq!(outcome(&os_version, "3.9.7"), Ok(()));
    let refused = outcome(&repeated, "3.9.7").unwrap_err();
    assert!(
        refused.starts_with(
            "Maven 3.9.7 reads the repeated profile id twice unlike Maven 3.9.6 and 3.9.8"
        ),
        "{refused}"
    );
    for version in ["3.9.6", "3.9.8", "3.10.2"] {
        assert_eq!(outcome(&repeated, version), Ok(()), "{version}");
    }
    // Without an activation among them they share none.
    let plain = "<profile><id>plain</id></profile>".repeat(2) + &profile("other", "<jdk>1</jdk>");
    assert_eq!(outcome(&plain, "3.9.7"), Ok(()));
}

/// Before Maven 3.9.7 an `<os>` condition reads the JVM's own `os.name`
/// and `os.arch`, which a `-D` of `mvn` does not change; measured with
/// Maven 3.9.4 to 3.9.8 and `-Dos.name=wibble -Dos.arch=wobble`.
#[test]
fn an_os_condition_reads_a_define_from_maven_3_9_7() {
    let profiles = [("name", "wibble"), ("arch", "wobble"), ("family", "unix")]
        .map(|(field, value)| {
            format!(
                "<profile><id>{field}</id><activation><os><{field}>{value}</{field}></os>\
                 </activation><dependencies>{}</dependencies></profile>",
                dep("g", field, "<version>1</version>")
            )
        })
        .concat();
    let pom = project_pom("os", &format!("<profiles>{profiles}</profiles>"));
    let active = |version: &str| {
        let release = crate::MavenRelease::of_version(version).unwrap();
        let defines = [("os.name", "wibble"), ("os.arch", "wobble")];
        let mut ctx = context(release.mode(), PropertySource::User, &defines);
        ctx.environment = ctx.environment.with_maven_release(release);
        ctx.set_platform("linux", "x86_64");
        let project = build(pom.clone(), MemorySource::new(), &ctx).unwrap();
        (project.dependencies.iter())
            .map(|dep| dep.artifact_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(active("3.9.6"), ["family"]);
    assert_eq!(active("3.9.7"), ["name", "arch", "family"]);
    assert_eq!(active("3.9.8"), ["name", "arch", "family"]);
}

/// Of a dependency's profiles, Maven 3.10.0 activates those its own
/// properties match, and 3.10.1 none of them; from 3.10.1
/// `maven.model.dependencyInterpolation.full` activates them as Maven 3.9
/// does. Measured with Maven 3.9.16, 3.10.0, 3.10.1 and 3.10.2 on a
/// dependency with these profiles and `-Duser=yes`.
#[test]
fn a_dependency_activates_its_profiles_as_its_release_does() {
    let existing = env!("CARGO_MANIFEST_DIR");
    let property =
        |name: &str| format!("<property><name>{name}</name><value>yes</value></property>");
    let profiles = [
        ("file", format!("<file><exists>{existing}</exists></file>")),
        ("own", property("own")),
        (
            "notown",
            "<property><name>!own</name></property>".to_string(),
        ),
        ("user", property("user")),
        (
            "packaging",
            "<property><name>packaging</name><value>jar</value></property>".into(),
        ),
    ]
    .map(|(id, activation)| {
        format!(
            "<profile><id>{id}</id><activation>{activation}</activation><dependencies>{}\
             </dependencies></profile>",
            dep("g", id, "<version>1</version>")
        )
    })
    .concat();
    let pom = project_pom(
        "lib",
        &format!("<properties><own>yes</own></properties><profiles>{profiles}</profiles>"),
    );
    let active = |version: &str, full: bool| {
        let release = crate::MavenRelease::of_version(version).unwrap();
        let mut properties = vec![("user", "yes")];
        if full {
            properties.push(("maven.model.dependencyInterpolation.full", "true"));
        }
        let mut ctx = context(release.mode(), PropertySource::System, &properties);
        ctx.environment = ctx.environment.with_maven_release(release);
        let project = build(pom.clone(), MemorySource::new(), &ctx).unwrap();
        (project.dependencies.iter())
            .map(|dep| dep.artifact_id.clone())
            .collect::<Vec<_>>()
    };
    let as_39 = ["file", "notown", "user", "packaging"];
    assert_eq!(active("3.9.16", false), as_39);
    assert_eq!(active("3.10.0", false), ["own", "user"]);
    assert_eq!(active("3.10.0", true), ["own", "user"]);
    for version in ["3.10.1", "3.10.2"] {
        assert_eq!(active(version, false), ["notown", "user"]);
        assert_eq!(active(version, true), as_39);
    }
}

/// What Maven 3.9 only warns about in a project's POM and Maven 3.10
/// refuses.
#[test]
fn maven_310_refuses_what_maven_39_warns_about_in_a_project() {
    let twice = |a: &str, b: &str| format!("{}{}", dep("g", "foo", a), dep("g", "foo", b));
    let cases = [
        (
            format!(
                "<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>",
                twice(
                    "<version>2</version>",
                    "<version>1</version><scope>runtime</scope>"
                )
            ),
            "'dependencyManagement.dependencies.dependency.(groupId:artifactId:type:classifier)' \
             must be unique: g:foo:jar -> version 2 vs 1",
        ),
        (
            format!(
                "<profiles><profile><id>p</id><dependencies>{}</dependencies></profile></profiles>",
                twice("<version>1</version>", "<version>1</version>")
            ),
            "'profiles.profile[p].dependencies.dependency.(groupId:artifactId:type:classifier)' \
             must be unique: g:foo:jar -> duplicate declaration of version 1",
        ),
        (
            format!(
                "<dependencies>{}</dependencies>",
                twice(
                    "<classifier>x</classifier>",
                    "<classifier>x</classifier><version>1</version>"
                )
            ),
            "'dependencies.dependency.(groupId:artifactId:type:classifier)' must be unique: \
             g:foo:jar:x -> version (?) vs 1",
        ),
    ];
    let built = |mode, body: &str| {
        let ctx = context(mode, PropertySource::User, &[]);
        build_with(
            project_pom("app", body),
            &MemorySource::new(),
            ModelPolicy::PROJECT,
            &ctx,
        )
    };
    for (body, error) in &cases {
        assert!(built(MavenMode::Maven39, body).is_ok(), "{body}");
        assert_eq!(
            model_error(built(MavenMode::Maven310, body).unwrap_err()),
            format!("invalid model: {error}")
        );
    }
    // An empty <classifier> is a key of its own, so twins alike apart from
    // it are no duplicate.
    let twins = format!(
        "<dependencies>{}{}</dependencies>",
        dep("g", "foo", "<version>1</version><classifier/>"),
        dep("g", "foo", "<version>1</version>")
    );
    assert!(built(MavenMode::Maven310, &twins).is_ok());

    let child = |relative_path: &str| {
        pom(&format!(
            "<project><parent><groupId>g</groupId><artifactId>parent</artifactId>\
             <version>1</version><relativePath>{relative_path}</relativePath></parent>\
             <artifactId>app</artifactId></project>"
        ))
    };
    let source = MemorySource::new().with_parent(
        "g",
        "parent",
        "1",
        project_pom("parent", "<packaging>pom</packaging>"),
    );
    let with_parent = |mode, relative_path: &str| {
        let ctx = context(mode, PropertySource::User, &[]);
        build_with(child(relative_path), &source, ModelPolicy::PROJECT, &ctx)
    };
    assert!(with_parent(MavenMode::Maven39, "g:parent:1").is_ok());
    assert_eq!(
        model_error(with_parent(MavenMode::Maven310, "g:parent:1").unwrap_err()),
        "invalid model: 'parent.relativePath' must not contain any of these characters \
         :\"<>|?* but found :"
    );
    assert!(with_parent(MavenMode::Maven310, "../parent").is_ok());
    // The check reads the text as written, not the path a loader anchored.
    let anchored = |relative_path: &str, anchored: &str| {
        let mut pom = child(relative_path);
        pom.anchor_relative_path(anchored.to_string());
        pom.anchor_relative_path("/twice".to_string());
        let ctx = context(MavenMode::Maven310, PropertySource::User, &[]);
        build_with(pom, &source, ModelPolicy::PROJECT, &ctx)
    };
    assert!(anchored("../parent", r"C:\work\parent").is_ok());
    assert!(anchored("g:parent:1", "/work/parent").is_err());

    let project = |version: &str, repository: &str| {
        let repositories = format!(
            "<repositories><repository><id>{repository}</id><url>https://r.example/</url>\
             </repository></repositories>"
        );
        let pom = pom(&format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>{version}\
             </version>{repositories}</project>"
        ));
        let ctx = context(MavenMode::Maven310, PropertySource::User, &[]);
        build_with(pom, &MemorySource::new(), ModelPolicy::PROJECT, &ctx).unwrap()
    };
    // Maven 3.9 builds with any of these; raeva refuses a repository id
    // there too, with Maven's words.
    let errors = |version: &str, repository: &str| {
        let project = project(version, repository);
        let in_39 = (project.validate_build_coordinates(MavenMode::Maven39).err())
            .map(|error| error.to_string());
        let error = (project
            .validate_build_coordinates(MavenMode::Maven310)
            .err())
        .map(|error| error.to_string());
        match (&error, repository) {
            (Some(error), "a/b" | "local") => assert!(
                in_39
                    .as_deref()
                    .is_some_and(|in_39| in_39.starts_with(error.as_str())
                        && in_39.contains("raeva refuses it")),
                "{in_39:?}"
            ),
            _ => assert_eq!(in_39, None),
        }
        error
    };
    assert_eq!(errors("1.0-SNAPSHOT", "r"), None);
    let invalid = |message: &str| Some(format!("invalid model: {message}"));
    assert_eq!(
        errors("1.0SNAPSHOT", "r"),
        invalid(
            "'version' uses an unsupported snapshot version format, should be '*-SNAPSHOT' instead."
        )
    );
    assert_eq!(
        errors("1|0", "r"),
        invalid("'version' must not contain any of these characters \\/:\"<>|?* but found |")
    );
    assert_eq!(
        errors("1", "a/b"),
        invalid(
            "'repositories.repository.id' must not contain any of these characters \\/:\"<>|?* but found /"
        )
    );
    assert_eq!(
        errors("1", "local"),
        invalid(
            "'repositories.repository.id' must not be 'local', this identifier is reserved for \
             the local repository, using it for other repositories will corrupt your repository \
             metadata."
        )
    );
}

/// A remote parent's range is read in the mode's version order: `alpha`
/// sorts below `0` in 3.10, so `[0,alpha]` is no range there.
#[test]
fn a_parent_range_is_read_in_the_mode_order() {
    let parent = crate::Parent {
        group_id: "p".to_string(),
        artifact_id: "par".to_string(),
        version: "[0,alpha]".to_string(),
        relative_path: None,
    };
    assert!(crate::parent_version_range(&parent, MavenMode::Maven39).is_some());
    assert!(crate::parent_version_range(&parent, MavenMode::Maven310).is_none());
}

/// Maven 3.10 refuses a plugin declared twice in one `<build>` section of
/// the project or a local parent, in any profile, active or not, and a
/// plugin repository of the effective model whose id is `local` or has a
/// character it bans. Maven 3.9 warns of both and builds; raeva refuses the
/// plugin repository there too.
#[test]
fn maven_310_refuses_duplicate_plugins_and_invalid_plugin_repository_ids() {
    let plugin = |group: &str| {
        format!("<plugin>{group}<artifactId>p</artifactId><version>1</version></plugin>")
    };
    let twice = format!(
        "{}{}",
        plugin("<groupId>x</groupId>"),
        plugin("<groupId>x</groupId>")
    );
    let defaulted = format!(
        "{}{}",
        plugin(""),
        plugin("<groupId>org.apache.maven.plugins</groupId>")
    );
    let unique = "must be unique but found duplicate declaration of plugin";
    let local_id = "must not be 'local', this identifier is reserved for the local repository, \
                    using it for other repositories will corrupt your repository metadata.";
    let plugin_repository = |id: &str| {
        format!(
            "<pluginRepositories><pluginRepository><id>{id}</id><url>https://r.example/</url>\
             </pluginRepository></pluginRepositories>"
        )
    };
    let cases = [
        (
            format!("<build><plugins>{twice}</plugins></build>"),
            Some(format!(
                "'build.plugins.plugin.(groupId:artifactId)' {unique} x:p"
            )),
        ),
        (
            format!(
                "<build><pluginManagement><plugins>{twice}</plugins></pluginManagement></build>"
            ),
            Some(format!(
                "'build.pluginManagement.plugins.plugin.(groupId:artifactId)' {unique} x:p"
            )),
        ),
        (
            format!(
                "<profiles><profile><id>pr</id><build><plugins>{defaulted}</plugins></build></profile></profiles>"
            ),
            Some(format!(
                "'profiles.profile[pr].plugins.plugin.(groupId:artifactId)' {unique} \
                 org.apache.maven.plugins:p"
            )),
        ),
        (
            format!(
                "<build><plugins>{}</plugins></build>",
                plugin("<groupId>x</groupId>")
            ),
            None,
        ),
        (
            plugin_repository("local"),
            Some(format!(
                "'pluginRepositories.pluginRepository.id' {local_id}"
            )),
        ),
        (
            plugin_repository("${repo}").replace(
                "<pluginRepositories>",
                "<properties><repo>a:b</repo></properties><pluginRepositories>",
            ),
            Some(
                "'pluginRepositories.pluginRepository.id' must not contain any of these \
                 characters \\/:\"<>|?* but found :"
                    .to_string(),
            ),
        ),
        (
            format!(
                "<profiles><profile><id>on</id><activation><activeByDefault>true\
                 </activeByDefault></activation>{}</profile></profiles>",
                plugin_repository("x?y")
            ),
            Some(
                "'pluginRepositories.pluginRepository.id' must not contain any of these \
                 characters \\/:\"<>|?* but found ?"
                    .to_string(),
            ),
        ),
        (
            format!(
                "<profiles><profile><id>off</id>{}</profile></profiles>",
                plugin_repository("local")
            ),
            None,
        ),
    ];
    let built = |mode, pom: Pom, source: &MemorySource| {
        let ctx = context(mode, PropertySource::User, &[]);
        build_with(pom, source, ModelPolicy::PROJECT, &ctx)
            .map_err(model_error)
            .and_then(|project| {
                (project.validate_build_coordinates(mode)).map_err(|error| error.to_string())
            })
    };
    let with_plugins = |artifact: &str, body: &str| {
        Pom::parse_with_plugins(&format!(
            "<project><groupId>g</groupId><artifactId>{artifact}</artifactId>\
             <version>1</version>{body}</project>"
        ))
        .unwrap()
    };
    for (body, error) in &cases {
        let source = MemorySource::new();
        let in_39 = built(MavenMode::Maven39, with_plugins("app", body), &source);
        match error {
            Some(error) if error.starts_with("'pluginRepositories.") => assert!(
                in_39.as_ref().is_err_and(|in_39| {
                    in_39.starts_with(&format!("invalid model: {error}"))
                        && in_39.contains("raeva refuses it")
                }),
                "{body}: {in_39:?}"
            ),
            _ => assert_eq!(in_39, Ok(()), "{body}"),
        }
        assert_eq!(
            built(MavenMode::Maven310, with_plugins("app", body), &source).err(),
            error
                .as_ref()
                .map(|error| format!("invalid model: {error}")),
            "{body}"
        );
        // From a parent: a local one is validated as the project is, and
        // only the plugin repositories of one from a repository are.
        for local in [true, false] {
            let mut parent = with_plugins("parent", &format!("<packaging>pom</packaging>{body}"));
            if local {
                parent.set_provenance(crate::Provenance::LocalParent {
                    path: "parent/pom.xml".into(),
                });
            }
            let source = MemorySource::new().with_parent("g", "parent", "1", parent);
            let child = with_plugins(
                "app",
                "<parent><groupId>g</groupId><artifactId>parent</artifactId>\
                 <version>1</version></parent>",
            );
            let expected = error
                .as_ref()
                .filter(|error| local || error.starts_with("'pluginRepositories."))
                .map(|error| format!("invalid model: {error}"));
            assert_eq!(
                built(MavenMode::Maven310, child, &source).err(),
                expected,
                "local {local}: {body}"
            );
        }
    }
}

/// Maven 3.9.12 and 3.10.0 both refuse, in a project build, a repository
/// or plugin repository without an id or a URL, an id one list names twice,
/// and plugin sections their reader cannot parse, in the POM's profiles
/// too, active or not. The messages are Maven's, from runs of both.
#[test]
fn both_modes_refuse_invalid_plugin_repositories_and_plugin_sections() {
    let repository = |id: &str, url: &str| {
        format!("<pluginRepository><id>{id}</id><url>{url}</url></pluginRepository>")
    };
    let a = repository("x", "https://a.example/");
    let b = repository("x", "https://b.example/");
    let unique = "'pluginRepositories.pluginRepository.id' must be unique: x -> \
                  https://a.example/ vs https://b.example/";
    let cases = [
        (
            "<pluginRepositories><pluginRepository><url>https://a.example/</url>\
             </pluginRepository></pluginRepositories>"
                .to_string(),
            Some("'pluginRepositories.pluginRepository.id' is missing".to_string()),
        ),
        (
            "<pluginRepositories><pluginRepository><id> </id><url>https://a.example/</url>\
             </pluginRepository></pluginRepositories>"
                .to_string(),
            Some("'pluginRepositories.pluginRepository.id' is missing".to_string()),
        ),
        (
            "<pluginRepositories><pluginRepository><id>x</id></pluginRepository>\
             </pluginRepositories>"
                .to_string(),
            Some("'pluginRepositories.pluginRepository.[x].url' is missing".to_string()),
        ),
        (
            format!("<pluginRepositories>{a}{b}</pluginRepositories>"),
            Some(unique.to_string()),
        ),
        (
            format!(
                "<profiles><profile><id>off</id><pluginRepositories>{a}{b}\
                 </pluginRepositories></profile></profiles>"
            ),
            Some(format!("'profiles.profile[off].{}", &unique[1..])),
        ),
        (
            format!(
                "<pluginRepositories>{a}</pluginRepositories><profiles><profile><id>off</id>\
                 <pluginRepositories>{b}</pluginRepositories></profile></profiles>"
            ),
            None,
        ),
        (
            "<repositories><repository><id>x</id><url>https://a.example/</url></repository>\
             <repository><id>x</id><url>https://b.example/</url></repository></repositories>"
                .to_string(),
            Some(
                "'repositories.repository.id' must be unique: x -> https://a.example/ vs \
                 https://b.example/"
                    .to_string(),
            ),
        ),
        (
            "<build><plugins><plugin><artifactId>p</artifactId><version>1</version>\
             <version>2</version></plugin></plugins></build>"
                .to_string(),
            Some("deserialization error: duplicate field `version`".to_string()),
        ),
        (
            "<profiles><profile><id>off</id><build><extensions><extension><groupId>g\
             </groupId><artifactId>e</artifactId><version><v/></version></extension>\
             </extensions></build></profile></profiles>"
                .to_string(),
            Some("deserialization error: unexpected `Event::Start(\"v\")`".to_string()),
        ),
    ];
    let built = |mode, pom: Pom, source: &MemorySource, policy| {
        let ctx = context(mode, PropertySource::User, &[]);
        build_with(pom, source, policy, &ctx)
            .map(drop)
            .map_err(model_error)
    };
    let pom = |artifact: &str, body: &str, plugins: bool| {
        let xml = format!(
            "<project><groupId>g</groupId><artifactId>{artifact}</artifactId>\
             <version>1</version>{body}</project>"
        );
        match plugins {
            true => Pom::parse_with_plugins(&xml).unwrap(),
            false => Pom::parse(&xml).unwrap(),
        }
    };
    let invalid = |error: &str| match error.starts_with("deserialization") {
        true => error.to_string(),
        false => format!("invalid model: {error}"),
    };
    for (body, error) in &cases {
        for mode in [MavenMode::Maven39, MavenMode::Maven310] {
            let source = MemorySource::new();
            for policy in [ModelPolicy::PROJECT, ModelPolicy::PROJECT_PLUGINS] {
                assert_eq!(
                    built(mode, pom("app", body, true), &source, policy).err(),
                    error.as_deref().map(invalid),
                    "{mode:?} {body}"
                );
            }
            // A dependency's POM is not validated.
            assert_eq!(
                built(
                    mode,
                    pom("app", body, true),
                    &source,
                    ModelPolicy::DEPENDENCY
                ),
                Ok(()),
                "{mode:?} {body}"
            );
            // A parent's POM is, when its plugin sections were kept.
            let parent = pom("parent", &format!("<packaging>pom</packaging>{body}"), true);
            let source = MemorySource::new().with_parent("g", "parent", "1", parent);
            let child = pom(
                "app",
                "<parent><groupId>g</groupId><artifactId>parent</artifactId>\
                 <version>1</version></parent>",
                true,
            );
            let expected = error.as_deref().map(|error| match error {
                error if error.starts_with("deserialization") => invalid(error),
                error => invalid(&format!("{error} in g:parent:1")),
            });
            assert_eq!(
                built(mode, child, &source, ModelPolicy::PROJECT).err(),
                expected,
                "{mode:?} parent {body}"
            );
        }
    }
}

/// Maven 3.10's super POM names `central` by `${maven.repo.central}`. A
/// project or settings.xml profile property gives the project a `central`
/// of that URL, which a `-D` value overrides and which wins over a system
/// property; the configuration's Central carries the `-D` and system values
/// alone. The plugin repository reads the property in each case. A project
/// that declares `central` keeps its own, and the 3.9 mode reads nothing.
#[test]
fn maven_310_reads_central_from_maven_repo_central() {
    let default = "https://repo.maven.apache.org/maven2";
    let property = "<properties><maven.repo.central>https://pom.example/m2</maven.repo.central>\
                    </properties>";
    let declared = "<repositories><repository><id>central</id>\
                    <url>https://declared.example/m2</url></repository></repositories>";
    let built_with = |mode,
                      body: &str,
                      user: &[(&str, &str)],
                      settings: bool,
                      system: bool,
                      configured: bool| {
        let mut ctx = context(mode, PropertySource::User, user);
        ctx.configured_central = configured;
        if settings {
            (ctx.settings_properties).insert("maven.repo.central", "https://settings.example/m2");
        }
        if system {
            (ctx.system_properties).insert(
                "maven.repo.central".to_string(),
                "https://system.example/m2".to_string(),
            );
        }
        let pom = Pom::parse_with_plugins(&format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>\
             {body}</project>"
        ))
        .unwrap();
        let project = build_with(
            pom,
            &MemorySource::new(),
            ModelPolicy::PROJECT_PLUGINS,
            &ctx,
        )
        .unwrap();
        let central = (project.repositories.iter())
            .find(|repo| repo.id.as_deref() == Some("central"))
            .map(|repo| (repo.url.clone(), repo.snapshots_enabled));
        let plugins = project.plugins().unwrap().unwrap();
        let plugin = plugins.plugin_repositories.last().unwrap().url.clone();
        (
            central.map(|(url, snapshots)| {
                assert!(!snapshots || url.contains("declared"));
                url
            }),
            plugin,
        )
    };
    let built = |mode, body: &str, user: &[(&str, &str)], settings: bool, system: bool| {
        built_with(mode, body, user, settings, system, false)
    };
    let user = [("maven.repo.central", "https://user.example/m2")];
    let some = |url: &str| Some(url.to_string());
    for (mode, body, user, settings, system, central, plugin) in [
        (
            MavenMode::Maven310,
            property,
            &[][..],
            false,
            false,
            some("https://pom.example/m2"),
            "https://pom.example/m2",
        ),
        (
            MavenMode::Maven310,
            property,
            &[][..],
            false,
            true,
            some("https://pom.example/m2"),
            "https://pom.example/m2",
        ),
        (
            MavenMode::Maven310,
            property,
            &user[..],
            false,
            false,
            None,
            "https://user.example/m2",
        ),
        (
            MavenMode::Maven310,
            property,
            &[][..],
            true,
            false,
            some("https://settings.example/m2"),
            "https://settings.example/m2",
        ),
        (
            MavenMode::Maven310,
            "",
            &[][..],
            true,
            false,
            some("https://settings.example/m2"),
            "https://settings.example/m2",
        ),
        (
            MavenMode::Maven310,
            "",
            &[][..],
            false,
            true,
            None,
            "https://system.example/m2",
        ),
        (
            MavenMode::Maven310,
            "",
            &[][..],
            false,
            false,
            None,
            default,
        ),
        (
            MavenMode::Maven310,
            &format!("{property}{declared}"),
            &[][..],
            false,
            false,
            some("https://declared.example/m2"),
            "https://pom.example/m2",
        ),
        (
            MavenMode::Maven39,
            property,
            &[][..],
            true,
            true,
            None,
            default,
        ),
    ] {
        let got = built(mode, body, user, settings, system);
        assert_eq!(
            got,
            (central, plugin.to_string()),
            "{mode:?} {body} {user:?} {settings} {system}"
        );
    }
    // A `central` that settings.xml or raeva's configuration names wins
    // over the super POM's, as an active settings profile's does in Maven.
    let (central, _) = built_with(MavenMode::Maven310, property, &[], true, false, true);
    assert_eq!(central, None);
}
