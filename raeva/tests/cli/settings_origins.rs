//! Where an `[[auth]]` entry without an id goes: only within the URLs it
//! lists, whatever settings file, profile or value the checkout's files
//! choose, switch on or expand.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use rv_test_support::http::StubServer;
use tempfile::TempDir;

use crate::common::{assert_status, assert_success, raeva_command, stderr, with_sha1};

const LIB_POM: &str = "<project><modelVersion>4.0.0</modelVersion>\
<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></project>";
const LIB_JAR: &str = "PK\x03\x04lib jar";

/// The user's entry without an id, for a registry that is not the
/// checkout's host.
const ENTRY: &str = "[[auth]]\nusername = \"ci\"\npassword = \"private-password\"\n\
                     urls = [\"https://nexus.example/maven/\"]\n";

/// A stub that serves `org.example:lib:1.0` only under `/settings/`.
fn repository() -> StubServer {
    StubServer::start(|request| {
        with_sha1(
            &request.path,
            [
                ("/settings/org/example/lib/1.0/lib-1.0.pom", LIB_POM),
                ("/settings/org/example/lib/1.0/lib-1.0.jar", LIB_JAR),
            ],
        )
    })
}

/// A project depending on lib, whose `raeva.toml` is `toml` and names a
/// repository on `server` that serves none of it, and a home whose
/// `config.toml` holds [`ENTRY`].
fn project(server: &StubServer, toml: &str) -> (TempDir, TempDir) {
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
         <artifactId>app</artifactId><version>1.0</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "{toml}[[repositories]]\nid = \"configured\"\nurl = \"http://{}/empty/\"\n",
            server.addr()
        ),
    )
    .unwrap();
    fs::write(home.path().join("config.toml"), ENTRY).unwrap();
    (project, home)
}

/// A settings.xml whose profile `p`, active when `active`, declares the
/// repository `listed` at `url`.
fn settings(url: &str, active: bool) -> String {
    let active = match active {
        true => "<activeProfiles><activeProfile>p</activeProfile></activeProfiles>",
        false => "",
    };
    format!(
        "<settings><profiles><profile><id>p</id><repositories><repository>\
         <id>listed</id><url>{url}</url></repository></repositories></profile>\
         </profiles>{active}</settings>"
    )
}

fn settings_url(server: &StubServer) -> String {
    format!("http://localhost:{}/settings/", server.addr().port())
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn sync(command: &mut Command) -> Output {
    command.env("RAEVA_RETRIES", "0").output().unwrap()
}

/// Whether the requests for lib under `/settings/` carried a credential,
/// asserting that the sync locked lib from there and that no other request
/// to the stub, such as to the project's own repository, carried one.
fn authorized(server: &StubServer, output: &Output) -> bool {
    assert_success(output, "sync");
    let requests = server.requests();
    for request in &requests {
        if !request.path.starts_with("/settings/") {
            assert!(
                request.header("authorization").is_none(),
                "{}: {}",
                request.path,
                stderr(output)
            );
        }
    }
    let sent: Vec<bool> = (requests.into_iter())
        .filter(|request| request.path.starts_with("/settings/"))
        .map(|request| request.header("authorization").is_some())
        .collect();
    assert!(
        !sent.is_empty(),
        "nothing reached /settings/: {}",
        stderr(output)
    );
    sent.into_iter().any(|sent| sent)
}

/// A profile of a settings file `.mvn/maven.config` names, which that file
/// lists in `<activeProfiles>` and turns off with `-P!p`, is searched as
/// Maven searches it, and gets no credential.
#[test]
fn a_requested_profile_of_a_settings_file_the_checkout_chooses_gets_no_credential() {
    let server = repository();
    let (project, home) = project(&server, "");
    let root = project.path();
    let file = root.join("project-settings.xml");
    write(&file, &settings(&settings_url(&server), true));
    let config = format!("-s{}\n-P!p\n", file.display());
    write(&root.join(".mvn/maven.config"), &config);
    let output = sync(raeva_command(root, home.path()).arg("sync"));
    assert!(!authorized(&server, &output), "{}", stderr(&output));
}

/// The settings.xml of a `user.home` that `.mvn/maven.config` or
/// `.mvn/jvm.config` sets gets no credential.
#[test]
fn the_settings_of_a_user_home_the_checkout_sets_get_no_credential() {
    for file in [".mvn/maven.config", ".mvn/jvm.config"] {
        let server = repository();
        let (project, home) = project(&server, "");
        let root = project.path();
        let user_home = root.join("h");
        write(
            &user_home.join(".m2/settings.xml"),
            &settings(&settings_url(&server), true),
        );
        write(
            &root.join(file),
            &format!("-Duser.home={}\n", user_home.display()),
        );
        let mut command = raeva_command(root, home.path());
        command.env_remove("MAVEN_OPTS").arg("sync");
        let output = sync(&mut command);
        assert!(!authorized(&server, &output), "{file}: {}", stderr(&output));
    }
}

/// A repository URL in the user's own settings.xml that expands a
/// `.mvn/maven.config` value gets no credential.
#[test]
fn a_checkout_value_in_the_users_settings_url_gets_no_credential() {
    let server = repository();
    let (project, home) = project(&server, "");
    let root = project.path();
    write(
        &home.path().join(".m2/settings.xml"),
        &settings("http://${repo.host}/settings/", true),
    );
    let host = format!("-Drepo.host=localhost:{}\n", server.addr().port());
    write(&root.join(".mvn/maven.config"), &host);
    let output = sync(raeva_command(root, home.path()).arg("sync"));
    assert!(!authorized(&server, &output), "{}", stderr(&output));
}

/// A `-s ${user.home}/...` the user types, under a `user.home` that
/// `.mvn/maven.config` sets, gets no credential.
#[test]
fn a_settings_path_under_a_user_home_the_checkout_sets_gets_no_credential() {
    let server = repository();
    let (project, home) = project(&server, "");
    let root = project.path();
    let user_home = root.join("h");
    write(
        &user_home.join("s.xml"),
        &settings(&settings_url(&server), true),
    );
    let config = format!("-Duser.home={}\n", user_home.display());
    write(&root.join(".mvn/maven.config"), &config);
    let mut command = raeva_command(root, home.path());
    command
        .env_remove("MAVEN_OPTS")
        .args(["sync", "-s", "${user.home}/s.xml"]);
    let output = sync(&mut command);
    assert!(!authorized(&server, &output), "{}", stderr(&output));
}

/// In the Maven 3.10 mode, a Central URL from `.mvn/maven.config`, or one
/// the command line gives as an expression of a `.mvn/maven.config` value,
/// gets no credential.
#[test]
fn a_central_url_from_the_checkout_gets_no_credential() {
    for expression in [false, true] {
        let server = repository();
        let (project, home) = project(&server, "[lock]\nmaven = \"3.10\"\n");
        let root = project.path();
        let name = match expression {
            true => "central.url",
            false => "maven.repo.central",
        };
        let config = format!("-D{name}={}\n", settings_url(&server));
        write(&root.join(".mvn/maven.config"), &config);
        let mut command = raeva_command(root, home.path());
        command.arg("sync");
        if expression {
            command.arg("-Dmaven.repo.central=${central.url}");
        }
        let output = sync(&mut command);
        assert!(
            !authorized(&server, &output),
            "{expression}: {}",
            stderr(&output)
        );
    }
}

/// A profile of the user's own settings.xml that only the checkout turns on,
/// through `active_profiles` in its `raeva.toml` or `-P` in its
/// `.mvn/maven.config`, gets no credential.
#[test]
fn a_settings_profile_only_the_checkout_turns_on_gets_no_credential() {
    for through in ["raeva.toml", "maven.config"] {
        let server = repository();
        let toml = match through {
            "raeva.toml" => "active_profiles = [\"p\"]\n",
            _ => "",
        };
        let (project, home) = project(&server, toml);
        let root = project.path();
        write(
            &home.path().join(".m2/settings.xml"),
            &settings(&settings_url(&server), false),
        );
        if through == "maven.config" {
            write(&root.join(".mvn/maven.config"), "-Pp\n");
        }
        let output = sync(raeva_command(root, home.path()).arg("sync"));
        assert!(
            !authorized(&server, &output),
            "{through}: {}",
            stderr(&output)
        );
    }
}

/// A repository of an active profile of the user's own settings.xml gets
/// the entry only when its `urls` list it.
#[test]
fn a_repository_of_the_users_own_settings_gets_the_entry_only_when_listed() {
    for listed in [false, true] {
        let server = repository();
        let (project, home) = project(&server, "");
        write(
            &home.path().join(".m2/settings.xml"),
            &settings(&settings_url(&server), true),
        );
        if listed {
            let entry = ENTRY.replace("https://nexus.example/maven/", &settings_url(&server));
            fs::write(home.path().join("config.toml"), entry).unwrap();
        }
        let output = sync(raeva_command(project.path(), home.path()).arg("sync"));
        assert_eq!(
            authorized(&server, &output),
            listed,
            "{listed}: {}",
            stderr(&output)
        );
    }
}

/// A mirror on another host than the listed repository it replaces gets no
/// credential.
#[test]
fn a_mirror_on_another_host_gets_no_credential() {
    let server = repository();
    let toml = "[[repositories]]\nid = \"corp\"\nurl = \"https://nexus.example/maven/\"\n";
    let (project, home) = project(&server, toml);
    let root = project.path();
    write(
        &home.path().join(".m2/settings.xml"),
        &format!(
            "<settings><mirrors><mirror><id>m</id><mirrorOf>*</mirrorOf>\
             <url>{}</url></mirror></mirrors></settings>",
            settings_url(&server)
        ),
    );
    let output = sync(raeva_command(root, home.path()).arg("sync"));
    assert!(!authorized(&server, &output), "{}", stderr(&output));
}

/// The entry goes to the user's own repository at `/settings/` when a
/// `urls` value takes its URL: the same scheme, host as parsed and port,
/// and a path under the listed one at a `/`. A value that is only a text
/// prefix of the URL, or names the same machine by another host, does not.
#[test]
fn the_entry_goes_only_to_a_url_its_urls_take() {
    for (shape, sent) in [
        ("path", true),
        ("upper case", true),
        ("text prefix of the path", false),
        ("text prefix of the port", false),
        ("text prefix of the host", false),
        ("other host", false),
    ] {
        let server = repository();
        let port = server.addr().port().to_string();
        let listed = match shape {
            "path" => format!("http://localhost:{port}/settings"),
            "upper case" => format!("HTTP://LOCALHOST:{port}/settings/"),
            "text prefix of the path" => format!("http://localhost:{port}/sett"),
            "text prefix of the port" => format!("http://localhost:{}", &port[..port.len() - 1]),
            "text prefix of the host" => "http://local".to_string(),
            _ => format!("http://127.0.0.1:{port}/settings/"),
        };
        let (project, home) = project(&server, "");
        let root = project.path();
        fs::write(
            home.path().join("config.toml"),
            format!(
                "[[repositories]]\nid = \"own\"\nurl = \"{}\"\n\n[[auth]]\nusername = \"ci\"\n\
                 password = \"private-password\"\nurls = [\"{listed}\"]\n",
                settings_url(&server)
            ),
        )
        .unwrap();
        let output = sync(raeva_command(root, home.path()).arg("sync"));
        assert_eq!(authorized(&server, &output), sent, "{shape}: {listed}");
    }
}

/// An `[[auth]]` entry with neither an id nor `urls`, in `config.toml` or a
/// project's `raeva.toml`, fails the load and names the fix; so does a
/// `urls` value raeva would have to expand or that holds a secret.
#[test]
fn an_entry_that_says_nowhere_fails_the_load() {
    let server = repository();
    for (file, entry, says) in [
        (
            "config.toml",
            "[[auth]]\ntoken = \"tok-zq\"\n",
            "neither an id nor urls",
        ),
        (
            "raeva.toml",
            "[[auth]]\ntoken = \"tok-zq\"\n",
            "neither an id nor urls",
        ),
        (
            "config.toml",
            "[[auth]]\ntoken = \"tok-zq\"\nurls = [\"https://nexus.example/${p}/\"]\n",
            "is not an http or https URL",
        ),
        (
            "config.toml",
            "[[auth]]\ntoken = \"tok-zq\"\nurls = [\"https://u:p@nexus.example/maven/\"]\n",
            "username or password",
        ),
        (
            "config.toml",
            "[[auth]]\ntoken = \"tok-zq\"\nurls = [\"https://nexus.example/maven/?a=b\"]\n",
            "has a query or fragment",
        ),
        (
            "raeva.toml",
            "[[auth]]\ntoken = \"zqTOKEN7741zq\"\nurls = [\"https://nexus.example/zqTOKEN7741zq/?a=b\"]\n",
            "has a query or fragment",
        ),
    ] {
        let (project, home) = project(&server, "");
        let path = match file {
            "raeva.toml" => project.path().join(file),
            _ => home.path().join(file),
        };
        let written = fs::read_to_string(&path).unwrap_or_default();
        fs::write(&path, format!("{entry}\n{written}")).unwrap();
        let output = sync(raeva_command(project.path(), home.path()).arg("sync"));
        assert_status(&output, 3, entry);
        let stderr = stderr(&output);
        assert!(stderr.contains(says), "{entry}: {stderr}");
        assert!(
            !stderr.contains("u:p@") && !stderr.contains("zqTOKEN7741zq"),
            "{stderr}"
        );
    }
}
