//! `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` against a local proxy.

use std::io::Read;
use std::net::TcpListener;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rv_test_support::http::{Request, Response, StubServer};
use tempfile::TempDir;

use crate::common::{assert_success, envelope, raeva_command, with_sha256};

/// `io.raeva:lib:1.0`, served under `http://repo.test/maven/`.
const LIBRARY: [(&str, &[u8]); 2] = [
    (
        "http://repo.test/maven/io/raeva/lib/1.0/lib-1.0.pom",
        b"<project><modelVersion>4.0.0</modelVersion><groupId>io.raeva</groupId>\
          <artifactId>lib</artifactId><version>1.0</version></project>",
    ),
    (
        "http://repo.test/maven/io/raeva/lib/1.0/lib-1.0.jar",
        b"library bytes",
    ),
];

const BASIC: &str = "Basic cHJveHktdXNlcjpwcm94eS1zZWNyZXQ="; // proxy-user:proxy-secret

/// The name raeva gives the variable a test set as `name`. Windows ignores
/// the case of variable names, so there the lower-case name, which raeva
/// reads first, finds it.
fn named(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_lowercase()
    } else {
        name.to_string()
    }
}

/// A project that depends on `io.raeva:lib:1.0` from `repo.test`, a name
/// only the proxy knows, and from `second.test` and `central.test`, in
/// place of the real Central, after it.
fn project() -> (TempDir, TempDir) {
    let project = TempDir::new().expect("project");
    let home = TempDir::new().expect("home");
    std::fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>io.raeva</groupId><artifactId>lib</artifactId><version>1.0</version>\
         </dependency></dependencies></project>",
    )
    .expect("write pom.xml");
    std::fs::write(
        project.path().join("raeva.toml"),
        "[[repositories]]\nid = \"corp\"\nurl = \"http://repo.test/maven/\"\n\n\
         [[repositories]]\nid = \"second\"\nurl = \"http://second.test/maven/\"\n\n\
         [[repositories]]\nid = \"central\"\nurl = \"http://central.test/maven/\"\n",
    )
    .expect("write raeva.toml");
    (project, home)
}

/// A forward proxy that serves [`LIBRARY`] to requests with the proxy
/// credentials, and answers 407 to the others.
fn library_proxy() -> StubServer {
    StubServer::start(|request: &Request| {
        if request.header("proxy-authorization") != Some(BASIC) {
            return Response::new(407, "").header("Proxy-Authenticate", "Basic realm=\"corp\"");
        }
        with_sha256(&request.path, LIBRARY)
    })
}

fn sync(project: &TempDir, home: &TempDir, env: &[(&str, String)]) -> Output {
    let mut command = raeva_command(project.path(), home.path());
    for (name, value) in env {
        command.env(name, value);
    }
    command
        .args(["--json", "sync"])
        .output()
        .expect("run raeva")
}

fn hints(output: &Output) -> String {
    envelope(output)["hints"].to_string()
}

/// `HTTP_PROXY` carries the sync, with the credentials of its URL, which
/// no output shows. A config.toml proxy takes precedence over it.
#[test]
fn sync_goes_through_the_http_proxy_variable() {
    let (project, home) = project();
    let proxy = library_proxy();
    let variable = format!(
        "http://proxy-user:proxy-secret@127.0.0.1:{}",
        proxy.addr().port()
    );
    let output = sync(&project, &home, &[("HTTP_PROXY", variable.clone())]);
    assert_success(&output, "sync through HTTP_PROXY");
    let requests = proxy.requests();
    assert!(
        (requests.iter()).any(|request| request.path.ends_with("lib-1.0.jar")),
        "{requests:?}"
    );
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!printed.contains("proxy-secret"), "{printed}");

    let configured = library_proxy();
    let other_home = TempDir::new().expect("home");
    std::fs::write(
        other_home.path().join("config.toml"),
        format!(
            "[[proxies]]\nhost = \"127.0.0.1\"\nport = {}\nusername = \"proxy-user\"\n\
             password = \"proxy-secret\"\n",
            configured.addr().port()
        ),
    )
    .expect("write config.toml");
    std::fs::remove_file(project.path().join("raeva.lock")).expect("remove lock");
    let before = proxy.requests().len();
    let output = sync(&project, &other_home, &[("HTTP_PROXY", variable)]);
    assert_success(&output, "sync through the config.toml proxy");
    assert_eq!(proxy.requests().len(), before);
    assert!(!configured.requests().is_empty());
}

/// A settings.xml repository on the URL of a Maven 3.10 Central on plain
/// HTTP is blocked as Central is: Maven's blocker takes every plain-HTTP
/// repository but those on `localhost` or `127.0.0.1`.
#[test]
fn a_settings_repository_on_the_url_of_an_http_central_is_blocked() {
    let (project, home) = project();
    std::fs::write(
        project.path().join("raeva.toml"),
        "[lock]\nmaven = \"3.10\"\n",
    )
    .expect("write raeva.toml");
    std::fs::create_dir_all(home.path().join(".m2")).expect("create .m2");
    std::fs::write(
        home.path().join(".m2").join("settings.xml"),
        "<settings><profiles><profile><id>p</id><repositories><repository><id>own</id>\
         <url>http://repo.test/maven/</url></repository></repositories></profile></profiles>\
         <activeProfiles><activeProfile>p</activeProfile></activeProfiles></settings>",
    )
    .expect("write settings.xml");
    let proxy = library_proxy();
    let variable = format!(
        "http://proxy-user:proxy-secret@127.0.0.1:{}",
        proxy.addr().port()
    );
    let env = [
        ("HTTP_PROXY", variable),
        ("MAVEN_REPO_CENTRAL", "http://repo.test/maven/".to_string()),
    ];
    let output = sync(&project, &home, &env);
    assert!(!output.status.success(), "{output:?}");
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());
    let warnings = envelope(&output)["data"]["warnings"].to_string();
    assert!(
        warnings.contains("that settings.xml declares"),
        "{warnings}"
    );

    // A POM's repository on that URL is not the user's: Maven's blocker
    // refuses it even when a mirror of the user's serves Central.
    let empty = TempDir::new().expect("mirror");
    let empty = url::Url::from_directory_path(empty.path()).expect("url");
    std::fs::write(
        home.path().join(".m2").join("settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>corp</id><url>{empty}</url>\
             <mirrorOf>central</mirrorOf></mirror></mirrors></settings>"
        ),
    )
    .expect("write settings.xml");
    std::fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>other</id><url>http://repo.test/maven/</url></repository></repositories>\
         <dependencies><dependency><groupId>io.raeva</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency></dependencies></project>",
    )
    .expect("write pom.xml");
    let output = sync(&project, &home, &env);
    assert!(!output.status.success(), "{output:?}");
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());
    let warnings = envelope(&output)["data"]["warnings"].to_string();
    assert!(warnings.contains("that a POM declares"), "{warnings}");
}

/// A 407 is a proxy refusal whose hint names the variable, and a host
/// `NO_PROXY` names goes direct.
#[test]
fn a_refusing_proxy_and_no_proxy() {
    let (project, home) = project();
    let proxy = library_proxy();
    let port = proxy.addr().port();
    // As for a tunnel, the failure names the proxy, not the repository.
    for (userinfo, says) in [
        ("", "it wants credentials"),
        ("proxy-user:wrong@", "it refused the credentials raeva sent"),
    ] {
        let output = sync(
            &project,
            &home,
            &[("http_proxy", format!("http://{userinfo}127.0.0.1:{port}"))],
        );
        let envelope = envelope(&output);
        assert_eq!(
            (envelope["exit_code"].as_i64(), envelope["code"].as_str()),
            (Some(3), Some("PROXY_AUTH")),
            "{envelope}"
        );
        let error = envelope["error"].as_str().expect("error");
        assert!(
            error.contains(&format!(
                "the proxy 127.0.0.1:{port} answered 407 Proxy Authentication Required for \
                 http://central.test/maven/"
            )) && error.contains(says)
                && !error.contains("auth error"),
            "{error}"
        );
        assert!(!format!("{envelope}").contains("wrong"), "{envelope}");
        let hints = hints(&output);
        assert!(
            hints.contains(&format!("127.0.0.1:{port} from http_proxy")),
            "{hints}"
        );
    }

    let before = proxy.requests().len();
    let direct = sync(
        &project,
        &home,
        &[
            ("HTTP_PROXY", format!("http://127.0.0.1:{port}")),
            ("NO_PROXY", "example.org, .test".to_string()),
        ],
    );
    assert!(!direct.status.success());
    assert_eq!(proxy.requests().len(), before, "{:?}", proxy.requests());
}

/// A proxy that accepts the connection and never answers times out. The
/// retried failure fails the sync at the first repository rather than let
/// the next one stand in, and the hint names the proxy and its variable.
#[test]
fn a_silent_proxy_times_out_with_a_hint() {
    let (project, home) = project();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    {
        let accepted = Arc::clone(&accepted);
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for mut stream in listener.incoming().flatten() {
                accepted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.read(&mut [0u8; 4096]);
                held.push(stream);
            }
        });
    }
    let output = sync(
        &project,
        &home,
        &[
            ("HTTP_PROXY", format!("127.0.0.1:{port}")),
            ("RAEVA_TIMEOUT", "1".to_string()),
            ("RAEVA_RETRIES", "1".to_string()),
        ],
    );
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "NETWORK", "{envelope}");
    let error = envelope["error"].as_str().expect("error");
    assert!(
        error.contains("http://repo.test/") && !error.contains("second.test"),
        "{error}"
    );
    let hints = envelope["hints"].to_string();
    assert!(
        hints.contains(&format!("127.0.0.1:{port} from {}", named("HTTP_PROXY")))
            && hints.contains("NO_PROXY"),
        "{hints}"
    );
    assert!(accepted.load(Ordering::SeqCst) >= 2);
    assert!(!project.path().join("raeva.lock").exists());
}

/// A value raeva cannot use stops the sync with the variable's name and
/// without its text.
#[test]
fn an_unsupported_proxy_variable_is_refused() {
    let (project, home) = project();
    for (name, value) in [
        ("HTTPS_PROXY", "socks5://user:s3cret@127.0.0.1:1080"),
        ("HTTP_PROXY", "https://user:s3cret@127.0.0.1:3128"),
    ] {
        let output = sync(&project, &home, &[(name, value.to_string())]);
        let envelope = envelope(&output);
        assert_eq!(envelope["exit_code"], 3, "{envelope}");
        let text = envelope.to_string();
        let name = named(name);
        assert!(text.contains(&name) && !text.contains("s3cret"), "{text}");
        // A proxy is not a repository.
        let error = envelope["error"].as_str().unwrap();
        assert!(
            error.starts_with(&format!("invalid configuration: {name}: "))
                && error
                    .contains("use http://host:port, or user:password@host:port with credentials"),
            "{error}"
        );
    }
    let output = sync(
        &project,
        &home,
        &[
            ("HTTP_PROXY", "127.0.0.1:3128".to_string()),
            (
                "NO_PROXY",
                ".test, http://user:s3cret@proxy:3128".to_string(),
            ),
        ],
    );
    let text = envelope(&output).to_string();
    assert!(
        text.contains(&named("NO_PROXY")) && text.contains("entry 2 ") && !text.contains("s3cret"),
        "{text}"
    );
}

/// A proxy config.toml names gets hints that name it and its file, not
/// the proxy variables, which raeva does not read while a file names one.
#[test]
fn a_configured_proxy_is_named_in_the_hints() {
    let (project, home) = project();
    let write_proxy = |port: u16| {
        std::fs::write(
            home.path().join("config.toml"),
            format!("[[proxies]]\nhost = \"127.0.0.1\"\nport = {port}\n"),
        )
        .expect("write config.toml");
    };
    let proxy = library_proxy();
    let port = proxy.addr().port();
    write_proxy(port);
    let output = sync(&project, &home, &[]);
    assert_eq!(envelope(&output)["code"], "PROXY_AUTH", "{output:?}");
    let given = hints(&output);
    assert!(
        given.contains(&format!(
            "The proxy is 127.0.0.1:{port}, from config.toml or settings.xml; give its \
             credentials in that entry"
        )),
        "{given}"
    );

    let refusing = rv_test_support::net::RefusingPort::bind();
    let port = refusing.addr().port();
    write_proxy(port);
    let output = sync(&project, &home, &[]);
    assert_eq!(envelope(&output)["code"], "NETWORK", "{output:?}");
    let given = hints(&output);
    assert!(
        given.contains(&format!(
            "raeva connects through the proxy 127.0.0.1:{port}, from config.toml or settings.xml"
        )) && !given.contains("set HTTPS_PROXY"),
        "{given}"
    );
}

/// A proxy at a loopback port that answers each `CONNECT` with `answer`,
/// or closes the connection without one when `answer` is empty, and keeps
/// the request heads.
fn tunnel_proxy(answer: &'static [u8]) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = Arc::clone(&heads);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let head = rv_test_support::http::read_request_head_blocking(&mut stream);
            let head = String::from_utf8_lossy(&head.unwrap_or_default()).into_owned();
            kept.lock().unwrap().push(head);
            if !answer.is_empty() {
                let _ = std::io::Write::write_all(&mut stream, answer);
            }
        }
    });
    (port, heads)
}

/// The proxy's answer to the `CONNECT` for an `https:` repository decides
/// the failure: a 407, in HTTP/1.1 or 1.0, is the proxy asking for
/// credentials or refusing the ones sent (exit 3); any other refusal, and a
/// connection the proxy closes, is a network failure (exit 4). Each names
/// the proxy, by host and port, and the status it answered, and none
/// prints the proxy credentials.
#[test]
fn a_refused_tunnel_names_the_proxy_and_its_answer() {
    let (project, home) = project();
    std::fs::write(
        project.path().join("raeva.toml"),
        "[[repositories]]\nid = \"corp\"\nurl = \"https://repo.test/maven/\"\n",
    )
    .expect("write raeva.toml");
    let cases: [(&[u8], bool, i64, &str, &str); 7] = [
        (
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            false,
            3,
            "PROXY_AUTH",
            "407",
        ),
        (
            b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n",
            false,
            3,
            "PROXY_AUTH",
            "407",
        ),
        (
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            true,
            3,
            "PROXY_AUTH",
            "407",
        ),
        (
            b"HTTP/1.1 403 Forbidden\r\n\r\n",
            false,
            4,
            "NETWORK",
            "403 Forbidden",
        ),
        (
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            true,
            4,
            "NETWORK",
            "502 Bad Gateway",
        ),
        (
            b"HTTP/1.0 503 Service Unavailable\r\n\r\n",
            false,
            4,
            "NETWORK",
            "503 Service Unavailable",
        ),
        (b"", false, 4, "NETWORK", "closed the connection"),
    ];
    for (answer, credentials, exit, code, status) in cases {
        let (port, heads) = tunnel_proxy(answer);
        let proxy = match credentials {
            true => format!("http://proxy-user:proxy-secret@127.0.0.1:{port}"),
            false => format!("127.0.0.1:{port}"),
        };
        let output = sync(
            &project,
            &home,
            &[("HTTPS_PROXY", proxy), ("RAEVA_RETRIES", "1".to_string())],
        );
        let case = format!("{} {credentials}", String::from_utf8_lossy(answer).trim());
        let envelope = envelope(&output);
        assert_eq!(
            (envelope["exit_code"].as_i64(), envelope["code"].as_str()),
            (Some(exit), Some(code)),
            "{case}: {envelope}"
        );
        let error = envelope["error"].as_str().expect("error");
        assert!(
            error.contains(&format!("the proxy 127.0.0.1:{port} ")) && error.contains(status),
            "{case}: {error}"
        );
        if exit == 3 {
            let asked = match credentials {
                true => "refused the credentials",
                false => "wants credentials",
            };
            assert!(error.contains(asked), "{case}: {error}");
        }
        let text = format!("{envelope}{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            !text.contains("proxy-secret") && !text.contains("unparsable"),
            "{case}: {text}"
        );
        let heads = heads.lock().unwrap().clone();
        let connects: Vec<_> = heads.iter().filter(|head| !head.is_empty()).collect();
        assert!(
            !connects.is_empty()
                && (connects.iter()).all(|head| {
                    head.starts_with("CONNECT repo.test:443 ")
                        && head
                            .to_ascii_lowercase()
                            .contains("proxy-authorization: basic ")
                            == credentials
                }),
            "{case}: {heads:?}"
        );
    }
}

/// The forms a proxy variable is written in each reach the proxy, which the
/// failure and the hint name by host and port, the hint with the forms to
/// write; a `NO_PROXY` entry that covers the repository sends it direct.
#[test]
fn each_form_of_a_proxy_variable_reaches_the_proxy() {
    let (project, home) = project();
    std::fs::write(
        project.path().join("raeva.toml"),
        "[[repositories]]\nid = \"corp\"\nurl = \"https://repo.test/maven/\"\n",
    )
    .expect("write raeva.toml");
    let answer = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
    let (port, heads) = tunnel_proxy(answer);
    let v6 = std::net::TcpListener::bind("[::1]:0").ok().map(|listener| {
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = rv_test_support::http::read_request_head_blocking(&mut stream);
                let _ = std::io::Write::write_all(&mut stream, answer);
            }
        });
        port
    });
    let mut forms = vec![
        (
            "HTTPS_PROXY",
            format!("http://127.0.0.1:{port}"),
            format!("127.0.0.1:{port}"),
        ),
        (
            "HTTPS_PROXY",
            format!("127.0.0.1:{port}"),
            format!("127.0.0.1:{port}"),
        ),
        (
            "HTTPS_PROXY",
            format!("http://127.0.0.1:{port}/"),
            format!("127.0.0.1:{port}"),
        ),
        (
            "HTTPS_PROXY",
            format!("http://proxy-user:proxy-secret@127.0.0.1:{port}"),
            format!("127.0.0.1:{port}"),
        ),
        (
            "https_proxy",
            format!("proxy%2Duser:proxy-secret@127.0.0.1:{port}"),
            format!("127.0.0.1:{port}"),
        ),
    ];
    forms.extend(v6.map(|port| {
        (
            "HTTPS_PROXY",
            format!("http://[::1]:{port}"),
            format!("[::1]:{port}"),
        )
    }));
    for (name, value, shown) in forms {
        let output = sync(&project, &home, &[(name, value.clone())]);
        let envelope = envelope(&output);
        let case = format!("{name}={value}");
        assert_eq!(envelope["exit_code"], 3, "{case}: {envelope}");
        let error = envelope["error"].as_str().expect("error");
        assert!(
            error.contains(&format!("the proxy {shown} answered 407")),
            "{case}: {error}"
        );
        let hints = envelope["hints"].to_string();
        let variable = if name == "https_proxy" {
            name.to_string()
        } else {
            named(name)
        };
        assert!(
            hints.contains(&format!(
                "The proxy is {shown} from {variable}; give it as http://host:port, or \
                 user:password@host:port with credentials, special characters percent-encoded"
            )),
            "{case}: {hints}"
        );
        let text = format!("{envelope}{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            !text.contains("proxy-secret") && !text.contains("unparsable"),
            "{case}: {text}"
        );
    }

    for (no_proxy, direct) in [
        ("repo.test", true),
        (".test", true),
        ("*.test", true),
        ("repo.test:443", true),
        ("example.org, *", true),
        ("example.org, repo.test:8443", false),
    ] {
        let before = heads.lock().unwrap().len();
        let output = sync(
            &project,
            &home,
            &[
                ("HTTPS_PROXY", format!("127.0.0.1:{port}")),
                ("NO_PROXY", no_proxy.to_string()),
            ],
        );
        let error = envelope(&output)["error"].to_string();
        let proxied = heads.lock().unwrap().len() > before;
        assert_eq!(proxied, !direct, "NO_PROXY={no_proxy}: {error}");
        assert_eq!(
            error.contains("the proxy "),
            !direct,
            "NO_PROXY={no_proxy}: {error}"
        );
    }
}

/// doctor names on each repository's row the proxy its requests go
/// through, the variable that set it and whether it answers, never the
/// proxy's credentials.
#[test]
fn doctor_names_the_proxy_of_each_repository() {
    let (project, home) = project();
    let proxy = library_proxy();
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };
    let live = proxy.addr().port();
    for (port, credentials, answers) in [
        (live, "proxy-user:proxy-secret@", "answers"),
        (closed, "", "does not answer"),
    ] {
        let mut command = raeva_command(project.path(), home.path());
        command.env(
            named("HTTP_PROXY"),
            format!("http://{credentials}127.0.0.1:{port}"),
        );
        let output = command
            .args(["--json", "doctor"])
            .output()
            .expect("run raeva");
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!printed.contains("proxy-secret"), "{printed}");
        let checks = envelope(&output)["data"]["checks"].clone();
        let corp = (checks.as_array().expect("checks").iter())
            .find(|check| {
                check["check"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("corp"))
            })
            .unwrap_or_else(|| panic!("no corp row: {printed}"))
            .clone();
        let note = format!(
            "through the proxy 127.0.0.1:{port} from {}, which {answers}",
            named("HTTP_PROXY")
        );
        assert!(
            corp["check"].as_str().expect("check").contains(&note),
            "{answers}: {printed}"
        );
    }
}
