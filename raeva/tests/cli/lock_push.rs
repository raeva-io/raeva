use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use rv_test_support::fixtures;
use rv_test_support::http::{Response, StubServer};
use serde_json::{Value, json};

use crate::common::{
    assert_status, assert_success, envelope, proxy_authorization, raeva_command, stderr,
    temp_project,
};

const TOKEN: &str = "rvt_test_token_9f8e7d6c5b4a";
const COMMIT: &str = "3f2a9c1e5b7d4f6a8c0e2b4d6f8a0c2e4b6d8f0a";

/// A project holding the reactor lock of `lock-golden/round-trip`.
fn project() -> (tempfile::TempDir, tempfile::TempDir) {
    let (project, home) = temp_project();
    fs::copy(
        fixtures::path("lock-golden/round-trip/raeva.lock"),
        project.path().join("raeva.lock"),
    )
    .unwrap();
    (project, home)
}

fn push(project: &Path, home: &Path, extra: &[&str]) -> Command {
    let mut command = raeva_command(project, home);
    command
        .env("RAEVA_RETRIES", "0")
        .args(["lock", "push", "--project", "payments", "--commit", COMMIT])
        .args(["--committed-at", "2026-11-20T10:14:03+01:00"])
        .args(extra);
    command
}

fn to_server(server: &StubServer, mut command: Command) -> Output {
    command
        .env("RAEVA_CLOUD_URL", format!("http://{}", server.addr()))
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .output()
        .unwrap()
}

fn assert_no_token(output: &Output) {
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(output)
    );
    assert!(!all.contains(TOKEN), "{all}");
}

fn answer(status: u16, body: Value) -> StubServer {
    StubServer::start(move |_| {
        Response::new(status, body.to_string()).header("Content-Type", "application/json")
    })
}

fn created() -> Value {
    json!({"id": "0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c", "created": true,
           "project": "payments", "commit": COMMIT, "branch": "main", "current": true,
           "url": "/orgs/acme/inventory/pushes/0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c"})
}

#[test]
fn offline_refuses_a_push_before_anything_is_sent() {
    let (project, home) = project();
    let server = answer(201, created());
    let output = to_server(
        &server,
        push(project.path(), home.path(), &["--json", "--offline"]),
    );
    assert_status(&output, 2, "lock push --offline");
    assert_eq!(envelope(&output)["code"], "USAGE");
    assert!(server.requests().is_empty());
    let output = push(project.path(), home.path(), &["--offline", "--dry-run"])
        .output()
        .unwrap();
    assert_success(&output, "an offline dry run");
}

#[test]
fn only_the_fields_of_the_answer_are_printed_and_an_answer_without_them_is_refused() {
    let (project, home) = project();
    let mut extra = created();
    extra["warnings"] = json!(["from the server"]);
    extra[TOKEN] = json!(1);
    let server = answer(201, extra);
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_success(&output, "lock push with extra fields");
    assert_no_token(&output);
    let data = &envelope(&output)["data"];
    let keys: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "branch", "commit", "created", "current", "id", "project", "url", "warnings"
        ]
    );
    assert_eq!(data["warnings"], json!([]));

    let server = answer(201, json!({"id": "x"}));
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_status(&output, 5, "an answer without its fields");
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "CLOUD");
    assert!(
        (envelope["error"].as_str().unwrap())
            .starts_with("raeva Cloud at 127.0.0.1 answered, but raeva cannot use the answer: "),
        "{envelope}"
    );
}

#[test]
fn the_token_is_hidden_from_the_first_message_and_checked_before_it_is_sent() {
    let (project, home) = project();
    let server = answer(201, created());
    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .args([
            "lock",
            "push",
            "--project",
            "p",
            "--commit",
            TOKEN,
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_status(&output, 2, "a token passed as the commit");
    assert_no_token(&output);

    let mut command = push(project.path(), home.path(), &["--json"]);
    command
        .env("RAEVA_CLOUD_URL", format!("http://{}", server.addr()))
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", format!("{TOKEN}\n"));
    let output = command.output().unwrap();
    assert_status(&output, 3, "a token with a line break");
    assert_eq!(envelope(&output)["code"], "CONFIG");
    assert!(server.requests().is_empty());
}

/// An argument clap refuses is quoted in its error, before any command
/// runs: the token given there too is hidden.
#[test]
fn a_token_given_as_an_argument_is_hidden_from_the_usage_error() {
    let (project, home) = project();
    for json in [&[][..], &["--json"]] {
        let output = push(project.path(), home.path(), json)
            .env("RAEVA_CLOUD_TOKEN", TOKEN)
            .arg(TOKEN)
            .output()
            .unwrap();
        assert_status(&output, 2, "the token as an argument");
        let said = match json {
            [] => stderr(&output),
            _ => envelope(&output)["error"].as_str().unwrap().to_string(),
        };
        assert!(said.contains("unexpected argument"), "{said}");
        assert_no_token(&output);
    }
    // Help quotes nothing typed, and shows a token's text as it is.
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_CLOUD_TOKEN", "--allow-missing-checksums")
        .args(["sync", "--help"])
        .output()
        .unwrap();
    assert_success(&output, "sync --help");
    assert!(String::from_utf8_lossy(&output.stdout).contains("--allow-missing-checksums"));
    // Also the help raeva prints, to stderr, for a command group alone.
    let output = raeva_command(project.path(), home.path())
        .env("RAEVA_CLOUD_TOKEN", "Inspect, compare or verify raeva.lock")
        .arg("lock")
        .output()
        .unwrap();
    assert_status(&output, 2, "raeva lock");
    assert!(
        stderr(&output).contains("Inspect, compare or verify raeva.lock"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_dry_run_prints_every_platform_module_and_package_and_sends_nothing() {
    let (project, home) = project();
    let output = push(
        project.path(),
        home.path(),
        &[
            "--branch",
            "feature/x",
            "--default-branch",
            "main",
            "--dry-run",
        ],
    )
    .output()
    .unwrap();
    assert_success(&output, "lock push --dry-run");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let lock = fs::read(project.path().join("raeva.lock")).unwrap();
    assert_eq!(document["format"], 1);
    assert_eq!(document["project"], "payments");
    assert_eq!(document["commit"], COMMIT);
    assert_eq!(document["committed_at"], "2026-11-20T09:14:03Z");
    assert_eq!(document["branch"], "feature/x");
    assert_eq!(document["default_branch"], "main");
    assert_eq!(
        document["lock_sha256"],
        crate::common::sha256_hex(&lock).as_str()
    );
    let platforms: Vec<&str> = (document["platforms"].as_array().unwrap().iter())
        .map(|platform| platform["platform"].as_str().unwrap())
        .collect();
    assert_eq!(platforms, ["linux-x86_64", "windows-x86_64"]);
    let app = &document["platforms"][0]["modules"][1];
    assert_eq!(app["path"], "app/pom.xml");
    assert_eq!(
        app["packages"],
        json!([
            {"group": "org.golden", "artifact": "core", "version": "1.1", "type": "jar",
             "kind": "dependency", "scope": "compile", "direct": true,
             "sha256": "da046b16d5e771f0135be2a01a91443d90debda6c64fe2042da4acb2d26650da",
             "repositories": ["fixture"]},
            {"group": "org.golden", "artifact": "lib", "version": "1.0", "type": "jar",
             "kind": "dependency", "scope": "compile", "direct": true,
             "sha256": "4ffa4d7c06816bb0e0dc7f963d299d53c3a089479ebac9287352a57ba413f533",
             "repositories": ["fixture"]},
            {"group": "org.golden", "artifact": "util", "version": "2.0", "type": "jar",
             "kind": "dependency", "scope": "compile", "direct": false,
             "sha256": "3456df58290b25826033531eceebf7855222c7267574c739d1e95aa9e7889ae5",
             "repositories": ["fixture"]},
            {"group": "org.golden.reactor", "artifact": "api", "version": "2.0", "type": "jar",
             "kind": "module", "scope": "compile", "direct": true, "repositories": []},
        ])
    );
    // No URL of a repository leaves the machine.
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("repository/"), "{text}");
    assert!(!text.contains("://"), "{text}");
}

#[test]
fn a_push_posts_the_document_with_the_token_and_prints_the_answer() {
    let (project, home) = project();
    let server = answer(
        201,
        json!({"id": "0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c", "created": true,
               "project": "payments", "commit": COMMIT, "branch": "main", "current": true,
               "url": "/orgs/acme/inventory/pushes/0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c"}),
    );
    let output = to_server(
        &server,
        push(project.path(), home.path(), &["--json", "--branch", "main"]),
    );
    assert_success(&output, "lock push");
    assert_no_token(&output);
    let data = &envelope(&output)["data"];
    assert_eq!(data["id"], "0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c");
    assert_eq!(data["current"], true);
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/orgs/acme/inventory/pushes");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_sized(request);
    let sent: Value = serde_json::from_slice(&request.body).unwrap();
    assert!(sent.get("default_branch").is_none(), "{sent}");
    let dry = push(
        project.path(),
        home.path(),
        &["--branch", "main", "--dry-run"],
    )
    .output()
    .unwrap();
    assert_eq!(sent, serde_json::from_slice::<Value>(&dry.stdout).unwrap());
}

#[test]
fn a_repeat_says_the_snapshot_was_already_stored() {
    let (project, home) = project();
    let server = answer(
        200,
        json!({"id": "0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c", "created": false,
               "project": "payments", "commit": COMMIT, "branch": "main", "current": false,
               "url": "/orgs/acme/inventory/pushes/0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c"}),
    );
    let output = to_server(
        &server,
        push(project.path(), home.path(), &["--branch", "main"]),
    );
    assert_success(&output, "lock push");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(&output)
    );
    assert!(text.contains("already stored"), "{text}");
    assert!(text.contains("not current on main"), "{text}");
    assert!(
        text.contains("/orgs/acme/inventory/pushes/0193b0d2"),
        "{text}"
    );
}

#[test]
fn a_refused_token_is_an_auth_error_that_names_the_scope() {
    let (project, home) = project();
    for status in [401, 403] {
        let server = answer(status, json!({"error": "forbidden"}));
        let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
        assert_status(&output, 3, "lock push refused");
        assert_no_token(&output);
        let envelope = envelope(&output);
        assert_eq!(envelope["code"], "AUTH");
        assert!(
            envelope["hints"][0]
                .as_str()
                .unwrap()
                .contains("write:inventory"),
            "{envelope}"
        );
    }
}

#[test]
fn a_refused_document_shows_the_server_message_on_one_short_line() {
    let (project, home) = project();
    let long = format!("modules[1].path breaks its rule\n{}", "x".repeat(1000));
    let server = answer(422, json!({"error": long, "code": "invalid_document"}));
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_status(&output, 5, "lock push 422");
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "CLOUD");
    let error = envelope["error"].as_str().unwrap();
    assert!(error.contains("HTTP 422 invalid_document"), "{error}");
    assert!(error.contains("modules[1].path breaks its rule"), "{error}");
    assert!(!error.contains('\n'), "{error}");
    assert!(error.len() < 500, "{error}");
}

#[test]
fn a_server_failure_exits_with_the_resolution_status_and_a_busy_one_as_network() {
    let (project, home) = project();
    let server = answer(500, json!({"error": "internal error"}));
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_status(&output, 5, "lock push 500");
    assert_eq!(envelope(&output)["code"], "CLOUD");

    let server = answer(503, json!({"error": "service unavailable; retry later"}));
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_status(&output, 4, "lock push 503");
    assert_eq!(envelope(&output)["code"], "NETWORK");
    assert_no_token(&output);
}

/// A proxy's 407 to the tunnel is `PROXY_AUTH`, exit 3; another refusal
/// of the tunnel is `NETWORK`, exit 4. Neither reached Cloud, and the hint
/// names the proxy without its credentials.
#[test]
fn a_proxy_refusing_the_tunnel_is_proxy_auth_only_for_a_407() {
    let (project, home) = project();
    for (status, code, exit, hint) in [
        (
            407,
            "PROXY_AUTH",
            3,
            "The proxy is 127.0.0.1:{port} from HTTPS_PROXY; give it as",
        ),
        (
            502,
            "NETWORK",
            4,
            "raeva connects through the proxy 127.0.0.1:{port} from HTTPS_PROXY; check that it \
             lets connections to cloud.test through",
        ),
    ] {
        let proxy = StubServer::start(move |_| Response::new(status, ""));
        let port = proxy.addr().port();
        let output = push(project.path(), home.path(), &["--json"])
            .env("RAEVA_CLOUD_URL", "https://cloud.test")
            .env("RAEVA_CLOUD_ORG", "acme")
            .env("RAEVA_CLOUD_TOKEN", TOKEN)
            .env("HTTPS_PROXY", format!("u:proxy-pass-1234@127.0.0.1:{port}"))
            .output()
            .unwrap();
        assert_status(
            &output,
            exit,
            &format!("lock push via a proxy answering {status}"),
        );
        let envelope = envelope(&output);
        assert_eq!(envelope["code"], code, "{status}");
        assert!(
            (envelope["error"].as_str().unwrap())
                .starts_with("could not reach raeva Cloud at cloud.test: "),
            "{envelope}"
        );
        // Windows reads the variable under either spelling of its name.
        assert!(
            (envelope["hints"][0].as_str().unwrap().to_lowercase())
                .starts_with(&hint.replace("{port}", &port.to_string()).to_lowercase()),
            "{envelope}"
        );
        assert!(proxy.requests()[0].method == "CONNECT", "{status}");
        assert_no_token(&output);
        assert!(!format!("{output:?}").contains("proxy-pass"), "{envelope}");
    }
}

/// A server that answers every request with `answer`, as written, once
/// it has read the request's body, then closes the connection; and the
/// request heads it read.
fn raw_server(
    answer: &'static [u8],
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let heads: std::sync::Arc<std::sync::Mutex<Vec<String>>> = std::sync::Arc::default();
    let seen = std::sync::Arc::clone(&heads);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let Some(head) = rv_test_support::http::read_request_head_blocking(&mut stream) else {
                continue;
            };
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let end = text.find("\r\n\r\n").unwrap() + 4;
            let length: usize = (text.lines())
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            let mut rest = vec![0; length.saturating_sub(head.len() - end)];
            let _ = stream.read_exact(&mut rest);
            let _ = stream.write_all(answer);
        }
    });
    (addr, heads)
}

/// hyper-util reads a 407 to the tunnel only in an HTTP/1.1 answer; one
/// over HTTP/1.0 is still the proxy asking for credentials.
#[test]
fn a_proxy_407_over_http_1_0_is_proxy_auth() {
    // `u:proxy-pass-1234`, the test's own credentials.
    const PROXY_BASIC: &str = "Basic dTpwcm94eS1wYXNzLTEyMzQ=";
    let (project, home) = project();
    let (proxy, heads) = raw_server(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n");
    let output = push(project.path(), home.path(), &["--json"])
        .env("RAEVA_CLOUD_URL", "https://cloud.test")
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .env(
            "HTTPS_PROXY",
            format!("u:proxy-pass-1234@127.0.0.1:{}", proxy.port()),
        )
        .output()
        .unwrap();
    // The proxy is asked again, as a download asks it: two tunnels to
    // Cloud, each with the credentials HTTPS_PROXY gives.
    let heads = heads.lock().unwrap().clone();
    let asked: Vec<_> = (heads.iter())
        .map(|head| {
            (
                head.lines().next().unwrap_or_default(),
                proxy_authorization(head),
            )
        })
        .collect();
    assert_eq!(
        asked,
        [("CONNECT cloud.test:443 HTTP/1.1", Some(PROXY_BASIC)); 2],
        "{output:?}"
    );
    for secret in ["proxy-pass", "dTpwcm94eS1wYXNz"] {
        assert!(!format!("{output:?}").contains(secret), "{output:?}");
    }
    assert_status(
        &output,
        3,
        "lock push via a proxy answering 407 over HTTP/1.0",
    );
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "PROXY_AUTH", "{envelope}");
    assert!(
        (envelope["hints"][0].as_str().unwrap().to_lowercase()).starts_with(
            &format!(
                "The proxy is 127.0.0.1:{} from HTTPS_PROXY; give it as",
                proxy.port()
            )
            .to_lowercase()
        ),
        "{envelope}"
    );
    assert_no_token(&output);
}

/// A 2xx whose body breaks off reached Cloud, which may have stored the
/// push: a network failure, safe to repeat.
#[test]
fn a_success_whose_body_breaks_off_is_a_network_failure_safe_to_repeat() {
    let (project, home) = project();
    let (server, _) = raw_server(
        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{\"id\": \"0193",
    );
    let output = push(project.path(), home.path(), &["--json"])
        .env("RAEVA_CLOUD_URL", format!("http://{server}"))
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_status(&output, 4, "lock push whose answer breaks off");
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "NETWORK", "{envelope}");
    assert_eq!(
        envelope["error"],
        "raeva Cloud at 127.0.0.1 answered, but its answer broke off: connection closed before \
         the whole response arrived",
        "{envelope}"
    );
    assert_eq!(
        envelope["hints"][0], "The push is safe to repeat",
        "{envelope}"
    );
    assert_no_token(&output);
}

/// A certificate refusal never reached Cloud either: `TLS`, exit 3, with
/// where the certificate's CA goes.
#[test]
fn a_refused_certificate_did_not_reach_cloud() {
    let (project, home) = project();
    let (address, server) =
        rv_test_support::tls::reject_one_handshake(rv_test_support::tls::BAD_CERTIFICATE);
    let output = push(project.path(), home.path(), &["--json"])
        .env("RAEVA_CLOUD_URL", format!("https://{address}"))
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .output()
        .unwrap();
    server.join().unwrap();
    assert_status(&output, 3, "lock push refused in the TLS handshake");
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "TLS");
    assert!(
        (envelope["error"].as_str().unwrap())
            .starts_with("could not reach raeva Cloud at 127.0.0.1: TLS failed: "),
        "{envelope}"
    );
    assert!(
        (envelope["hints"][0].as_str().unwrap())
            .starts_with("If the server certificate is not trusted, "),
        "{envelope}"
    );
    assert_no_token(&output);
}

/// Each refusal comes before anything is sent: the stub is the URL, or the
/// proxy of a URL that is not this machine's, of every case that names one,
/// and receives the one push the same settings send once they are valid.
#[test]
fn nothing_is_sent_without_https_a_token_a_url_or_an_org() {
    let (project, home) = project();
    let server = answer(201, created());
    let stub = format!("http://{}", server.addr());
    let cases: [(&[(&str, &str)], &str); 5] = [
        (
            &[
                ("RAEVA_CLOUD_URL", &stub),
                ("RAEVA_CLOUD_ORG", "acme"),
                ("RAEVA_CLOUD_TOKEN", "x"),
            ],
            "too few for a raeva Cloud API token",
        ),
        (
            &[
                ("RAEVA_CLOUD_URL", "http://cloud.example"),
                ("RAEVA_CLOUD_ORG", "acme"),
                ("RAEVA_CLOUD_TOKEN", TOKEN),
            ],
            "must use https",
        ),
        (
            &[("RAEVA_CLOUD_URL", &stub), ("RAEVA_CLOUD_ORG", "acme")],
            "RAEVA_CLOUD_TOKEN is not set",
        ),
        (
            &[("RAEVA_CLOUD_ORG", "acme"), ("RAEVA_CLOUD_TOKEN", TOKEN)],
            "no raeva Cloud URL",
        ),
        (
            &[("RAEVA_CLOUD_URL", &stub), ("RAEVA_CLOUD_TOKEN", TOKEN)],
            "no raeva Cloud org",
        ),
    ];
    let via_stub = |command: &mut Command| {
        let proxy = server.addr().to_string();
        command.env("HTTP_PROXY", &proxy).env("HTTPS_PROXY", &proxy);
    };
    for (env, expected) in cases {
        let mut command = push(project.path(), home.path(), &["--json"]);
        via_stub(&mut command);
        command.envs(env.iter().copied());
        let output = command.output().unwrap();
        assert_status(&output, 3, expected);
        let envelope = envelope(&output);
        assert_eq!(envelope["code"], "CONFIG");
        assert!(
            envelope["error"].as_str().unwrap().contains(expected),
            "{envelope}"
        );
        if expected.starts_with("no raeva Cloud") {
            let user_config = home.path().join("config.toml");
            assert!(
                (envelope["error"].as_str().unwrap())
                    .ends_with(&format!("of the user config {}", user_config.display())),
                "{envelope}"
            );
        }
        assert_no_token(&output);
        assert!(server.requests().is_empty(), "{expected}");
    }
    let mut command = push(project.path(), home.path(), &["--json"]);
    via_stub(&mut command);
    let output = to_server(&server, command);
    assert_success(&output, "lock push with valid settings");
    assert_eq!(server.requests().len(), 1);
}

/// A push to this machine goes to it directly: a proxy of settings.xml,
/// which carries the push to any other host, never receives it.
#[test]
fn a_push_to_this_machine_goes_through_no_proxy() {
    let (project, home) = project();
    let server = answer(201, created());
    let proxy = StubServer::start(|_| Response::new(502, ""));
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><proxies><proxy><id>p</id><active>true</active><protocol>http</protocol>\
             <host>127.0.0.1</host><port>{}</port></proxy></proxies></settings>",
            proxy.addr().port()
        ),
    )
    .unwrap();
    let output = to_server(&server, push(project.path(), home.path(), &["--json"]));
    assert_success(&output, "lock push to 127.0.0.1 with a settings.xml proxy");
    assert_eq!(server.requests().len(), 1);
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());

    let output = push(project.path(), home.path(), &["--json"])
        .env("RAEVA_CLOUD_URL", "https://cloud.test")
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_status(&output, 4, "lock push to another host through the proxy");
    assert_eq!(proxy.requests()[0].method, "CONNECT");
}

/// A proxy host that is not a host name or an IP address is refused before
/// anything is sent, without being shown: with a `\`, a URL parser would
/// read the text before it as the host and the default port as the port.
#[test]
fn a_proxy_host_that_is_no_host_is_refused() {
    let (project, home) = project();
    let proxy = StubServer::start(|_| Response::new(502, ""));
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    for host in ["127.0.0.1\\x", "127.0.0.1 x", "proxy%2eexample"] {
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><proxies><proxy><id>p</id><active>true</active>\
                 <protocol>https</protocol><host>{host}</host><port>{}</port>\
                 <username>u</username><password>proxy-pass-1234</password></proxy>\
                 </proxies></settings>",
                proxy.addr().port()
            ),
        )
        .unwrap();
        let output = push(project.path(), home.path(), &["--json"])
            .env("RAEVA_CLOUD_URL", "https://cloud.test")
            .env("RAEVA_CLOUD_ORG", "acme")
            .env("RAEVA_CLOUD_TOKEN", TOKEN)
            .output()
            .unwrap();
        assert_status(&output, 3, host);
        let envelope = envelope(&output);
        assert_eq!(envelope["code"], "REPOSITORY_CONFIG", "{host}: {envelope}");
        let error = envelope["error"].as_str().unwrap();
        assert!(error.contains("proxy host"), "{host}: {error}");
        assert!(
            !error.contains(host) && !error.contains("proxy-pass"),
            "{error}"
        );
    }
    assert!(proxy.requests().is_empty());
}

/// The token is hidden from the server's message in the retry note and the
/// error, whatever text it holds, a `${...}` shape too.
#[test]
fn a_token_the_server_echoes_is_hidden_whatever_its_shape() {
    let (project, home) = project();
    let token = "${abcdefghijklmnopqr}";
    let answered = std::sync::atomic::AtomicUsize::new(0);
    let server = StubServer::start(move |_| {
        let body = json!({"error": format!("refused {token} here")}).to_string();
        match answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => Response::new(503, body).header("Retry-After", "1"),
            _ => Response::new(403, body),
        }
        .header("Content-Type", "application/json")
    });
    let mut command = push(project.path(), home.path(), &[]);
    command
        .env("RAEVA_RETRIES", "1")
        .env("RAEVA_CLOUD_URL", format!("http://{}", server.addr()))
        .env("RAEVA_CLOUD_ORG", "acme")
        .env("RAEVA_CLOUD_TOKEN", token);
    let output = command.output().unwrap();
    assert_status(&output, 3, "lock push refused twice");
    assert_eq!(server.requests().len(), 2);
    let text = stderr(&output);
    assert!(text.contains("Retrying the push"), "{text}");
    assert!(text.contains("refused *** here"), "{text}");
    assert!(!text.contains("abcdefghijklmnopqr"), "{text}");
}

/// raeva.toml names the org, and the URL only where the user named its
/// origin outside the checkout: a cloned project never chooses where the
/// token goes.
#[test]
fn the_cloud_table_of_raeva_toml_names_the_url_and_org() {
    let (project, home) = project();
    let server = answer(201, created());
    let other = answer(201, created());
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[cloud]\nurl = \"http://{}/\"\norg = \"from-toml\"\n",
            server.addr()
        ),
    )
    .unwrap();
    let user_config = home.path().join("config.toml");
    let run = || {
        push(project.path(), home.path(), &[])
            .env("RAEVA_CLOUD_TOKEN", TOKEN)
            .output()
            .unwrap()
    };
    let refused = |output: &Output, named: &str| {
        assert_status(output, 3, "a URL only raeva.toml names");
        let said = stderr(output);
        assert!(
            said.contains(&format!("http://{}", server.addr())),
            "{said}"
        );
        assert!(said.contains(named), "{said}");
        assert!(said.contains("RAEVA_CLOUD_URL"), "{said}");
        assert_no_token(output);
        assert!(server.requests().is_empty() && other.requests().is_empty());
    };
    refused(&run(), "nor the user config names one");
    // Another origin in the user config: another port, or the same port by
    // another host name.
    for user in [
        format!("http://{}/", other.addr()),
        format!("http://localhost:{}/", server.addr().port()),
    ] {
        fs::write(&user_config, format!("[cloud]\nurl = \"{user}\"\n")).unwrap();
        refused(&run(), user.trim_end_matches('/'));
    }
    // The same origin, by another path and the explicit default case.
    fs::write(
        &user_config,
        format!("[cloud]\nurl = \"HTTP://{}/elsewhere\"\n", server.addr()),
    )
    .unwrap();
    assert_success(&run(), "lock push to the origin the user config names");
    assert_eq!(server.requests().len(), 1);
    assert_eq!(
        server.requests()[0].path,
        "/orgs/from-toml/inventory/pushes"
    );
    assert!(server.requests()[0].header("authorization").is_some());
    // RAEVA_CLOUD_URL or --url chooses the origin themselves.
    fs::remove_file(&user_config).unwrap();
    let output = push(project.path(), home.path(), &[])
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .env("RAEVA_CLOUD_URL", format!("http://{}", other.addr()))
        .output()
        .unwrap();
    assert_success(&output, "lock push to RAEVA_CLOUD_URL");
    let url = format!("http://{}", other.addr());
    let output = push(project.path(), home.path(), &["--url", &url])
        .env("RAEVA_CLOUD_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_success(&output, "lock push to --url");
    assert_eq!((server.requests().len(), other.requests().len()), (1, 2));
    // A token never goes over plain http to another machine, wherever the
    // URL comes from.
    fs::write(&user_config, "[cloud]\nurl = \"http://cloud.example/\"\n").unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        "[cloud]\nurl = \"http://cloud.example/\"\norg = \"from-toml\"\n",
    )
    .unwrap();
    assert_status(&run(), 3, "must use https");
    // Another key in the table is refused, as in every table.
    fs::write(
        project.path().join("raeva.toml"),
        "[cloud]\ntoken = \"x\"\n",
    )
    .unwrap();
    let output = push(project.path(), home.path(), &["--dry-run"])
        .output()
        .unwrap();
    assert_status(&output, 3, "unknown [cloud] key");
}

#[test]
fn bad_names_are_refused_before_anything_is_read() {
    let (project, home) = project();
    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .args([
            "lock",
            "push",
            "--project",
            "Payments",
            "--commit",
            COMMIT,
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_status(&output, 2, "bad project");
    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .args([
            "lock",
            "push",
            "--project",
            "p",
            "--commit",
            "HEAD",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_status(&output, 2, "bad commit");
    // An empty default branch, as a CI expression that expanded to nothing
    // gives, is refused rather than left out.
    let output = push(
        project.path(),
        home.path(),
        &["--default-branch", "", "--dry-run"],
    )
    .output()
    .unwrap();
    assert_status(&output, 2, "empty default branch");
    assert!(
        stderr(&output).contains("--default-branch"),
        "{}",
        stderr(&output)
    );
    let output = push(
        project.path(),
        home.path(),
        &["--default-branch", "a..b", "--dry-run"],
    )
    .output()
    .unwrap();
    assert_status(&output, 2, "bad default branch");
    assert!(
        stderr(&output).contains("--default-branch"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_lock_value_cloud_does_not_take_is_refused_before_sending_even_in_a_dry_run() {
    let (project, home) = project();
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    let long = format!("{}/pom.xml", "deep".repeat(130));
    fs::write(
        project.path().join("raeva.lock"),
        lock.replace("\"app/pom.xml\"", &format!("\"{long}\"")),
    )
    .unwrap();
    let server = answer(201, created());
    for extra in [&["--json", "--dry-run"][..], &["--json"]] {
        let output = to_server(&server, push(project.path(), home.path(), extra));
        assert_status(&output, 5, "lock push of a long module path");
        let error = envelope(&output)["error"].as_str().unwrap().to_string();
        assert!(error.contains("module path"), "{error}");
        assert!(error.contains("nothing was sent"), "{error}");
    }
    assert!(server.requests().is_empty());
}

/// Every repository id of a file is sent, or the push is refused before
/// anything is sent: Cloud takes at most 16 per package.
#[test]
fn more_repository_ids_than_cloud_takes_are_refused_not_cut() {
    let (project, home) = project();
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    let line = "./app/repository/\\tfixture\n";
    assert!(lock.contains(line));
    let ids = |count: usize| -> String {
        (1..=count)
            .map(|n| format!("./app/repository/\\tr{n:02}\n"))
            .collect()
    };
    fs::write(
        project.path().join("raeva.lock"),
        lock.replace(line, &format!("{line}{}", ids(15))),
    )
    .unwrap();
    let output = push(project.path(), home.path(), &["--dry-run"])
        .output()
        .unwrap();
    assert_success(&output, "a dry run with 16 repository ids");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let core = &document["platforms"][0]["modules"][1]["packages"][0];
    assert_eq!(core["artifact"], "core");
    assert_eq!(core["repositories"].as_array().unwrap().len(), 16);

    fs::write(
        project.path().join("raeva.lock"),
        lock.replace(line, &format!("{line}{}", ids(16))),
    )
    .unwrap();
    let server = answer(201, created());
    for extra in [&["--json", "--dry-run"][..], &["--json"]] {
        let output = to_server(&server, push(project.path(), home.path(), extra));
        assert_status(&output, 5, "lock push with 17 repository ids");
        let error = envelope(&output)["error"].as_str().unwrap().to_string();
        assert!(error.contains("17 repository ids"), "{error}");
        assert!(error.contains("org.golden:core"), "{error}");
        assert!(error.contains("nothing was sent"), "{error}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_timed_out_push_that_asks_for_a_long_wait_is_not_retried() {
    let (project, home) = project();
    let server = StubServer::start(|_| {
        Response::new(408, json!({"code": "request_timeout"}).to_string())
            .header("Content-Type", "application/json")
            .header("Retry-After", "301")
    });
    let mut command = push(project.path(), home.path(), &["--json"]);
    command.env("RAEVA_RETRIES", "1");
    let output = to_server(&server, command);
    assert_status(&output, 4, "lock push 408 with a long Retry-After");
    assert_eq!(envelope(&output)["code"], "NETWORK");
    assert_eq!(server.requests().len(), 1);
}

/// The push went out with a Content-Length that matches its body, not
/// chunked: raeva Cloud sizes what it holds for a push of unknown length
/// for its largest body.
fn assert_sized(request: &rv_test_support::http::Request) {
    assert_eq!(
        request.header("content-length"),
        Some(request.body.len().to_string().as_str())
    );
    assert_eq!(request.header("transfer-encoding"), None);
}

#[test]
fn a_timed_out_push_is_sent_again_with_its_length() {
    let (project, home) = project();
    let answered = std::sync::atomic::AtomicUsize::new(0);
    let server = StubServer::start(move |_| {
        match answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => Response::new(
                408,
                json!({"error": "the request took longer than 120 seconds",
                       "code": "request_timeout"})
                .to_string(),
            )
            .header("Retry-After", "1"),
            _ => Response::new(201, created().to_string()),
        }
        .header("Content-Type", "application/json")
    });
    let mut command = push(project.path(), home.path(), &["--json"]);
    command.env("RAEVA_RETRIES", "1");
    let output = to_server(&server, command);
    assert_success(&output, "lock push after a 408");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].body, requests[1].body);
    requests.iter().for_each(assert_sized);
}

#[test]
fn a_committer_time_ahead_of_the_server_is_not_retried() {
    let (project, home) = project();
    let server = answer(
        422,
        json!({"error": "committed_at: the committer time is more than 5 minutes ahead of \
                         the server's clock; a commit made on a fast clock can be pushed once \
                         the server's clock passes it",
               "code": "invalid_document"}),
    );
    let mut command = push(project.path(), home.path(), &["--json"]);
    command.env("RAEVA_RETRIES", "3");
    let output = to_server(&server, command);
    assert_status(&output, 5, "lock push 422");
    assert_eq!(server.requests().len(), 1);
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "CLOUD");
    assert!(
        envelope["hints"][0]
            .as_str()
            .unwrap()
            .contains("clock of the machine that made the commit"),
        "{envelope}"
    );
}

#[test]
fn a_push_may_take_longer_than_the_network_timeout() {
    let (project, home) = project();
    let server = StubServer::start(|_| {
        Response::new(201, created().to_string())
            .header("Content-Type", "application/json")
            .delayed(std::time::Duration::from_secs(2))
    });
    let mut command = push(project.path(), home.path(), &["--json"]);
    command.env("RAEVA_TIMEOUT", "1");
    let output = to_server(&server, command);
    assert_success(&output, "lock push past RAEVA_TIMEOUT");
}

#[test]
fn without_committed_at_the_time_comes_from_git() {
    let (project, home) = project();
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(project.path())
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_COMMITTER_DATE", "2026-11-20T10:14:03+01:00")
            .env("GIT_AUTHOR_DATE", "2026-11-19T00:00:00Z")
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        return; // no git on this machine
    };
    assert!(init.status.success());
    for args in [
        &["add", "raeva.lock"][..],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-qm",
            "lock",
        ],
    ] {
        assert!(git(args).unwrap().status.success(), "git {args:?}");
    }
    let head = git(&["rev-parse", "HEAD"]).unwrap();
    let head = String::from_utf8(head.stdout).unwrap().trim().to_string();
    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .args([
            "lock",
            "push",
            "--project",
            "p",
            "--commit",
            &head,
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_success(&output, "lock push from git");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["committed_at"], "2026-11-20T09:14:03Z");

    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .args([
            "lock",
            "push",
            "--project",
            "p",
            "--commit",
            &"0".repeat(40),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_status(&output, 2, "unknown commit");
    assert!(
        stderr(&output).contains("--committed-at"),
        "{}",
        stderr(&output)
    );

    // An annotated tag names the commit, but is another object: its id is
    // no commit id.
    let tag = git(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "tag",
        "-a",
        "v1",
        "-m",
        "v1",
    ])
    .unwrap();
    assert!(tag.status.success());
    let tag = git(&["rev-parse", "v1"]).unwrap();
    let tag = String::from_utf8(tag.stdout).unwrap().trim().to_string();
    assert_ne!(tag, head);
    let mut command = raeva_command(project.path(), home.path());
    let output = command
        .args(["lock", "push", "--project", "p", "--commit", &tag])
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_status(&output, 2, "an annotated tag's id as the commit");
    let text = stderr(&output);
    assert!(text.contains(&head), "{text}");
    assert!(output.stdout.is_empty());
}

fn cloud(server: &StubServer, args: &[&str]) -> Output {
    let (project, home) = temp_project();
    let mut command = raeva_command(project.path(), home.path());
    command.env("RAEVA_RETRIES", "0").arg("cloud").args(args);
    let output = to_server(server, command);
    assert_no_token(&output);
    output
}

fn hit(version: &str, id: &str) -> Value {
    json!({"project":"payments", "branch":"main", "commit":COMMIT, "push_id":id,
           "current":true, "committed_at":"2026-11-20T09:14:03Z", "platform":"linux-x86_64",
           "module":{"path":"service/pom.xml", "group":"org.example", "artifact":"service", "version":"1"},
           "group":"org.example", "artifact":"lib", "version":version, "type":"jar", "kind":"dependency",
           "scope":"runtime", "direct":false})
}

#[test]
fn cloud_versions_counts_projects_once_across_versions() {
    let server = StubServer::start(|request| {
        assert!(request.path.contains("/inventory/versions?"));
        assert!(request.path.contains("group=g&artifact=a"));
        let row = |project, version| {
            json!({"project":project, "version":version,
            "modules":3, "kinds":["dependency"], "direct":false, "push_id":"id"})
        };
        let data = json!({"matches":[row("jobs","1"), row("jobs","2"), row("api","3")]});
        Response::new(200, data.to_string())
    });
    let out = cloud(&server, &["versions", "g:a", "--target", "3", "--json"]);
    assert_success(&out, "versions");
    let data: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(data["data"]["remaining_on_page"], 1);
    assert_eq!(data["data"]["matches"].as_array().unwrap().len(), 3);
    let out = cloud(&server, &["versions", "g:a", "--json"]);
    assert_success(&out, "versions without a target");
    let data: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(data["data"]["remaining_on_page"].is_null());
    let bad = cloud(&server, &["versions", "g:a:3"]);
    assert!(!bad.status.success());
}

#[test]
fn cloud_name_search_identifies_the_package_and_reports_file_details() {
    let server = StubServer::start(|request| {
        let data = if request.path.ends_with("/projects") {
            json!({"projects":[]})
        } else {
            let mut row = hit("1", "a");
            row["sha256"] = json!("ab".repeat(32));
            row["repository_ids"] = json!(["central"]);
            json!({"matches":[row]})
        };
        Response::new(200, data.to_string())
    });
    let out = cloud(&server, &["find", "lib"]);
    assert_success(&out, "find by name");
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("org.example:lib:1")
    );
    assert!(
        server
            .requests()
            .iter()
            .any(|request| request.path.contains("q=lib"))
    );
    let out = cloud(&server, &["find", "lib", "--json"]);
    let data = &envelope(&out)["data"]["matches"][0];
    assert_eq!(data["sha256"], "ab".repeat(32));
    assert_eq!(data["repository_ids"], json!(["central"]));
}

#[test]
fn cloud_find_filters_prefixes_and_reports_missing_heads_even_outside_a_project() {
    let server = StubServer::start(|request| {
        let data = if request.path.ends_with("/projects") {
            json!({"projects":[
              {"name":"payments","branches":["main"],"default_branch":"main","created_at":"2026-11-19T12:00:00Z",
               "current":{"commit":COMMIT,"push_id":"b","committed_at":"2026-11-20T09:14:03Z"}},
              {"name":"webhooks","branches":["feature"],"created_at":"2026-11-19T12:00:00Z","current":null}
            ]})
        } else if request.path.contains("cursor=next") {
            json!({"matches":[hit("1","b")],"truncated":false})
        } else {
            json!({"matches":[hit("10","a")],"truncated":true,"next_cursor":"next"})
        };
        Response::new(200, data.to_string())
    });
    let out = cloud(&server, &["find", "org.example:lib:1", "--json"]);
    assert_success(&out, "find");
    let data = &envelope(&out)["data"];
    assert_eq!(data["matches"].as_array().unwrap().len(), 1);
    assert_eq!(data["matches"][0]["push_id"], "b");
    assert_eq!(data["coverage"]["known_projects"], 2);
    assert_eq!(data["coverage"]["missing"], json!(["webhooks"]));
    for req in server.requests() {
        if req.path.contains("/search?") {
            assert!(req.path.contains("&exact_version=1&"), "{}", req.path);
        }
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
    }
    let human = cloud(&server, &["find", "org.example:lib:2"]);
    assert_success(&human, "no exact match");
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        text.contains("No matches") && text.contains("webhooks"),
        "{text}"
    );
}

#[test]
fn cloud_find_bounds_pages_when_an_older_server_ignores_exact_version() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let server = StubServer::start(move |_| {
        let n = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let page = if n == 20 {
            json!({"matches":[hit("1","b")],"truncated":false})
        } else {
            json!({"matches":[hit("10","a")],"next_cursor":n.to_string(),"truncated":true})
        };
        Response::new(200, page.to_string())
    });
    let out = cloud(
        &server,
        &[
            "find",
            "org.example:lib:1",
            "--history",
            "--limit",
            "1",
            "--json",
        ],
    );
    assert_success(&out, "bounded search");
    let data = &envelope(&out)["data"];
    assert_eq!(data["matches"], json!([]));
    assert_eq!(data["truncated"], true);
    assert_eq!(data["next_cursor"], server.requests().len().to_string());
}

#[test]
fn cloud_find_never_hides_extra_results_or_pagination_errors() {
    let server = StubServer::start(|r| {
        let data = if r.path.contains("limit=1&") || r.path.ends_with("limit=1") {
            json!({"matches":[hit("1","a")],"truncated":true,"next_cursor":"next"})
        } else {
            json!({"matches":[hit("1","a"),hit("2","b")],"truncated":false})
        };
        Response::new(200, data.to_string())
    });
    let out = cloud(
        &server,
        &[
            "find",
            "org.example:lib",
            "--history",
            "--limit",
            "1",
            "--json",
        ],
    );
    assert_success(&out, "limited result");
    let data = &envelope(&out)["data"];
    assert_eq!(data["matches"].as_array().unwrap().len(), 1);
    assert_eq!(data["truncated"], true);
    assert_eq!(data["next_cursor"], "next");
    assert_eq!(data["limit"], 1);
    for body in [
        json!({"matches":[],"truncated":true,"next_cursor":"same"}),
        json!({"matches":[],"truncated":true}),
        json!({}),
    ] {
        let output = cloud(
            &answer(200, body),
            &["find", "org.example:lib", "--history"],
        );
        assert!(!output.status.success());
    }
}

#[test]
fn cloud_reads_honor_offline_and_explain_missing_permissions() {
    let server = answer(403, json!({"error":"forbidden"}));
    for args in [&["projects"][..], &["find", "org.example:lib"]] {
        let mut offline = args.to_vec();
        offline.push("--offline");
        let out = cloud(&server, &offline);
        assert_status(&out, 2, "cloud offline");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--offline"));
    }
    assert!(server.requests().is_empty());
    let out = cloud(&server, &["projects"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("read:inventory"));
}

#[test]
fn cloud_find_distinguishes_builds_and_unknown_projects() {
    let server = StubServer::start(|req| {
        if req.path.ends_with("/projects") {
            return Response::new(200, r#"{"projects":[]}"#);
        }
        let mut other = hit("1", "a");
        other["jdk"] = "21".into();
        other["platform"] = "macos-aarch64".into();
        let rows = if req.path.contains("project=") {
            vec![]
        } else {
            vec![hit("1", "a"), other]
        };
        Response::new(200, json!({"matches":rows}).to_string())
    });
    let out = cloud(&server, &["find", "org.example:lib", "--history"]);
    assert_success(&out, "builds");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("linux-x86_64") && text.contains("macos-aarch64") && text.contains("JDK 21"),
        "{text}"
    );
    let out = cloud(&server, &["find", "org.example:lib", "--project", "typo"]);
    assert_success(&out, "unknown project");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("typo") && text.contains("raeva cloud projects"),
        "{text}"
    );
}
