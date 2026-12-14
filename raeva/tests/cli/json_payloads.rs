//! JSON payload snapshots: the `--json` output of every command, for one
//! success and one representative failure each, compared with the committed
//! files under `test-fixtures/json-payloads/`.
//!
//! Each snapshot holds the exit code and the stdout JSON value after
//! [`normalize`] replaced volatile values (durations, timestamps, temporary
//! paths, the raeva version, the host platform, stub server ports) with
//! placeholders, and sorted the lists whose order varies. Object keys are
//! compared in sorted order, not in the order raeva prints them. stdout must
//! hold exactly one JSON value and stderr must be empty. A payload change is a
//! deliberate act: regenerate with `RAEVA_TEST_BLESS=1 cargo test -p raeva
//! --test cli -- json_payloads` and commit the reviewed diff with the change
//! that caused it.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use rv_test_support::http::{Response, StubServer};
use rv_test_support::net::RefusingPort;
use rv_test_support::{fixtures, golden};
use serde_json::Value;
use tempfile::TempDir;

use crate::common::{
    DOCS_OF_THIS_VERSION, assert_success, cli_command_dirs, raeva_command, write_empty_pom,
    write_repo_toml,
};

/// Snapshot names a case below writes, from each `Env::check` call in this file.
fn snapshot_names() -> Vec<String> {
    let mut names =
        fixtures::quoted_after(include_str!("json_payloads.rs"), concat!(".check", "("));
    names.sort();
    names
}

fn snapshot_path(name: &str) -> PathBuf {
    fixtures::path("json-payloads").join(format!("{name}.json"))
}

/// One temporary directory holding the project, the Raeva home and every
/// other path a command may print, so [`normalize`] replaces a single root.
struct Env {
    base: TempDir,
    ports: Vec<u16>,
}

impl Env {
    fn new() -> Self {
        let base = TempDir::new().expect("temp base");
        fs::create_dir_all(base.path().join("home")).expect("create home");
        fs::create_dir_all(base.path().join("project")).expect("create project");
        Self {
            base,
            ports: Vec::new(),
        }
    }

    fn project(&self) -> PathBuf {
        self.base.path().join("project")
    }

    fn home(&self) -> PathBuf {
        self.base.path().join("home")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = raeva_command(&self.project(), &self.home());
        cmd.arg("--json").args(args);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run raeva")
    }

    fn cloud(&self, server: &StubServer) -> Command {
        let mut command = self.command(&[]);
        command
            .env("RAEVA_RETRIES", "0")
            .env("RAEVA_CLOUD_URL", format!("http://{}", server.addr()))
            .env("RAEVA_CLOUD_ORG", "acme")
            .env("RAEVA_CLOUD_TOKEN", "rvt_payload_token");
        command
    }

    fn single_module_project(&self) {
        let fixture = fixtures::path("lock-golden");
        fixtures::copy_tree_lf(&fixture.join("single-module/project"), &self.project());
        fixtures::copy_tree_lf(
            &fixture.join("repository"),
            &self.project().join("repository"),
        );
    }

    fn synced_project(&self) {
        self.single_module_project();
        assert_success(
            &self.run(&["sync", "--offline", "--platforms", &host_platform()]),
            "fixture sync",
        );
    }

    fn stub(
        &mut self,
        handler: impl Fn(&rv_test_support::http::Request) -> Response + Send + Sync + 'static,
    ) -> StubServer {
        let server = StubServer::start(handler);
        self.ports.push(server.addr().port());
        server
    }

    fn refusing_port(&mut self) -> RefusingPort {
        let port = RefusingPort::bind();
        self.ports.push(port.addr().port());
        port
    }

    /// Compare `output` with the snapshot `name`.
    fn check(&self, name: &str, output: &Output) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.is_empty(),
            "{name}: stderr must be empty under --json, got:\n{stderr}"
        );
        let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
            panic!("{name}: stdout is not exactly one JSON value ({err}):\n{stdout}")
        });
        let snapshot = serde_json::json!({
            "exit_code": output.status.code(),
            "stdout": normalize(value, &self.replacements()),
        });
        let mut text = serde_json::to_string_pretty(&snapshot).expect("serialize snapshot");
        text.push('\n');
        golden::assert_golden(&snapshot_path(name), &text);
    }

    /// Literal text to replace in every string, longest first.
    fn replacements(&self) -> Vec<(String, String)> {
        let mut roots = vec![self.base.path().to_path_buf()];
        if let Ok(canonical) = dunce::canonicalize(self.base.path()) {
            roots.push(canonical);
        }
        if let Ok(canonical) = fs::canonicalize(self.base.path()) {
            roots.push(canonical);
        }
        let mut replacements = Vec::new();
        for root in roots {
            let text = root.to_string_lossy().into_owned();
            replacements.push((text.replace('\\', "/"), "<tmp>".to_string()));
            replacements.push((text, "<tmp>".to_string()));
        }
        for port in &self.ports {
            replacements.push((format!("127.0.0.1:{port}"), "127.0.0.1:<port>".to_string()));
        }
        replacements.push((
            format!("on platform {}", host_platform()),
            "on platform <host-platform>".to_string(),
        ));
        replacements.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));
        replacements.dedup();
        replacements
    }
}

fn host_platform() -> String {
    rv_lock::Platform::current()
        .expect("host platform")
        .to_string()
}

/// Keys whose values change from run to run, replaced by a placeholder that
/// still records the value's JSON type. A seed key names the raeva version
/// and the host platform, and its digest covers them.
const VOLATILE_KEYS: &[&str] = &[
    "duration_ms",
    "key",
    "last_modified",
    "query_timestamp",
    "recording_since",
    "removes_from",
];

/// The SBOM serial number: a UUID derived from the raeva version and the
/// platform as well as the content, so it changes with every release and
/// differs between hosts. The text around the UUID is kept.
const IDENTITY_KEYS: &[&str] = &["serialNumber"];

fn replace_trailing_uuid(value: Value) -> Value {
    let Value::String(text) = value else {
        return value;
    };
    let split = text.len().saturating_sub(36);
    let (prefix, uuid) = text.split_at(split);
    let is_uuid = uuid.len() == 36
        && uuid.char_indices().all(|(index, c)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    Value::String(if is_uuid {
        format!("{prefix}<document-identity>")
    } else {
        text
    })
}

/// Lists whose order is not stable from run to run, sorted before
/// comparison. Warnings are collected from concurrent work, and `raeva lock
/// verify` lists failures in the order its unordered parallel checks finish.
const UNORDERED_KEYS: &[&str] = &[
    "corrupt_artifacts",
    "missing_artifacts",
    "pin_mismatch_artifacts",
    "untrusted_origin_artifacts",
    "warnings",
];

fn placeholder(value: &Value) -> Value {
    Value::String(
        match value {
            Value::Null => "<null>",
            Value::Bool(_) => "<bool>",
            Value::Number(_) => "<number>",
            Value::String(_) => "<string>",
            Value::Array(_) => "<array>",
            Value::Object(_) => "<object>",
        }
        .to_string(),
    )
}

fn normalize(value: Value, replacements: &[(String, String)]) -> Value {
    match value {
        Value::String(text) => Value::String(normalize_string(text, replacements)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| normalize(item, replacements))
                .collect(),
        ),
        Value::Object(map) => {
            // An SBOM names the platform as the value of its `raeva:target`
            // property.
            let target = map.get("name").and_then(Value::as_str) == Some("raeva:target");
            Value::Object(
                map.into_iter()
                    .map(|(key, value)| {
                        let value = if VOLATILE_KEYS.contains(&key.as_str()) {
                            placeholder(&value)
                        } else if (key == "platform" || (target && key == "value"))
                            && value.as_str() == Some(&host_platform())
                        {
                            Value::String("<host-platform>".to_string())
                        } else if IDENTITY_KEYS.contains(&key.as_str()) {
                            replace_trailing_uuid(value)
                        } else if UNORDERED_KEYS.contains(&key.as_str()) {
                            sort_array(normalize(value, replacements))
                        } else {
                            normalize(value, replacements)
                        };
                        (key, value)
                    })
                    .collect(),
            )
        }
        other => other,
    }
}

fn normalize_string(text: String, replacements: &[(String, String)]) -> String {
    if text == env!("CARGO_PKG_VERSION") {
        return "<raeva-version>".to_string();
    }
    // The CI snippet `raeva doctor` prints names the version to install.
    let version = format!("raeva {} ", env!("CARGO_PKG_VERSION"));
    let mut out = text
        .replace(&version, "raeva <raeva-version> ")
        .replace(DOCS_OF_THIS_VERSION, "/blob/v<raeva-version>/");
    for (from, to) in replacements {
        out = out.replace(from.as_str(), to);
    }
    slash_tmp_paths(&out)
}

/// Turn `\` into `/` in each path under the temporary root, which uses the
/// host's separators. A path ends at whitespace or at a quote, bracket or
/// comma; separators elsewhere in the text are kept.
fn slash_tmp_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<tmp>") {
        out.push_str(&rest[..start]);
        let path = &rest[start..];
        let end = path
            .find(|c: char| c.is_whitespace() || "'\"`()[],".contains(c))
            .unwrap_or(path.len());
        out.push_str(&path[..end].replace('\\', "/"));
        rest = &path[end..];
    }
    out.push_str(rest);
    out
}

fn sort_array(value: Value) -> Value {
    match value {
        Value::Array(mut items) => {
            items.sort_by_key(|item| item.to_string());
            Value::Array(items)
        }
        other => other,
    }
}

/// Deleting or adding a snapshot file, including one nested deeper or at the
/// root, must fail here until a case writes it. `.gitattributes` is required
/// so Git keeps LF.
#[test]
fn every_snapshot_file_has_a_case() {
    let root = fixtures::path("json-payloads");
    let mut found = Vec::new();
    let mut has_gitattributes = false;
    for rel in fixtures::sorted_relative_files(&root) {
        if rel == ".gitattributes" {
            has_gitattributes = true;
            continue;
        }
        if let Some(stem) = rel.strip_suffix(".json") {
            found.push(stem.to_string());
        } else {
            panic!("unexpected file in json-payloads: {rel}");
        }
    }
    assert!(
        has_gitattributes,
        "json-payloads needs .gitattributes so Git keeps LF"
    );
    assert_eq!(
        found,
        snapshot_names(),
        "snapshot files and Env::check names differ"
    );
}

/// Adding a command must fail here until it has a `json-payloads/` directory
/// with a success snapshot and a failure snapshot. An empty directory, a
/// single file, or a nested directory does not count.
#[test]
fn every_command_has_json_payload_snapshots() {
    let root = fixtures::path("json-payloads");
    let found = fixtures::sorted_child_names(&root, |path| path.is_dir());
    assert_eq!(
        found,
        cli_command_dirs(),
        "json-payloads dirs and CLI commands differ"
    );
    for command in &found {
        let dir = root.join(command);
        let files = fixtures::sorted_child_names(&dir, |path| path.is_file());
        assert!(
            files.len() >= 2,
            "{command} needs a success snapshot and a failure snapshot"
        );
        let files: Vec<&str> = files.iter().map(String::as_str).collect();
        fixtures::assert_children(&dir, &[], &files);
    }
}

/// `##` heading in docs/json-output.md that names this command. `lock-info`
/// is `raeva lock info`; hyphenated commands keep the hyphen. Tree and why
/// share a heading.
fn command_json_heading<'a>(docs: &'a str, command: &str) -> Option<&'a str> {
    fixtures::markdown_prose_lines(docs)
        .into_iter()
        .find(|line| {
            line.starts_with("## ")
                && line
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .filter_map(|span| span.strip_prefix("raeva "))
                    .any(|name| name.replace(' ', "-") == command)
        })
}

/// `json!({ "field": ... })` keys in the command's `to_json` source, so a
/// field that only appears when a list is non-empty still counts. Files are
/// `raeva/src/commands/<command>.rs` and every `.rs` file under
/// `<command>/` that implements `to_json`, with hyphens turned into
/// underscores, so a new command file is included. Tree and why serialize
/// structs; their skip_serializing_if fields are checked next to those
/// structs. SARIF is a document, not the envelope.
fn command_json_source(command: &str) -> Option<String> {
    let stem = command.replace('-', "_");
    let file = format!("raeva/src/commands/{stem}.rs");
    let dir = format!("raeva/src/commands/{stem}/");
    let mut source = String::new();
    for (rel, text) in fixtures::workspace_production_sources() {
        if rel != file && !rel.starts_with(&dir) {
            continue;
        }
        let kept = fixtures::without_inline_test_module(&text);
        if kept.contains("fn to_json") {
            source.push_str(&kept);
            source.push('\n');
        }
    }
    if source.is_empty() {
        return None;
    }
    Some(
        source
            .split("fn sarif_report")
            .next()
            .unwrap_or(&source)
            .to_string(),
    )
}

/// docs/json-output.md names every `data` key each command prints, including
/// nested objects. `warnings` is the envelope list, checked separately.
/// `vulnerabilities` holds OSV records. A command whose snapshots print a
/// document, and whose source has no envelope `json!`, is skipped.
#[test]
fn the_docs_name_each_command_json_fields() {
    let docs = fixtures::workspace_file("docs/json-output.md");
    for command in cli_command_dirs() {
        let mut keys = std::collections::BTreeSet::new();
        let dir = fixtures::path("json-payloads").join(&command);
        for name in fixtures::sorted_child_names(&dir, |path| {
            path.extension().is_some_and(|ext| ext == "json")
        }) {
            let snapshot: Value =
                serde_json::from_str(&std::fs::read_to_string(dir.join(&name)).expect("snapshot"))
                    .expect("parse snapshot");
            collect_payload_keys(&snapshot["stdout"]["data"], &mut keys);
        }
        if let Some(source) = command_json_source(&command) {
            keys.extend(fixtures::json_macro_keys(&source));
        }
        keys.remove("warnings");
        if keys.is_empty() {
            continue;
        }
        let heading = command_json_heading(&docs, &command)
            .unwrap_or_else(|| panic!("docs/json-output.md has no section for {command}"));
        let section = fixtures::markdown_section(&docs, heading);
        fixtures::assert_markdown_names(section, &format!("docs/json-output.md {heading}"), &keys);
    }
}

fn collect_payload_keys(value: &Value, keys: &mut std::collections::BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                keys.insert(key.clone());
                if key != "warnings" && key != "vulnerabilities" {
                    collect_payload_keys(child, keys);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_payload_keys(item, keys);
            }
        }
        _ => {}
    }
}

#[test]
fn normalize_replaces_volatile_values() {
    let replacements = vec![("/tmp/x".to_string(), "<tmp>".to_string())];
    let value = serde_json::json!({
        "duration_ms": 12,
        "error": "cannot read /tmp/x\\project\\raeva.lock (a\\b)",
        "path": "/tmp/x/project/raeva.lock",
        "platform": host_platform(),
        "target": host_platform(),
        "warnings": [{"code": "B"}, {"code": "A"}],
        "version": env!("CARGO_PKG_VERSION"),
    });
    assert_eq!(
        normalize(value, &replacements),
        serde_json::json!({
            "duration_ms": "<number>",
            "error": "cannot read <tmp>/project/raeva.lock (a\\b)",
            "path": "<tmp>/project/raeva.lock",
            "platform": "<host-platform>",
            "target": host_platform(),
            "warnings": [{"code": "A"}, {"code": "B"}],
            "version": "<raeva-version>",
        })
    );
}

#[test]
fn try_success() {
    let env = Env::new();
    env.single_module_project();
    env.check("try/success", &env.run(&["try", "--offline"]));
}

#[test]
fn try_without_a_pom() {
    let env = Env::new();
    env.check("try/missing-pom", &env.run(&["try", "--offline"]));
}

// sync

#[test]
fn sync_success() {
    let env = Env::new();
    env.single_module_project();
    let output = env.run(&["sync", "--offline", "--platforms", "linux-x86_64"]);
    env.check("sync/success", &output);
}

#[test]
fn sync_frozen_mismatch() {
    let env = Env::new();
    env.synced_project();
    let pom = env.project().join("pom.xml");
    let text = fs::read_to_string(&pom).expect("read pom.xml");
    fs::write(
        &pom,
        text.replace("<scope>runtime</scope>", "<scope>compile</scope>"),
    )
    .expect("write pom.xml");
    let output = env.run(&["sync", "--frozen", "--offline"]);
    env.check("sync/frozen-mismatch", &output);
}

// tree and why

#[test]
fn tree_success() {
    let env = Env::new();
    env.synced_project();
    env.check("tree/success", &env.run(&["tree"]));
}

#[test]
fn tree_unknown_module() {
    let env = Env::new();
    env.synced_project();
    env.check(
        "tree/unknown-module",
        &env.run(&["tree", "--module", "org.golden:missing"]),
    );
}

#[test]
fn mvn_without_locked_plugins() {
    let env = Env::new();
    env.synced_project();
    env.check("mvn/no-plugins", &env.run(&["mvn", "test"]));
}

#[test]
fn mvn_with_a_local_repository() {
    let env = Env::new();
    env.synced_project();
    env.check(
        "mvn/local-repository",
        &env.run(&["mvn", "test", "-Dmaven.repo.local=/elsewhere"]),
    );
}

#[test]
fn why_success() {
    let env = Env::new();
    env.synced_project();
    env.check("why/success", &env.run(&["why", "org.golden:util"]));
}

#[test]
fn why_not_found() {
    let env = Env::new();
    env.synced_project();
    env.check("why/not-found", &env.run(&["why", "org.golden:absent"]));
}

// lock verify and lock info

#[test]
fn lock_verify_success() {
    let env = Env::new();
    env.synced_project();
    env.check("lock-verify/success", &env.run(&["lock", "verify"]));
}

#[test]
fn lock_verify_missing_blobs() {
    let env = Env::new();
    env.synced_project();
    fs::remove_dir_all(env.home()).expect("remove the store");
    fs::create_dir_all(env.home()).expect("recreate home");
    env.check("lock-verify/missing-blobs", &env.run(&["lock", "verify"]));
}

#[test]
fn lock_info_success() {
    let env = Env::new();
    env.synced_project();
    env.check("lock-info/success", &env.run(&["lock", "info"]));
}

#[test]
fn lock_find_reads_named_locks_without_a_checkout_or_store() {
    let env = Env::new();
    env.synced_project();
    let project = env.project();
    let other = project.join("service");
    fs::create_dir(&other).unwrap();
    fs::copy(project.join("raeva.lock"), other.join("raeva.lock")).unwrap();
    fs::remove_file(project.join("pom.xml")).unwrap();
    fs::remove_dir_all(env.home()).unwrap();
    let output = env.run(&[
        "--offline",
        "lock",
        "find",
        "org.golden:lib:1.0",
        "raeva.lock",
        "service",
    ]);
    assert_success(&output, "find across a lock and directory");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let locks = value["data"]["locks"].as_array().unwrap();
    assert_eq!(locks.len(), 2);
    let packages = &locks[0]["platforms"][0]["modules"][0]["packages"];
    assert_eq!(packages.as_array().unwrap().len(), 3);
    assert_eq!(
        packages,
        &locks[1]["platforms"][0]["modules"][0]["packages"]
    );
    env.check("lock-find/success", &output);
    for query in ["org.golden:lib:1", "org.golden:LIB", "absent"] {
        let result = env.run(&["lock", "find", query]);
        assert_success(&result, "no matching package");
        let reply: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            reply["data"]["locks"][0]["platforms"],
            serde_json::json!([])
        );
    }
    let found = env.run(&["lock", "find", "CoRe"]);
    assert_success(&found, "case insensitive name search");
    assert!(String::from_utf8_lossy(&found.stdout).contains("\"core\""));
}

#[test]
fn lock_find_does_not_hide_a_missing_input() {
    let env = Env::new();
    env.synced_project();
    let output = env.run(&["lock", "find", "core", ".", "missing.lock"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("missing.lock"));
    env.check("lock-find/missing", &output);
}

#[test]
fn version_targets_allow_existing_debt_and_block_new_drift() {
    let mut env = Env::new();
    env.synced_project();
    let run = |args: &[&str]| {
        let mut cmd = env.command(&["--offline", "lock", "check-versions"]);
        cmd.args(args).output().unwrap()
    };
    let correct = run(&["org.golden:lib:1.0", "org.golden:absent:1"]);
    assert_success(&correct, "matching and unused targets");
    env.check("lock-check-versions/success", &correct);
    let drift = run(&["org.golden:lib:2.0"]);
    assert_eq!(drift.status.code(), Some(1));
    env.check("lock-check-versions/miss", &drift);
    let carried = run(&["--base", "raeva.lock", "org.golden:lib:2.0"]);
    assert_success(&carried, "pre-existing mismatch");
    let reply: Value = serde_json::from_slice(&carried.stdout).unwrap();
    assert_eq!(
        reply["data"]["targets"][0]["mismatches"][0]["preexisting"],
        true
    );
    for args in [
        vec!["org.golden:lib"],
        vec!["org.golden:absent:1.0\u{200b}"],
        vec!["org.golden:lib:1", "org.golden:lib:2"],
        vec!["--base", "unknown.lock", "org.golden:lib:1"],
        vec!["--cloud"],
    ] {
        assert!(run(&args).status.code().unwrap() > 1);
    }
    let mut check = |body: &'static str| {
        let server = env.stub(move |req| {
            assert!(req.path.ends_with("/inventory/targets"));
            Response::new(200, body)
        });
        env.cloud(&server)
            .args(["lock", "check-versions", "--cloud"])
            .output()
            .unwrap()
    };
    let ready = r#"{"targets":[{"group":"org.golden","artifact":"lib","version":"2.0"}]}"#;
    assert_eq!(check(ready).stdout, drift.stdout);
    for body in [
        r#"{"targets":[]}"#,
        r#"{"targets":[{"group":"bad id","artifact":"lib","version":"1"}]}"#,
        r#"{"targets":[{"group":"g","artifact":"lib"}]}"#,
    ] {
        assert!(check(body).status.code().unwrap() > 1);
    }
}

#[test]
fn version_targets_name_a_baseline_from_a_newer_release() {
    let env = Env::new();
    env.synced_project();
    let future = rv_lock::LOCKFILE_SCHEMA_VERSION + 1;
    fs::write(
        env.project().join("future.lock"),
        format!("schema_version = {future}\n"),
    )
    .unwrap();
    let output = env.run(&[
        "lock",
        "check-versions",
        "--base",
        "future.lock",
        "org.golden:lib:2.0",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["code"], "LOCKFILE_INVALID");
    let message = result["error"].as_str().unwrap();
    assert!(
        message.contains("future.lock") && message.contains(&future.to_string()),
        "{message}"
    );
}

#[test]
fn version_targets_check_new_platforms_even_when_the_module_already_failed() {
    let env = Env::new();
    env.synced_project();
    let path = env.project().join("raeva.lock");
    let mut lock = rv_lock::Lockfile::read(&path).unwrap();
    lock.platforms[0].platform = lock.platforms[0].platform.clone().with_jdk("17");
    let base = env.project().join("main.lock");
    fs::write(
        &base,
        lock.to_toml()
            .unwrap()
            .replacen("schema_version = 12", "schema_version = 11", 1),
    )
    .unwrap();
    let mut other = lock.platforms[0].clone();
    other.platform = other.platform.with_jdk("23");
    lock.platforms.push(other);
    lock.write_atomic(&path).unwrap();
    let output = env.run(&[
        "lock",
        "check-versions",
        "--base",
        "main.lock",
        "org.golden:lib:2.0",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let report = &result["data"]["targets"][0];
    assert_eq!(report["uses"], 2);
    let sites = report["mismatches"].as_array().unwrap();
    assert_eq!(sites.len(), 2);
    for site in sites {
        assert_eq!(site["preexisting"], site["jdk"] != "23");
    }
}

#[test]
fn seed_save_and_restore() {
    let env = Env::new();
    env.synced_project();
    let seed = env.base.path().join("seed");
    let seed = seed.to_str().expect("UTF-8 path");
    env.check("seed-key/success", &env.run(&["seed", "key"]));
    env.check("seed-save/success", &env.run(&["seed", "save", seed]));
    env.check("seed-restore/success", &env.run(&["seed", "restore", seed]));
}

#[test]
fn store_gc_before_and_after_its_first_run_delay() {
    let env = Env::new();
    env.synced_project();
    env.check("store-gc/waiting", &env.run(&["store", "gc", "--dry-run"]));
    let index = env.home().join("store").join("index.sqlite");
    let conn = rusqlite::Connection::open(index).expect("open the store index");
    conn.execute(
        "UPDATE gc_registry SET started_at = started_at - 40 * 86400",
        [],
    )
    .expect("age the record of lock uses");
    env.check(
        "store-gc/success",
        &env.run(&["store", "gc", "--keep", "0"]),
    );
}

#[test]
fn store_gc_of_a_newer_index() {
    let env = Env::new();
    env.synced_project();
    let index = env.home().join("store").join("index.sqlite");
    let conn = rusqlite::Connection::open(index).expect("open the store index");
    conn.pragma_update(None, "user_version", 99)
        .expect("stamp a newer generation");
    env.check("store-gc/newer-index", &env.run(&["store", "gc"]));
}

#[test]
fn seed_key_no_lock() {
    let env = Env::new();
    write_empty_pom(&env.project().join("pom.xml"));
    env.check("seed-key/no-lock", &env.run(&["seed", "key"]));
}

#[test]
fn seed_save_without_the_files() {
    let env = Env::new();
    env.synced_project();
    fs::remove_dir_all(env.home()).expect("remove the store");
    fs::create_dir_all(env.home()).expect("recreate home");
    let seed = env.base.path().join("seed");
    env.check(
        "seed-save/missing-blobs",
        &env.run(&["seed", "save", seed.to_str().expect("UTF-8 path")]),
    );
}

#[test]
fn seed_restore_without_a_seed() {
    let env = Env::new();
    env.synced_project();
    let empty = env.base.path().join("empty");
    fs::create_dir_all(&empty).expect("create empty dir");
    env.check(
        "seed-restore/no-seed",
        &env.run(&["seed", "restore", empty.to_str().expect("UTF-8 path")]),
    );
}

#[test]
fn lock_push_success_and_refusal() {
    let mut env = Env::new();
    fs::copy(
        fixtures::path("lock-golden/round-trip/raeva.lock"),
        env.project().join("raeva.lock"),
    )
    .expect("stage lock");
    let push = |env: &Env, server: &StubServer| {
        env.cloud(server)
            .args(["lock", "push", "--project", "payments", "--branch", "main"])
            .args(["--commit", "3f2a9c1e5b7d4f6a8c0e2b4d6f8a0c2e4b6d8f0a"])
            .args(["--committed-at", "2026-11-20T09:14:03Z"])
            .output()
            .expect("lock push")
    };
    let created = env.stub(|_| {
        Response::new(
            201,
            r#"{"id":"0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c","created":true,"project":"payments","commit":"3f2a9c1e5b7d4f6a8c0e2b4d6f8a0c2e4b6d8f0a","branch":"main","current":true,"url":"/orgs/acme/inventory/pushes/0193b0d2-5d6e-7c8a-9b1c-2d3e4f5a6b7c"}"#,
        )
    });
    env.check("lock-push/success", &push(&env, &created));
    let forbidden = env.stub(|_| Response::new(403, r#"{"error":"forbidden"}"#));
    env.check("lock-push/forbidden", &push(&env, &forbidden));
}

#[test]
fn cloud_read_success_and_refusal() {
    let mut env = Env::new();
    let ready=env.stub(|req| {
        let data=if req.path.ends_with("/projects") {
            serde_json::json!({"projects":[{
                "name":"payments","branches":["main"],"default_branch":"main","created_at":"2026-11-20T09:14:03Z",
                "current":{"push_id":"b","commit":"abcdef1234567890","committed_at":"2026-11-20T09:14:03Z"}
            }]})
        } else if req.path.contains("/versions?") {
            serde_json::json!({"matches":[{
                "project":"payments", "push_id":"b", "version":"1.0",
                "modules":2, "direct":true, "kinds":["dependency"]
            }],"next_cursor":null})
        } else {
            serde_json::json!({"matches":[{
                "project":"payments","branch":"main","current":true,"commit":"abcdef1234567890",
                "committed_at":"2026-11-20T09:14:03Z","push_id":"b",
                "module":{"path":"pom.xml","group":"org.example","artifact":"payments","version":"1"},
                "platform":host_platform(),"jdk":"17","group":"org.example","artifact":"lib","version":"1",
                "type":"jar","kind":"dependency","scope":"compile","direct":true
            }]})
        };
        Response::new(200,data.to_string())
    });
    let forbidden = env.stub(|_| Response::new(403, r#"{"error":"forbidden"}"#));
    let read = |server, args: &[&str]| {
        env.cloud(server)
            .arg("cloud")
            .args(args)
            .output()
            .expect("read Cloud")
    };
    let projects = &["projects"];
    let find = &["find", "org.example:lib"];
    env.check("cloud-projects/success", &read(&ready, projects));
    env.check("cloud-projects/forbidden", &read(&forbidden, projects));
    env.check("cloud-find/success", &read(&ready, find));
    env.check("cloud-find/forbidden", &read(&forbidden, find));
    let versions = &["versions", "org.example:lib", "--target", "2.0"];
    env.check("cloud-versions/success", &read(&ready, versions));
    env.check("cloud-versions/forbidden", &read(&forbidden, versions));
}

#[test]
fn lock_info_no_lock() {
    let env = Env::new();
    write_empty_pom(&env.project().join("pom.xml"));
    env.check("lock-info/no-lock", &env.run(&["lock", "info"]));
}

#[test]
fn lock_diff_success() {
    let env = Env::new();
    let old = env.project().join("old.lock");
    for (fixture, destination) in [
        ("lock-golden/snapshot/raeva.lock", old.clone()),
        ("lock-diff/snapshot.lock", env.project().join("raeva.lock")),
    ] {
        let text = fs::read_to_string(fixtures::path(fixture)).unwrap();
        fs::write(destination, text.replace("linux-x86_64", &host_platform())).unwrap();
    }
    env.check(
        "lock-diff/success",
        &env.run(&["lock", "diff", old.to_str().unwrap()]),
    );
}

/// A BOM bump leads with the BOM, both versions and the packages it moved.
#[test]
fn lock_diff_causes() {
    let env = Env::new();
    let old = env.project().join("old.lock");
    for (fixture, destination) in [
        ("lock-diff/bom-before.lock", old.clone()),
        ("lock-diff/bom-after.lock", env.project().join("raeva.lock")),
    ] {
        let text = fs::read_to_string(fixtures::path(fixture)).unwrap();
        fs::write(destination, text.replace("linux-x86_64", &host_platform())).unwrap();
    }
    env.check(
        "lock-diff/causes",
        &env.run(&["lock", "diff", old.to_str().unwrap()]),
    );
}

#[test]
fn lock_diff_invalid() {
    let env = Env::new();
    let old = env.project().join("old.lock");
    fs::copy(fixtures::path("lock-golden/snapshot/raeva.lock"), &old).unwrap();
    fs::write(env.project().join("raeva.lock"), "not valid TOML").unwrap();
    env.check(
        "lock-diff/invalid",
        &env.run(&["lock", "diff", old.to_str().unwrap()]),
    );
}

// export-m2 and export-checksums

#[test]
fn export_m2_dry_run() {
    let env = Env::new();
    env.synced_project();
    let m2 = env.base.path().join("m2");
    let output = env.run(&[
        "export-m2",
        "--dry-run",
        "--m2-path",
        m2.to_str().expect("utf-8"),
    ]);
    env.check("export-m2/dry-run", &output);
    assert!(!m2.exists(), "a dry run must not create the repository");
}

#[test]
fn export_m2_unfinished() {
    let env = Env::new();
    env.synced_project();
    let m2 = env.base.path().join("m2");
    fs::create_dir_all(&m2).unwrap();
    fs::write(m2.join(".raeva-export-unfinished"), "").unwrap();
    let output = env.run(&[
        "export-m2",
        "--dry-run",
        "--m2-path",
        m2.to_str().expect("utf-8"),
    ]);
    env.check("export-m2/unfinished", &output);
}

#[test]
fn export_m2_no_lock() {
    let env = Env::new();
    write_empty_pom(&env.project().join("pom.xml"));
    let m2 = env.base.path().join("m2");
    let output = env.run(&[
        "export-m2",
        "--dry-run",
        "--m2-path",
        m2.to_str().expect("utf-8"),
    ]);
    env.check("export-m2/no-lock", &output);
}

#[test]
fn export_checksums_success() {
    let env = Env::new();
    env.synced_project();
    env.check("export-checksums/success", &env.run(&["export-checksums"]));
}

#[test]
fn export_checksums_no_lock() {
    let env = Env::new();
    write_empty_pom(&env.project().join("pom.xml"));
    env.check("export-checksums/no-lock", &env.run(&["export-checksums"]));
}

// sbom

#[test]
fn sbom_cyclonedx() {
    let env = Env::new();
    env.synced_project();
    env.check("sbom/cyclonedx", &env.run(&["sbom"]));
}

#[test]
fn sbom_no_lock() {
    let env = Env::new();
    write_empty_pom(&env.project().join("pom.xml"));
    env.check("sbom/no-lock", &env.run(&["sbom"]));
}

// vuln against a stub OSV server

/// OSV answers that report one advisory for `org.golden:util:1.0` and none
/// for any other package, whatever order the batch lists them in.
fn osv_handler(request: &rv_test_support::http::Request) -> Response {
    let json = |body: String| Response::new(200, body).header("Content-Type", "application/json");
    match request.path.as_str() {
        "/v1/querybatch" => {
            let body: Value = serde_json::from_slice(&request.body).expect("querybatch body");
            let results: Vec<Value> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    let purl = query["package"]["purl"].as_str().unwrap_or_default();
                    if purl.starts_with("pkg:maven/org.golden/util@1.0") {
                        serde_json::json!({"vulns": [{"id": "GOLDEN-2024-1"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            json(serde_json::json!({ "results": results }).to_string())
        }
        "/v1/query" => {
            let body: Value = serde_json::from_slice(&request.body).expect("query body");
            let purl = body["package"]["purl"].as_str().unwrap_or_default();
            if purl.starts_with("pkg:maven/org.golden/util@1.0") {
                json(serde_json::json!({"vulns": [golden_advisory()]}).to_string())
            } else {
                json("{}".to_string())
            }
        }
        "/v1/vulns/GOLDEN-2024-1" => json(golden_advisory().to_string()),
        _ => Response::new(404, ""),
    }
}

fn golden_advisory() -> Value {
    serde_json::json!({
        "id": "GOLDEN-2024-1",
        "summary": "fixture advisory for org.golden:util",
        "modified": "2024-01-01T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.golden:util"},
            "versions": ["1.0"]
        }],
        "references": [{"type": "ADVISORY", "url": "https://example.com/GOLDEN-2024-1"}]
    })
}

#[test]
fn vuln_findings() {
    let mut env = Env::new();
    env.synced_project();
    let server = env.stub(osv_handler);
    let output = env
        .command(&["vuln"])
        .env("RAEVA_OSV_BASE_URL", format!("http://{}/v1", server.addr()))
        .output()
        .expect("run raeva vuln");
    env.check("vuln/findings", &output);
    server.stop();
}

/// util, suppressed by a `--vex` statement for the module.
#[test]
fn vuln_vex_suppressed() {
    let mut env = Env::new();
    env.synced_project();
    let vex = env.project().join("vex.json");
    let statement = serde_json::json!({
        "vulnerability": {"name": "GOLDEN-2024-1"},
        "products": [{
            "@id": "pkg:maven/org.golden.app/single@1.0",
            "subcomponents": [{"@id": "pkg:maven/org.golden/util@1.0"}],
        }],
        "status": "not_affected",
        "justification": "inline_mitigations_already_exist",
        "impact_statement": "input is validated before it reaches util",
    });
    let document = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:fixture",
        "author": "Fixture",
        "timestamp": "2026-10-01T00:00:00Z",
        "version": 1,
        "statements": [statement],
    });
    fs::write(&vex, document.to_string()).expect("write VEX");
    let server = env.stub(osv_handler);
    let output = env
        .command(&["vuln", "--vex", vex.to_str().expect("path")])
        .env("RAEVA_OSV_BASE_URL", format!("http://{}/v1", server.addr()))
        .output()
        .expect("run raeva vuln");
    env.check("vuln/vex-suppressed", &output);
    server.stop();
}

#[test]
fn vuln_triage() {
    let mut env = Env::new();
    env.synced_project();
    let vex = env.project().join("vex.json");
    let server = env.stub(osv_handler);
    let output = env
        .command(&[
            "vuln",
            "triage",
            "GOLDEN-2024-1",
            "--justification",
            "vulnerable_code_not_present",
            "--vex",
            vex.to_str().expect("path"),
            "--author",
            "Fixture",
        ])
        .env("RAEVA_OSV_BASE_URL", format!("http://{}/v1", server.addr()))
        .output()
        .expect("run raeva vuln triage");
    env.check("vuln/triage", &output);
    server.stop();
}

#[test]
fn vuln_osv_error() {
    let mut env = Env::new();
    env.synced_project();
    let server = env.stub(|_| Response::new(400, "bad request"));
    let output = env
        .command(&["vuln"])
        .env("RAEVA_OSV_BASE_URL", format!("http://{}/v1", server.addr()))
        .output()
        .expect("run raeva vuln");
    env.check("vuln/osv-error", &output);
    server.stop();
}

// doctor against stub repositories

#[test]
fn doctor_reachable() {
    let mut env = Env::new();
    // A repository of its own, so the project checks do not depend on
    // where the temporary directory is.
    fs::create_dir(env.base.path().join(".git")).unwrap();
    write_empty_pom(&env.project().join("pom.xml"));
    let metadata = "<metadata><groupId>org.apache</groupId><artifactId>maven</artifactId>\
                    <versioning><versions><version>1.0</version></versions></versioning></metadata>";
    let server = env.stub(move |request| {
        let listing = "/maven2/org/apache/maven/maven-metadata.xml";
        crate::common::with_sha256(&request.path, [(listing, metadata)])
    });
    write_repo_toml(
        &env.project(),
        "stub",
        &format!("http://{}/maven2/", server.addr()),
    );
    env.check("doctor/reachable", &env.run(&["doctor"]));
    server.stop();
}

#[test]
fn doctor_offline() {
    let env = Env::new();
    fs::create_dir(env.base.path().join(".git")).unwrap();
    env.single_module_project();
    fs::write(
        env.base.path().join(".gitattributes"),
        "raeva.lock linguist-generated=true\n",
    )
    .unwrap();
    env.check("doctor/offline", &env.run(&["--offline", "doctor"]));
}

#[test]
fn doctor_unreachable() {
    let mut env = Env::new();
    let refusing = env.refusing_port();
    write_repo_toml(
        &env.project(),
        "unreachable",
        &format!("http://{}/maven2/", refusing.addr()),
    );
    let output = env.run(&["doctor"]);
    env.check("doctor/unreachable", &output);
}
