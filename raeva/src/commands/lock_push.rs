//! `raeva lock push`: send what raeva.lock resolved to raeva Cloud's
//! dependency inventory, as a document of the format `FORMAT` names that
//! `--dry-run` prints. docs/ci.md, "Send the inventory to raeva Cloud",
//! shows its use, and docs/json-output.md the answer. Read-only inventory
//! workflows live in `commands::cloud` and share its target/client setup.

use std::io::{self, Read};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use clap::Args;
use reqwest::StatusCode;
use rv_http::retry::{Cooldown, Outcome, RetryPolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;

use crate::error::{CliError, CloudFailure, HintEnv, Result};
use crate::output::{CommandOutput, Human, Report};
use crate::session::Session;

use super::cloud::{
    self, CloudTarget, Failure, MAX_SERVER_TEXT, TOKEN_ENV, describe, is_busy, transport_outcome,
    truncated, valid_commit,
};
use super::inventory::{InventoryPlatform, platform};
use rv_lock::Lockfile;

const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// The document format this raeva sends.
const FORMAT: u32 = 1;
/// Cloud refuses more ids per package.
const MAX_REPOSITORY_IDS: usize = 16;
/// The bytes raeva Cloud takes in a type, scope or repository id, which
/// the lock counts in characters, a module path, and a platform.
const MAX_TEXT_BYTES: usize = 255;
const MAX_MODULE_PATH_BYTES: usize = 512;
const MAX_PLATFORM_BYTES: usize = 64;
/// The least time a push may take: raeva Cloud gives one 120 seconds by
/// default, so its 408 arrives before raeva gives up.
const MIN_PUSH_TIMEOUT: Duration = Duration::from_secs(150);

#[derive(Debug, Clone, Args)]
#[command(after_long_help = crate::commands::util::help_examples(&[
    ("lock push --project payments --commit \"$GITHUB_SHA\" --branch main --default-branch main", "Send the inventory after 'raeva sync --frozen'"),
    ("lock push --project payments --commit \"$(git rev-parse HEAD)\" --dry-run", "Print the document without sending it"),
]))]
pub(crate) struct LockPushArgs {
    /// The project name the inventory is filed under, such as payments:
    /// 1 to 64 of a-z, 0-9, '.', '_' and '-'
    #[arg(long)]
    pub project: String,

    /// The commit raeva.lock belongs to, 40 or 64 hex digits
    #[arg(long)]
    pub commit: String,

    /// The branch the commit is on; a push without one is history only
    #[arg(long)]
    pub branch: Option<String>,

    /// The repository's default branch, whose latest push is the project's
    /// current state in raeva Cloud
    #[arg(long, value_name = "BRANCH")]
    pub default_branch: Option<String>,

    /// The commit's committer time (RFC 3339); default: read with git
    #[arg(long, value_name = "TIME")]
    pub committed_at: Option<String>,

    /// The raeva Cloud API URL; default: RAEVA_CLOUD_URL, else [cloud] url
    #[allow(rustdoc::broken_intra_doc_links)]
    #[arg(long)]
    pub url: Option<String>,

    /// The org's slug or id; default: RAEVA_CLOUD_ORG, else [cloud] org
    #[allow(rustdoc::broken_intra_doc_links)]
    #[arg(long)]
    pub org: Option<String>,

    /// Print the document that would be sent, and send nothing
    #[arg(long)]
    pub dry_run: bool,
}

/// The pushed document, `format` 1.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PushDocument {
    format: u32,
    project: String,
    commit: String,
    committed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_branch: Option<String>,
    lock_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raeva_version: Option<String>,
    platforms: Vec<InventoryPlatform>,
}

pub(crate) async fn run(args: &LockPushArgs, session: &Session) -> Result<Report> {
    // Before anything quotes input, so no message can show the token.
    let token = cloud::token_from_env();
    let config = session
        .blocking("config load", Session::lock_config)
        .await?;
    // Not `require_network`: a dry run works offline.
    if !args.dry_run && session.offline() {
        return Err(CliError::Usage(
            "raeva lock push sends the inventory to raeva Cloud and cannot run offline \
             (--offline, or offline mode set in settings.xml, .mvn/maven.config or MAVEN_ARGS); \
             --dry-run works offline"
                .to_string(),
        ));
    }
    let commit = valid_commit(&args.commit)?;
    check_project(&args.project)?;
    for (flag, branch) in [
        ("--branch", &args.branch),
        ("--default-branch", &args.default_branch),
    ] {
        if let Some(branch) = branch {
            check_branch(flag, branch)?;
        }
    }
    // Before the lock is read, so a CI job without the token fails at once.
    let target = match args.dry_run {
        true => None,
        false => {
            let user_config = session.hint_env().user_config_location();
            Some(CloudTarget::resolve(
                args.url.as_deref(),
                args.org.as_deref(),
                &config.cloud,
                token,
                &user_config,
            )?)
        }
    };
    let (lock, bytes) = read_lock(&config)?;
    let committed_at = match &args.committed_at {
        Some(time) => normalize_time(time).map_err(|problem| {
            CliError::Usage(format!(
                "--committed-at {} {problem}",
                crate::output::inline_text(time)
            ))
        })?,
        None => git_committer_time(&config.project_root, &commit)?,
    };
    let document = PushDocument {
        format: FORMAT,
        project: args.project.clone(),
        commit,
        committed_at,
        branch: args.branch.clone(),
        default_branch: args.default_branch.clone(),
        lock_sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        raeva_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        platforms: lock
            .platforms
            .iter()
            .map(|p| platform(&lock, p, |_| true))
            .collect(),
    };
    check_sendable(&document)?;
    let Some(target) = target else {
        let text = serde_json::to_string_pretty(&document)?;
        return Ok(Report::document(text));
    };
    let body = serde_json::to_vec(&document)?;
    let timeout = Duration::from_secs(config.network.timeout).max(MIN_PUSH_TIMEOUT);
    let client = cloud::client(&config, &target, timeout)?;
    let policy = RetryPolicy::new(config.network.retries, timeout);
    let answer = send(&client, &config, &target, body, &policy, session).await?;
    Ok(Report::data(answer))
}

/// raeva.lock and the bytes it was read from, read once so that
/// `lock_sha256` describes the packages sent.
fn read_lock(config: &rv_config::Config) -> Result<(Lockfile, Vec<u8>)> {
    let path = &config.lock_path;
    let bytes = std::fs::File::open(path).and_then(|file| {
        let mut bytes = Vec::new();
        file.take(rv_lock::MAX_LOCKFILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let parsed = (bytes.ok())
        .filter(|bytes| bytes.len() as u64 <= rv_lock::MAX_LOCKFILE_BYTES)
        .and_then(|bytes| {
            let lock = Lockfile::from_toml(std::str::from_utf8(&bytes).ok()?).ok()?;
            Some((lock, bytes))
        });
    match parsed {
        Some(read) => Ok(read),
        // The reader's own diagnostic, for a lock that does not read.
        None => match crate::commands::read_lockfile(config) {
            Err(err) => Err(err),
            Ok(_) => Err(CliError::Message(format!(
                "{} changed while raeva read it; run the command again",
                path.display()
            ))),
        },
    }
}

fn check_project(project: &str) -> Result<()> {
    let valid = (1..=64).contains(&project.len())
        && project
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && (project.bytes()).all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "--project {} is not a project name: use 1 to 64 of a-z, 0-9, '.', '_' and '-', \
             starting with a letter or digit",
            crate::output::inline_text(project)
        )))
    }
}

fn check_branch(flag: &str, branch: &str) -> Result<()> {
    let valid = (1..=200).contains(&branch.len())
        && (branch.bytes())
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with('/');
    if valid {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "{flag} {} is not a branch name raeva Cloud takes: use 1 to 200 of A-Z, a-z, \
             0-9, '.', '_', '/' and '-', without '..', '//', a leading '-' or '/', or a \
             trailing '/'",
            crate::output::inline_text(branch)
        )))
    }
}

/// `time` in UTC, cut to the microsecond raeva Cloud stores, or what is
/// wrong with it.
fn normalize_time(time: &str) -> std::result::Result<String, &'static str> {
    use chrono::{Datelike, Timelike};
    let parsed = DateTime::parse_from_rfc3339(time.trim())
        .map_err(|_| "is not an RFC 3339 time, such as 2026-11-20T09:14:03Z")?
        .with_timezone(&Utc);
    if parsed.nanosecond() >= 1_000_000_000 {
        return Err("is a leap second, which raeva Cloud does not take");
    }
    if !(1970..=9999).contains(&parsed.year()) {
        return Err("is outside the years 1970 to 9999 in UTC");
    }
    let micros = parsed
        .with_nanosecond(parsed.nanosecond() / 1000 * 1000)
        .unwrap_or(parsed);
    Ok(micros.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

/// The committer time of `commit`, which is already checked to be a full
/// id in lower case, as the git repository holding `root` records it. An
/// id of another object, such as an annotated tag, is refused with the
/// commit it names. Reads only.
fn git_committer_time(root: &std::path::Path, commit: &str) -> Result<String> {
    let hint = "or give the time with --committed-at";
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", "-s", "--no-show-signature", "--format=%H %cI"])
        .arg(format!("{commit}^{{commit}}"))
        // A partial clone's missing commit would make git fetch it, running
        // what the repository's configuration names, and maybe ask for a
        // password, so both are off.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| {
            CliError::Usage(format!(
                "could not run git to read the committer time of {commit} ({err}); {hint}"
            ))
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let (named, time) = stdout.trim().split_once(' ').unwrap_or_default();
    if output.status.success() && named != commit {
        return Err(CliError::Usage(format!(
            "--commit {commit} is not a commit but names the commit {}: give that id",
            crate::output::inline_text(named)
        )));
    }
    match normalize_time(time) {
        Ok(time) if output.status.success() => Ok(time),
        Err(problem) if output.status.success() => Err(CliError::Usage(format!(
            "the committer time git gives for {commit} {problem}; {hint}"
        ))),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.lines().next().unwrap_or("").trim();
            let detail = truncated(&crate::output::inline_text(detail), MAX_SERVER_TEXT);
            Err(CliError::Usage(match detail.is_empty() {
                true => format!("git did not give the committer time of {commit}; {hint}"),
                false => {
                    format!("git did not give the committer time of {commit}: {detail}; {hint}")
                }
            }))
        }
    }
}

/// Refuse a document raeva Cloud would refuse for a value the lock
/// records but Cloud does not take, naming it: Cloud counts bytes where the
/// lock counts characters, and bounds module paths and platforms the lock
/// does not.
fn check_sendable(document: &PushDocument) -> Result<()> {
    let refuse = |what: String, rule: &str| {
        Err(CliError::Cloud {
            failure: CloudFailure::Refused,
            message: format!("raeva Cloud does not take {what}: {rule}; nothing was sent"),
            hints: Vec::new(),
        })
    };
    let shown = |text: &str| truncated(&crate::output::inline_text(text), 60);
    let text_rule = format!("it takes 1 to {MAX_TEXT_BYTES} bytes");
    if document.platforms.is_empty() {
        return refuse(
            "a lock without a platform".to_string(),
            &format!("run {} to lock one", crate::output::command_line("sync")),
        );
    }
    for platform in &document.platforms {
        if platform.platform.len() > MAX_PLATFORM_BYTES {
            return refuse(
                format!("the platform {}", shown(&platform.platform)),
                &format!("it takes at most {MAX_PLATFORM_BYTES} bytes"),
            );
        }
        for module in &platform.modules {
            if module.path.len() > MAX_MODULE_PATH_BYTES {
                return refuse(
                    format!("the module path {}", shown(&module.path)),
                    &format!("it takes at most {MAX_MODULE_PATH_BYTES} bytes"),
                );
            }
            for package in &module.packages {
                let name = || format!("{}:{} in {}", package.group, package.artifact, module.path);
                let fields = [
                    ("type", Some(&package.type_)),
                    ("scope", package.scope.as_ref()),
                ];
                for (field, value) in fields {
                    if let Some(value) = value.filter(|value| value.len() > MAX_TEXT_BYTES) {
                        return refuse(
                            format!("the {field} {} of {}", shown(value), name()),
                            &text_rule,
                        );
                    }
                }
                if package.repositories.len() > MAX_REPOSITORY_IDS {
                    return refuse(
                        format!(
                            "{} repository ids for {}",
                            package.repositories.len(),
                            name()
                        ),
                        &format!("it takes at most {MAX_REPOSITORY_IDS} per package"),
                    );
                }
                if let Some(id) = (package.repositories.iter())
                    .find(|id| !(1..=MAX_TEXT_BYTES).contains(&id.len()))
                {
                    return refuse(
                        format!("the repository id {} of {}", shown(id), name()),
                        &format!(
                            "{text_rule}; give the repository an <id> of that length in the \
                             POM or settings.xml and run {}",
                            crate::output::command_line("sync")
                        ),
                    );
                }
            }
        }
    }
    Ok(())
}

async fn send(
    client: &reqwest::Client,
    config: &rv_config::Config,
    target: &CloudTarget,
    body: Vec<u8>,
    policy: &RetryPolicy,
    session: &Session,
) -> Result<PushAnswer> {
    use secrecy::ExposeSecret;
    let cooldown = Cooldown::default();
    let attempt = || async {
        let response = client
            .post(target.route("pushes"))
            .bearer_auth(target.token.expose_secret())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body.clone())
            .send()
            .await
            .map_err(|err| transport_outcome(Failure::Transport(err)))?;
        answer(response).await
    };
    let output = session.output().clone();
    let on_retry = |failure: &Failure, wait: Duration| {
        output.note(&format!(
            "Retrying the push to raeva Cloud in {:.1} s: {}",
            wait.as_secs_f64(),
            describe(failure)
        ));
    };
    let refused = |_: &_, status, _| Failure::Status {
        status,
        error: None,
        code: None,
    };
    let failure = match rv_http::retry::run(policy, &cooldown, attempt, on_retry, refused).await {
        Ok(answer) => return Ok(answer),
        Err(failure) => failure,
    };
    let proxy_wants_credentials = match &failure {
        Failure::Transport(err) => {
            let timeout = Duration::from_secs(config.network.timeout);
            (rv_repo::proxy_credentials_refusal(config, err, &target.endpoint, timeout).await)
                .is_some()
        }
        _ => false,
    };
    Err(diagnose(
        failure,
        target,
        proxy_wants_credentials,
        &session.hint_env(),
    ))
}

async fn answer(response: reqwest::Response) -> std::result::Result<PushAnswer, Outcome<Failure>> {
    let status = response.status();
    let body = cloud::reply(response, MAX_RESPONSE_BYTES).await?;
    serde_json::from_slice(&body).map_err(|_| {
        Outcome::permanent(Failure::Invalid(format!(
            "raeva Cloud answered {} without the id, created, project, commit, branch, \
             current and url of the push",
            status.as_u16()
        )))
    })
}

/// An answer whose body broke off: raeva Cloud was reached, and the push
/// is safe to repeat.
fn broke_off(failure: &Failure, host: &str) -> CliError {
    CliError::Cloud {
        failure: CloudFailure::Network,
        message: format!(
            "raeva Cloud at {host} answered, but its answer broke off: {}",
            describe(failure)
        ),
        hints: vec!["The push is safe to repeat".to_string()],
    }
}

/// `proxy_wants_credentials`: the proxy answered the tunnel with a 407 that
/// hyper-util did not tell apart.
fn diagnose(
    failure: Failure,
    target: &CloudTarget,
    proxy_wants_credentials: bool,
    env: &HintEnv,
) -> CliError {
    let host = target.endpoint.host_str().unwrap_or("").to_string();
    let message = match &failure {
        Failure::Invalid(_) => format!(
            "raeva Cloud at {host} answered, but raeva cannot use the answer: {}",
            describe(&failure)
        ),
        _ => format!(
            "raeva Cloud at {host} refused the push: {}",
            describe(&failure)
        ),
    };
    let (kind, hints) = match &failure {
        // The answer's body broke off: Cloud was reached.
        Failure::Truncated { .. } => {
            return broke_off(&failure, &host);
        }
        Failure::Transport(err) if err.is_body() || err.is_decode() => {
            return broke_off(&failure, &host);
        }
        Failure::Transport(err) => {
            return unreached(&failure, err, &host, proxy_wants_credentials, env);
        }
        Failure::Status { status, .. }
            if matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) =>
        {
            (
                CloudFailure::Auth,
                vec![format!(
                    "{TOKEN_ENV} must hold an API token of the org with the write:inventory \
                     scope (or write, admin or *), from a member with the write, admin or \
                     owner role; a token bound to another org is refused"
                )],
            )
        }
        Failure::Status { status, .. } if *status == StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            (CloudFailure::ProxyAuth, Vec::new())
        }
        Failure::Status { status, .. } if is_busy(*status) => (
            CloudFailure::Network,
            vec!["The push is safe to repeat".to_string()],
        ),
        Failure::Status {
            code: Some(code),
            error: Some(error),
            ..
        } if code == "invalid_document" && error.starts_with("committed_at:") => (
            CloudFailure::Refused,
            vec![
                "raeva sends --committed-at, else git's committer time, which the clock of the \
                 machine that made the commit set; raeva Cloud stores the push once its own \
                 clock is within 5 minutes of that time"
                    .to_string(),
            ],
        ),
        Failure::Status { .. } | Failure::Invalid(_) => (CloudFailure::Refused, Vec::new()),
    };
    CliError::Cloud {
        failure: kind,
        message,
        hints,
    }
}

/// A push that got no answer from raeva Cloud: the connection, TLS or a
/// proxy stopped it first.
fn unreached(
    failure: &Failure,
    err: &reqwest::Error,
    host: &str,
    proxy_wants_credentials: bool,
    env: &HintEnv,
) -> CliError {
    use rv_http::transient::TunnelRefusal;
    let message = format!(
        "could not reach raeva Cloud at {host}: {}",
        describe(failure)
    );
    let tunnel = rv_http::transient::tunnel_refusal(err);
    let (failure, hints) = if tunnel == Some(TunnelRefusal::AuthRequired) || proxy_wants_credentials
    {
        (
            CloudFailure::ProxyAuth,
            crate::error::report::proxy_credentials_hint(env)
                .into_iter()
                .collect(),
        )
    } else if rv_http::tls_cause(err).is_some_and(rv_http::tls_failure_is_permanent) {
        let remedy = match rv_http::trust_roots() {
            rv_http::TrustRoots::Environment { .. } => {
                "add its CA to SSL_CERT_FILE or SSL_CERT_DIR, which replace the OS trust store"
            }
            _ => "install its CA into your OS trust store",
        };
        (
            CloudFailure::Tls,
            vec![format!(
                "If the server certificate is not trusted, {remedy}"
            )],
        )
    } else {
        let mut hints = Vec::new();
        // The proxy variables are not read while a file names a proxy.
        let proxies = match env.file_proxies.is_empty() {
            true => &env.env_proxies,
            false => &env.file_proxies,
        };
        if (tunnel.is_some() || rv_http::transient::tunnel_closed(err)) && !proxies.is_empty() {
            hints.push(format!(
                "raeva connects through the proxy {}; check that it lets connections to {host} \
                 through",
                proxies.join(" and ")
            ));
        }
        hints.push("The push is safe to repeat".to_string());
        (CloudFailure::Network, hints)
    };
    CliError::Cloud {
        failure,
        message,
        hints,
    }
}

/// raeva Cloud's answer to a push. Only these fields are printed.
#[derive(Debug, Serialize, Deserialize)]
struct PushAnswer {
    id: String,
    created: bool,
    project: String,
    commit: String,
    branch: Option<String>,
    current: bool,
    url: String,
}

impl CommandOutput for PushAnswer {
    fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let text = |text: &str| truncated(&crate::output::inline_text(text), MAX_SERVER_TEXT);
        let stored = match self.created {
            true => "stored",
            false => "already stored",
        };
        let current = match (&self.branch, self.current) {
            (Some(branch), true) => format!(", current on {}", text(branch)),
            (Some(branch), false) => {
                format!(", not current on {}: it has a later commit", text(branch))
            }
            (None, _) => ", history only".to_string(),
        };
        human.success(format!(
            "Pushed the inventory: {} {stored}{current}",
            text(&self.id)
        ))?;
        human.line(format!("  {}", text(&self.url)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An HTTP/2 answer that a `NO_ERROR` reset ends short of its length
    /// reached raeva Cloud, as an HTTP/1 answer that breaks off did.
    #[tokio::test]
    async fn an_http2_answer_short_of_its_length_reached_cloud() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut conn) = h2::server::handshake(socket).await else {
                return;
            };
            while let Some(Ok((_, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    let head = http::Response::builder()
                        .status(201)
                        .header("content-length", "400")
                        .body(())
                        .unwrap();
                    let mut body = respond.send_response(head, false).unwrap();
                    body.send_data(bytes::Bytes::from_static(b"{\"id\": \"0193"), false)
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    body.send_reset(h2::Reason::NO_ERROR);
                });
            }
        });
        let client = rv_http::client_builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let endpoint = reqwest::Url::parse(&format!("http://{addr}/push")).unwrap();
        let response = client.post(endpoint.clone()).send().await.unwrap();
        let Err(rv_http::retry::Outcome::Transient(failure)) = answer(response).await else {
            panic!("not a transient failure");
        };
        let target = CloudTarget {
            endpoint,
            token: secrecy::SecretString::from("t".to_string()),
        };
        let error = diagnose(failure, &target, false, &crate::error::HintEnv::discover());
        let CliError::Cloud {
            failure,
            message,
            hints,
        } = error
        else {
            panic!("{error:?}");
        };
        assert!(matches!(failure, CloudFailure::Network), "{message}");
        assert!(
            message.contains("answered, but its answer broke off"),
            "{message}"
        );
        assert_eq!(hints, ["The push is safe to repeat"]);
    }

    /// raeva Cloud's `docs/inventory/push-format-1.json`, the example both
    /// sides test against.
    #[test]
    fn the_cloud_example_reads_as_a_document_and_writes_back() {
        let text = std::fs::read_to_string(rv_test_support::fixtures::path(
            "cloud-inventory/push-format-1.json",
        ))
        .unwrap();
        let document: PushDocument = serde_json::from_str(&text).unwrap();
        let mut expected: Value = serde_json::from_str(&text).unwrap();
        // The example spells out one absent classifier as null.
        drop_nulls(&mut expected);
        let mut written = serde_json::to_value(&document).unwrap();
        drop_nulls(&mut written);
        assert_eq!(written, expected);
    }

    #[test]
    fn values_cloud_counts_in_bytes_or_bounds_are_refused_before_sending() {
        let read = || -> PushDocument {
            let text = std::fs::read_to_string(rv_test_support::fixtures::path(
                "cloud-inventory/push-format-1.json",
            ))
            .unwrap();
            serde_json::from_str(&text).unwrap()
        };
        assert!(check_sendable(&read()).is_ok());
        // At each limit.
        let mut document = read();
        document.platforms[0].platform = format!("linux-{}", "x".repeat(58));
        document.platforms[0].modules[0].path = format!("{}pom.xml", "a".repeat(505));
        let package = &mut document.platforms[0].modules[1].packages[0];
        package.type_ = "t".repeat(255);
        package.repositories = vec!["r".repeat(255)];
        assert!(check_sendable(&document).is_ok());
        // 255 characters, as the lock counts them, but 510 bytes.
        let wide = "\u{e9}".repeat(255);
        for case in 0..7 {
            let mut document = read();
            let package = &mut document.platforms[0].modules[1].packages[0];
            let what = match case {
                0 => {
                    package.type_ = wide.clone();
                    "type"
                }
                1 => {
                    package.scope = Some(wide.clone());
                    "scope"
                }
                2 => {
                    package.repositories = vec!["r".repeat(256)];
                    "repository id"
                }
                3 => {
                    package.repositories = vec![String::new()];
                    "repository id"
                }
                4 => {
                    document.platforms[0].modules[0].path = format!("{}pom.xml", "a/".repeat(300));
                    "module path"
                }
                5 => {
                    document.platforms.clear();
                    "without a platform"
                }
                _ => {
                    document.platforms[0].platform = format!("linux-{}", "x".repeat(60));
                    "platform"
                }
            };
            let error = check_sendable(&document).unwrap_err().to_string();
            assert!(error.contains(what), "{what}: {error}");
            assert!(error.contains("nothing was sent"), "{error}");
        }
    }

    /// Every null but a package's `scope`, which is null for a plugin role.
    fn drop_nulls(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.retain(|key, value| key == "scope" || !value.is_null());
                map.values_mut().for_each(drop_nulls);
            }
            Value::Array(items) => items.iter_mut().for_each(drop_nulls),
            _ => {}
        }
    }

    #[test]
    fn names_follow_the_cloud_rules() {
        assert!(check_project("payments").is_ok());
        assert!(check_project("9.a_b-c").is_ok());
        for bad in ["", "Payments", "-x", ".x", &"a".repeat(65), "a b"] {
            assert!(check_project(bad).is_err(), "{bad:?}");
        }
        assert!(check_branch("--branch", "main").is_ok());
        assert!(check_branch("--branch", "release/1.2").is_ok());
        for bad in ["", "-x", "/x", "x/", "a..b", "a//b", "a b", "a@b"] {
            assert!(check_branch("--branch", bad).is_err(), "{bad:?}");
        }
        assert_eq!(valid_commit(&"A".repeat(40)).unwrap(), "a".repeat(40));
        assert!(valid_commit(&"a".repeat(64)).is_ok());
        assert!(valid_commit("abc").is_err());
        assert!(valid_commit(&"g".repeat(40)).is_err());
    }

    #[test]
    fn times_are_written_in_utc_to_the_microsecond() {
        let time = |text| normalize_time(text);
        assert_eq!(
            time("2026-11-20T10:14:03+01:00").as_deref(),
            Ok("2026-11-20T09:14:03Z")
        );
        assert_eq!(
            time("2026-11-20T09:14:03.876Z").as_deref(),
            Ok("2026-11-20T09:14:03.876Z")
        );
        assert_eq!(
            time("2026-11-20T09:14:03.1234567899Z").as_deref(),
            Ok("2026-11-20T09:14:03.123456Z")
        );
        for bad in [
            "yesterday",
            "9999-12-31T23:59:59-01:00",
            "1969-12-31T23:59:59Z",
            "2016-12-31T23:59:60Z",
        ] {
            assert!(time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_https_or_loopback_http_is_used() {
        let url = |base| cloud::endpoint(base, "acme").map(|url| url.to_string());
        assert_eq!(
            url("https://cloud.example/api/").unwrap(),
            "https://cloud.example/api/orgs/acme/inventory"
        );
        assert!(url("http://127.0.0.1:8080").is_ok());
        assert!(url("http://[::1]:8080").is_ok());
        assert!(url("http://localhost:8080").is_ok());
        assert!(url("http://[::ffff:127.0.0.1]:8080").is_ok());
        assert!(url("http://localhost.:8080").is_ok());
        assert!(url("http://localhost..:8080").is_err());
        for bad in [
            "http://cloud.example",
            "http://localhost.example",
            "http://[::ffff:10.0.0.1]",
            "ftp://cloud.example",
            "https://user:pass@cloud.example",
            "https://cloud.example/?token=x",
            "cloud.example",
        ] {
            assert!(url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn server_text_is_one_short_line() {
        let body = format!(
            r#"{{"error":"bad\nvalue {}","code":"invalid_document"}}"#,
            "x".repeat(400)
        );
        let (error, code) = cloud::server_text(body.as_bytes());
        let error = error.unwrap();
        assert!(!error.contains('\n'));
        assert!(error.chars().count() <= MAX_SERVER_TEXT + 3);
        assert_eq!(code.as_deref(), Some("invalid_document"));
        assert_eq!(cloud::server_text(b"<html>"), (None, None));
    }
}
