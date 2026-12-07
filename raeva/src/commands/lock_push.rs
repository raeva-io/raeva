//! `raeva lock push`: send what raeva.lock resolved to raeva Cloud's
//! dependency inventory. The document follows raeva Cloud's
//! `docs/inventory.md`, format 1; nothing else in raeva talks to Cloud.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use clap::Args;
use reqwest::StatusCode;
use rv_http::body::{BodyError, read_limited};
use rv_http::retry::{Cooldown, Outcome, RetryPolicy};
use rv_lock::{LockArtifact, LockModule, LockPlatform, Lockfile, PackageSource, PluginRole, Scope};
use rv_maven_types::ArtifactCoord;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;

use crate::error::{CliError, CloudFailure, HintEnv, Result};
use crate::output::{CommandOutput, Human, Report};
use crate::session::Session;

/// The document format this raeva sends.
const FORMAT: u32 = 1;
/// The environment variable that holds the API token, the only place raeva
/// takes it from.
pub(crate) const TOKEN_ENV: &str = "RAEVA_CLOUD_TOKEN";
const URL_ENV: &str = "RAEVA_CLOUD_URL";
const MIN_TOKEN_CHARS: usize = 16;
const ORG_ENV: &str = "RAEVA_CLOUD_ORG";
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
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;
/// The most of a server's message an error shows.
const MAX_SERVER_TEXT: usize = 300;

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
    platforms: Vec<PushPlatform>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushPlatform {
    platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jdk: Option<String>,
    modules: Vec<PushModule>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushModule {
    path: String,
    group: String,
    artifact: String,
    version: String,
    packaging: String,
    packages: Vec<PushPackage>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushPackage {
    group: String,
    artifact: String,
    version: String,
    #[serde(rename = "type")]
    type_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    classifier: Option<String>,
    kind: String,
    scope: Option<String>,
    direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    repositories: Vec<String>,
}

/// What identifies a package in its module, as Cloud does.
type PackageKey = (String, String, String, String, Option<String>, String);

/// The value of [`TOKEN_ENV`] unless blank, hidden from every output when it
/// is long enough to be a token.
pub(crate) fn token_from_env() -> Option<String> {
    let token = std::env::var(TOKEN_ENV)
        .ok()
        .filter(|token| !token.trim().is_empty());
    if let Some(token) = token
        .as_deref()
        .filter(|t| t.chars().count() >= MIN_TOKEN_CHARS)
    {
        rv_config::register_literal_secret(token);
    }
    token
}

pub(crate) async fn run(args: &LockPushArgs, session: &Session) -> Result<Report> {
    // Before anything quotes input, so no message can show the token.
    let token = token_from_env();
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
            Some(Target::resolve(args, &config.cloud, token, &user_config)?)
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
        platforms: lock.platforms.iter().map(|p| platform(&lock, p)).collect(),
    };
    check_sendable(&document)?;
    let Some(target) = target else {
        let text = serde_json::to_string_pretty(&document)?;
        return Ok(Report::document(text));
    };
    let body = serde_json::to_vec(&document)?;
    let timeout = Duration::from_secs(config.network.timeout).max(MIN_PUSH_TIMEOUT);
    let mut builder = rv_http::client_defaults()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    // A push to this machine goes through no proxy, so the token is sent
    // only to the host the URL names.
    if !loopback(&target.endpoint) {
        for proxy in rv_repo::configured_proxies(&config)? {
            builder = builder.proxy(proxy);
        }
    }
    let client = builder
        .build()
        .map_err(|err| CliError::Internal(format!("HTTP client: {err}")))?;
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

/// Where the document goes, with the token that may send it.
struct Target {
    endpoint: reqwest::Url,
    token: secrecy::SecretString,
}

impl Target {
    fn resolve(
        args: &LockPushArgs,
        cloud: &rv_config::CloudConfig,
        token: Option<String>,
        user_config: &str,
    ) -> Result<Self> {
        let setting = |flag: &Option<String>, env: &str, file: &Option<String>| {
            (flag.clone())
                .or_else(|| std::env::var(env).ok().filter(|value| !value.is_empty()))
                .or_else(|| file.clone())
        };
        let url = setting(&args.url, URL_ENV, &cloud.url).ok_or_else(|| {
            config_error(format!(
                "no raeva Cloud URL: pass --url, set {URL_ENV}, or set url in the [cloud] table \
                 of raeva.toml or of the user config {user_config}"
            ))
        })?;
        let org = setting(&args.org, ORG_ENV, &cloud.org).ok_or_else(|| {
            config_error(format!(
                "no raeva Cloud org: pass --org, set {ORG_ENV}, or set org in the [cloud] table \
                 of raeva.toml or of the user config {user_config}"
            ))
        })?;
        let Some(token) = token else {
            return Err(config_error(format!(
                "{TOKEN_ENV} is not set: raeva takes the raeva Cloud API token only from it"
            )));
        };
        // Output hides every occurrence of the token, which would mangle
        // ordinary text for a value this short; no API token is.
        if token.chars().count() < MIN_TOKEN_CHARS {
            return Err(config_error(format!(
                "{TOKEN_ENV} holds {} characters, too few for a raeva Cloud API token",
                token.chars().count()
            )));
        }
        if !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(config_error(format!(
                "{TOKEN_ENV} holds a character other than visible ASCII, which no raeva Cloud \
                 API token has"
            )));
        }
        if !is_org_name(&org) {
            return Err(config_error(format!(
                "the raeva Cloud org {} is not a slug or id: use 1 to 200 of a-z, A-Z, 0-9, \
                 '.', '_' and '-'",
                crate::output::inline_text(&org)
            )));
        }
        let endpoint = endpoint(&url, &org)?;
        Ok(Self {
            endpoint,
            token: secrecy::SecretString::from(token),
        })
    }
}

fn config_error(message: String) -> CliError {
    CliError::Cloud {
        failure: CloudFailure::Config,
        message,
        hints: Vec::new(),
    }
}

/// Whether `url` names this machine: `localhost`, with or without a
/// trailing dot, or a loopback address.
fn loopback(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(name)) => {
            (name.strip_suffix('.').unwrap_or(name)).eq_ignore_ascii_case("localhost")
        }
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).to_canonical().is_loopback(),
        None => false,
    }
}

/// `{url}/orgs/{org}/inventory/pushes`, for an `https:` URL, or `http:` to
/// this machine, without credentials, a query or a fragment.
fn endpoint(url: &str, org: &str) -> Result<reqwest::Url> {
    if let Some(part) = rv_config::secret_url_part(url) {
        return Err(config_error(format!(
            "the raeva Cloud URL {} has {part}; give the token in {TOKEN_ENV} and the URL \
             without it",
            rv_config::redact_url(url)
        )));
    }
    let parsed = reqwest::Url::parse(url)
        .ok()
        .filter(|parsed| parsed.has_host())
        .ok_or_else(|| {
            config_error(format!(
                "the raeva Cloud URL {} is not an http(s) URL",
                rv_config::redact_url(url)
            ))
        })?;
    match parsed.scheme() {
        "https" => {}
        "http" if loopback(&parsed) => {}
        _ => {
            return Err(config_error(format!(
                "the raeva Cloud URL {} must use https (http only to this machine)",
                rv_config::redact_url(url)
            )));
        }
    }
    let base = parsed.as_str().trim_end_matches('/');
    reqwest::Url::parse(&format!("{base}/orgs/{org}/inventory/pushes")).map_err(|_| {
        config_error(format!(
            "the raeva Cloud URL {} cannot take a path",
            rv_config::redact_url(url)
        ))
    })
}

fn is_org_name(org: &str) -> bool {
    (1..=200).contains(&org.len())
        && org
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !org.starts_with('.')
}

fn valid_commit(commit: &str) -> Result<String> {
    let lower = commit.to_ascii_lowercase();
    if matches!(lower.len(), 40 | 64) && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(lower)
    } else {
        Err(CliError::Usage(format!(
            "--commit {} is not a full commit id: give its 40 or 64 hex digits",
            crate::output::inline_text(commit)
        )))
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

fn platform(lock: &Lockfile, entry: &LockPlatform) -> PushPlatform {
    let rows: BTreeMap<&ArtifactCoord, &LockArtifact> = (entry.artifacts.iter())
        .map(|row| (&row.coordinate, row))
        .collect();
    let tables = entry.plugins.as_ref();
    // A plugin row's origins include those the plugin sets read it from.
    let ids = |row: &LockArtifact, plugin: bool| -> Vec<String> {
        let maps = [
            Some(entry.repo_ids.as_ref().unwrap_or(&lock.repo_ids)),
            tables.filter(|_| plugin).map(|tables| &tables.repo_ids),
        ];
        let shared = (tables.filter(|_| plugin))
            .and_then(|tables| tables.shared_origins.get(&row.coordinate));
        let origins = (std::iter::once(&row.repo_url).chain(&row.other_repo_urls))
            .chain(shared.into_iter().flatten());
        let ids: BTreeSet<&String> = origins
            .flat_map(|origin| maps.iter().flatten().filter_map(|map| map.get(origin)))
            .flatten()
            .collect();
        ids.into_iter().cloned().collect()
    };
    let modules = (entry.modules.iter())
        .map(|module| {
            let mut packages: BTreeMap<PackageKey, PushPackage> = BTreeMap::new();
            for package in &module.packages {
                let row = rows.get(&package.coordinate).copied();
                let (kind, sha256, repositories) = match package.source() {
                    PackageSource::Repository => (
                        "dependency",
                        row.and_then(row_sha256),
                        row.map(|row| ids(row, false)).unwrap_or_default(),
                    ),
                    PackageSource::Module(_) => ("module", None, Vec::new()),
                    PackageSource::System(_) => (
                        "system",
                        package
                            .system_sha256
                            .as_ref()
                            .map(|d| d.as_str().to_string()),
                        Vec::new(),
                    ),
                };
                let scope = match package.scope {
                    Scope::Empty => "?".to_string(),
                    scope => scope.lock_text().into_owned(),
                };
                add(
                    &mut packages,
                    PushPackage {
                        group: package.coordinate.group_id().to_string(),
                        artifact: package.coordinate.artifact_id().to_string(),
                        version: package.coordinate.version().to_string(),
                        type_: package.maven_type().to_string(),
                        classifier: package.coordinate.classifier().map(str::to_string),
                        kind: kind.to_string(),
                        scope: Some(scope),
                        direct: package.direct_scope.is_some(),
                        sha256,
                        repositories,
                    },
                );
            }
            let build = |coordinate: &ArtifactCoord, kind: &str, direct: bool| {
                let row = rows.get(coordinate).copied();
                PushPackage {
                    group: coordinate.group_id().to_string(),
                    artifact: coordinate.artifact_id().to_string(),
                    version: coordinate.version().to_string(),
                    type_: coordinate.extension().to_string(),
                    classifier: coordinate.classifier().map(str::to_string),
                    kind: kind.to_string(),
                    scope: None,
                    direct,
                    sha256: row.and_then(row_sha256),
                    repositories: row.map(|row| ids(row, true)).unwrap_or_default(),
                }
            };
            for jar in &module.extensions {
                let mut package = build(&jar.coord(), PluginRole::BuildExtension.as_str(), true);
                package.sha256 = Some(jar.sha256.as_str().to_string());
                add(&mut packages, package);
            }
            // A trace names no module, so its files belong to none.
            let sets = (tables.iter().flat_map(|tables| &tables.sets))
                .filter(|set| set.role != PluginRole::Record && set.modules.contains(&module.path));
            for set in sets {
                let own: Vec<Declared<'_>> = (set.coordinates.iter())
                    .filter_map(|coordinate| declared(set.role, coordinate))
                    .collect();
                for coordinate in &set.artifacts {
                    let direct = own.iter().any(|declared| declared.names(coordinate));
                    add(&mut packages, build(coordinate, set.role.as_str(), direct));
                }
            }
            push_module(module, packages.into_values().collect())
        })
        .collect();
    PushPlatform {
        platform: entry.platform.os_arch(),
        jdk: entry.platform.jdk().map(str::to_string),
        modules,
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

/// Add `package`, or for one already listed under its key, which the same
/// file in two plugin sets of one role gives, mark it direct when either is.
fn add(packages: &mut BTreeMap<PackageKey, PushPackage>, package: PushPackage) {
    let key = (
        package.group.clone(),
        package.artifact.clone(),
        package.version.clone(),
        package.type_.clone(),
        package.classifier.clone(),
        package.kind.clone(),
    );
    packages
        .entry(key)
        .and_modify(|listed| listed.direct |= package.direct)
        .or_insert(package);
}

fn push_module(module: &LockModule, packages: Vec<PushPackage>) -> PushModule {
    PushModule {
        path: module.path.clone(),
        group: module.gav.group.as_str().to_string(),
        artifact: module.gav.artifact.as_str().to_string(),
        version: module.gav.version().to_string(),
        packaging: module.packaging.clone(),
        packages,
    }
}

fn row_sha256(row: &LockArtifact) -> Option<String> {
    row.sha256().map(ToString::to_string)
}

/// A file a plugin set declares: its own coordinate.
struct Declared<'a> {
    group: &'a str,
    artifact: &'a str,
    extension: &'a str,
    classifier: Option<&'a str>,
    version: &'a str,
}

impl Declared<'_> {
    fn names(&self, coordinate: &ArtifactCoord) -> bool {
        coordinate.group_id() == self.group
            && coordinate.artifact_id() == self.artifact
            && coordinate.version() == self.version
            && coordinate.extension() == self.extension
            && coordinate.classifier() == self.classifier
    }
}

/// A plugin set's coordinate: `group:artifact:version` for a plugin or an
/// extension, the jar; `group:artifact:type[:classifier]:version` for a
/// processor path or test provider entry, where `test-jar` is the `tests`
/// jar.
fn declared(role: PluginRole, coordinate: &str) -> Option<Declared<'_>> {
    let parts: Vec<&str> = coordinate.split(':').collect();
    let (group, artifact, type_, classifier, version) = match (role, parts.as_slice()) {
        (PluginRole::ProcessorPath | PluginRole::TestProvider, [g, a, t, v]) => {
            (*g, *a, *t, None, *v)
        }
        (PluginRole::ProcessorPath | PluginRole::TestProvider, [g, a, t, c, v]) => {
            (*g, *a, *t, Some(*c), *v)
        }
        (PluginRole::ProcessorPath | PluginRole::TestProvider, _) => return None,
        (_, [g, a, v]) => (*g, *a, "jar", None, *v),
        _ => return None,
    };
    let (extension, classifier) = match type_ {
        "test-jar" => ("jar", classifier.or(Some("tests"))),
        "jar" | "maven-plugin" => ("jar", classifier),
        other => (other, classifier),
    };
    Some(Declared {
        group,
        artifact,
        extension,
        classifier,
        version,
    })
}

/// How one attempt failed.
enum Failure {
    Transport(reqwest::Error),
    Status {
        status: StatusCode,
        error: Option<String>,
        code: Option<String>,
    },
    Invalid(String),
    /// The answer ended short of its Content-Length without a transport
    /// error, as an HTTP/2 stream a `NO_ERROR` reset ends does.
    Truncated {
        declared: u64,
        read: u64,
    },
}

async fn send(
    client: &reqwest::Client,
    config: &rv_config::Config,
    target: &Target,
    body: Vec<u8>,
    policy: &RetryPolicy,
    session: &Session,
) -> Result<PushAnswer> {
    use secrecy::ExposeSecret;
    let cooldown = Cooldown::default();
    let attempt = || async {
        let response = client
            .post(target.endpoint.clone())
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

fn transport_outcome(failure: Failure) -> Outcome<Failure> {
    match &failure {
        Failure::Transport(err) if rv_http::transient::transport_is_lookup_failure(err) => {
            Outcome::Unresolved(failure)
        }
        Failure::Transport(err) if rv_http::transient::transport_is_retryable(err) => {
            Outcome::transient(failure)
        }
        _ => Outcome::permanent(failure),
    }
}

async fn answer(response: reqwest::Response) -> std::result::Result<PushAnswer, Outcome<Failure>> {
    let status = response.status();
    let retry_after = rv_http::headers::retry_after(response.headers());
    if status.is_success() {
        let body = read(response, MAX_RESPONSE_BYTES).await?;
        return serde_json::from_slice(&body).map_err(|_| {
            Outcome::permanent(Failure::Invalid(format!(
                "raeva Cloud answered {} without the id, created, project, commit, branch, \
                 current and url of the push",
                status.as_u16()
            )))
        });
    }
    // A failed read of an error body keeps the status's own outcome.
    let (error, code) = match read(response, MAX_ERROR_BODY_BYTES).await {
        Ok(body) => server_text(&body),
        Err(_) => (None, None),
    };
    let failure = Failure::Status {
        status,
        error,
        code,
    };
    if is_busy(status) {
        Err(Outcome::Busy {
            error: failure,
            status,
            retry_after,
        })
    } else {
        Err(Outcome::permanent(failure))
    }
}

/// The answers a push is retried after. A 408 is one too: a push is safe to
/// repeat, and one that ran out of time may still hold its org's turn for a
/// while, so it waits as for a busy answer.
fn is_busy(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT || rv_http::transient::status_is_transient(status)
}

async fn read(
    response: reqwest::Response,
    limit: u64,
) -> std::result::Result<Vec<u8>, Outcome<Failure>> {
    match read_limited(response, limit, |_| {}).await {
        Ok(body) => Ok(body.to_vec()),
        Err(BodyError::Transport(err)) => Err(transport_outcome(Failure::Transport(err))),
        Err(BodyError::Truncated { declared, read }) => {
            Err(Outcome::transient(Failure::Truncated { declared, read }))
        }
        Err(BodyError::TooLarge { .. }) => Err(Outcome::permanent(Failure::Invalid(
            "raeva Cloud's answer is larger than raeva reads".to_string(),
        ))),
    }
}

/// The `error` and `code` of a refusal's JSON body, as one line each and
/// cut to [`MAX_SERVER_TEXT`] characters: it is server text.
fn server_text(body: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return (None, None);
    };
    let field = |name: &str| {
        (value.get(name).and_then(Value::as_str))
            .map(|text| truncated(&crate::output::inline_text(text), MAX_SERVER_TEXT))
            .filter(|text| !text.is_empty())
    };
    (field("error"), field("code"))
}

fn truncated(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

fn describe(failure: &Failure) -> String {
    match failure {
        Failure::Transport(err) if err.is_timeout() => "the request timed out".to_string(),
        // The answer had begun: the connection was made.
        Failure::Transport(err) if err.is_body() || err.is_decode() => {
            rv_http::transient::transport_detail(err)
                .unwrap_or_else(|| "the answer ended early".to_string())
        }
        Failure::Transport(err) => {
            match rv_http::tls_cause(err).filter(|tls| rv_http::tls_failure_is_permanent(tls)) {
                Some(tls) => format!("TLS failed: {}", rv_http::describe_tls_failure(tls)),
                None => match rv_http::transient::transport_detail(err) {
                    Some(detail) => format!("could not connect: {detail}"),
                    None => "could not connect".to_string(),
                },
            }
        }
        Failure::Status {
            status,
            error,
            code,
        } => {
            let mut text = format!("HTTP {}", status.as_u16());
            if let Some(code) = code {
                text.push_str(&format!(" {code}"));
            }
            if let Some(error) = error {
                text.push_str(&format!(": {error}"));
            }
            text
        }
        Failure::Invalid(message) => message.clone(),
        Failure::Truncated { declared, read } => {
            format!("the answer ended after {read} of its {declared} bytes")
        }
    }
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
    target: &Target,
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
        let target = Target {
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
    fn plugin_sets_become_packages_of_their_modules_once_per_role() {
        use rv_lock::{PluginFiles, PluginRole, PluginSet};
        use rv_maven_types::{Digest, Gav, Sha256};
        let pinned = |coordinate: &ArtifactCoord, origin: &str| {
            let mut row = LockArtifact::new(coordinate.clone(), origin);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(
                coordinate.to_string().as_bytes(),
            ))];
            row.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            row
        };
        let coordinate =
            |artifact: &str| ArtifactCoord::new("org.example", artifact, "1.0", "jar", None);
        let mut entry = LockPlatform::single_module(
            "linux-x86_64".parse().unwrap(),
            Gav::new("com.example", "app", "1.0"),
            "jar",
            vec![pinned(&coordinate("lib"), "https://repo.example/")],
        );
        let mut files = PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let plugins = "https://plugins.example/";
        for (key, role, own, extra, declared) in [
            (
                'a',
                PluginRole::Plugin,
                "compiler",
                "shared",
                "org.example:compiler:1.0",
            ),
            (
                'b',
                PluginRole::Plugin,
                "surefire",
                "shared",
                "org.example:surefire:1.0",
            ),
            (
                'c',
                PluginRole::BuildExtension,
                "ext",
                "shared",
                "org.example:ext:1.0",
            ),
            (
                'd',
                PluginRole::ProcessorPath,
                "proc",
                "lib",
                "org.example:proc:jar:1.0",
            ),
        ] {
            let mut set = PluginSet::new(&format!("sha256:{}", key.to_string().repeat(64)), role);
            set.coordinates = vec![declared.to_string()];
            set.repo_urls = vec![plugins.to_string()];
            set.artifacts = vec![coordinate(own), coordinate(extra)];
            set.modules = vec!["pom.xml".to_string()];
            files.tables.sets.push(set);
            files.artifacts.push(pinned(&coordinate(own), plugins));
        }
        files.artifacts.push(pinned(&coordinate("shared"), plugins));
        let mut trace = PluginSet::new(&format!("sha256:{}", "e".repeat(64)), PluginRole::Record);
        trace.artifacts = vec![coordinate("traced")];
        files.tables.sets.push(trace);
        files.artifacts.push(pinned(&coordinate("traced"), plugins));
        // The processor path reads the module's lib from the plugin
        // repository too.
        (files.tables.shared_origins).insert(coordinate("lib"), [plugins.to_string()].into());
        let ids = files
            .tables
            .repo_ids
            .entry(plugins.to_string())
            .or_default();
        ids.extend(["plugins".to_string(), "central".to_string()]);
        entry.set_plugins(files, &rv_lock::RepoIds::new()).unwrap();
        let mut lock = Lockfile::new();
        lock.repo_ids.insert(
            "https://repo.example/".to_string(),
            ["corp".to_string()].into(),
        );
        entry.modules[0].extensions.push(rv_lock::ExtensionJar {
            gav: Gav::new("org.example", "modext", "1.0"),
            classifier: None,
            sha256: Sha256::from_bytes(b"modext"),
        });
        lock.platforms.push(entry);
        let document = platform(&lock, &lock.platforms[0]);
        let summary: Vec<String> = (document.modules[0].packages.iter())
            .map(|package| {
                format!(
                    "{} {} {:?} direct={} repos={} sha256={}",
                    package.artifact,
                    package.kind,
                    package.scope,
                    package.direct,
                    package.repositories.join(","),
                    package.sha256.is_some()
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                "compiler plugin None direct=true repos=central,plugins sha256=true",
                "ext build-extension None direct=true repos=central,plugins sha256=true",
                "lib dependency Some(\"compile\") direct=true repos=corp sha256=true",
                "lib processor-path None direct=false repos=central,corp,plugins sha256=true",
                "modext build-extension None direct=true repos= sha256=true",
                "proc processor-path None direct=true repos=central,plugins sha256=true",
                "shared build-extension None direct=false repos=central,plugins sha256=true",
                "shared plugin None direct=false repos=central,plugins sha256=true",
                "surefire plugin None direct=true repos=central,plugins sha256=true",
            ]
        );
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
    fn a_declared_path_names_its_own_file_only() {
        let jar = |classifier| ArtifactCoord::new("g", "a", "1", "jar", classifier);
        let path = declared(PluginRole::ProcessorPath, "g:a:jar:1").unwrap();
        assert!(path.names(&jar(None)));
        assert!(!path.names(&jar(Some("sources"))));
        let tests = declared(PluginRole::TestProvider, "g:a:test-jar:1").unwrap();
        assert!(tests.names(&jar(Some("tests"))));
        let classified = declared(PluginRole::ProcessorPath, "g:a:jar:x:1").unwrap();
        assert!(classified.names(&jar(Some("x"))));
        let plugin = declared(PluginRole::Plugin, "g:a:1").unwrap();
        assert!(plugin.names(&jar(None)));
        assert!(!plugin.names(&jar(Some("x"))));
        assert!(declared(PluginRole::Plugin, "g:a:jar:1").is_none());
    }

    #[test]
    fn only_https_or_loopback_http_is_used() {
        let url = |base| endpoint(base, "acme").map(|url| url.to_string());
        assert_eq!(
            url("https://cloud.example/api/").unwrap(),
            "https://cloud.example/api/orgs/acme/inventory/pushes"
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
        let (error, code) = server_text(body.as_bytes());
        let error = error.unwrap();
        assert!(!error.contains('\n'));
        assert!(error.chars().count() <= MAX_SERVER_TEXT + 3);
        assert_eq!(code.as_deref(), Some("invalid_document"));
        assert_eq!(server_text(b"<html>"), (None, None));
    }
}
