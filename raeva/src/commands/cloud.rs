//! Read the dependency inventory in raeva Cloud.
//!
//! The target and HTTP client setup are shared with `lock push`: a token is
//! read only from `RAEVA_CLOUD_TOKEN`, and a checkout's `[cloud]` URL is used
//! only when the user configuration names the same origin.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use clap::{Args, Subcommand};
use reqwest::StatusCode;
use rv_http::body::{BodyError, read_limited};
use rv_http::retry::{Cooldown, Outcome, RetryPolicy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::error::{CliError, CloudFailure, HintEnv, Result};
use crate::output::{CommandOutput, Human, Report, Table};
use crate::session::Session;

pub(crate) const TOKEN_ENV: &str = "RAEVA_CLOUD_TOKEN";
const URL_ENV: &str = "RAEVA_CLOUD_URL";
const ORG_ENV: &str = "RAEVA_CLOUD_ORG";
const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;
/// A projects list can contain 1000 projects with their branch names; keep a
/// bounded but useful envelope for both read endpoints.
const MAX_READ_RESPONSE_BYTES: u64 = 32 << 20;
/// The most of a server's message an error shows.
pub(crate) const MAX_SERVER_TEXT: usize = 300;

const MIN_TOKEN_CHARS: usize = 16;
const MAX_SEARCH_PAGE: usize = 1000;
const DEFAULT_FIND_LIMIT: usize = 1000;
// Older servers may ignore exact_version. Bound sequential requests even
// when most rows are filtered out, and return the cursor for the next page.
const MAX_SEARCH_PAGES: usize = 8;

#[derive(Debug, Args)]
#[command(after_long_help = crate::commands::util::help_examples(&[
    ("cloud projects", "Check which projects have a default-branch lock"),
    ("cloud find org.apache.logging.log4j:log4j-core", "See where the package is used"),
]))]
pub(crate) struct CloudArgs {
    #[command(subcommand)]
    command: CloudCommand,
}

#[derive(Debug, Subcommand)]
enum CloudCommand {
    /// List the projects with inventory snapshots in the organization
    #[command(after_long_help = crate::commands::util::help_examples(&[
        ("cloud projects --org acme", "Check which projects have a current lock"),
    ]))]
    Projects(CloudTargetArgs),
    /// Find a package by name or coordinate in the organization's inventory
    Find(CloudFindArgs),
    /// Compare package versions across current default-branch locks
    Versions(CloudVersionsArgs),
}

#[derive(Debug, Args)]
#[command(after_long_help = crate::commands::util::help_examples(&[
    ("cloud find log4j", "Look for log4j in package groups and names"),
    ("cloud find org.apache.logging.log4j:log4j-core:2.17.1", "Find projects using this exact version"),
    ("cloud find org.apache.logging.log4j:log4j-core --project payments --history", "Include older locks for payments"),
]))]
struct CloudFindArgs {
    #[arg(
        value_name = "PACKAGE",
        help = "Part of a name, or GROUP:ARTIFACT[:VERSION] for an exact match"
    )]
    package: String,

    /// Restrict matches to one inventory project
    #[arg(long, value_name = "NAME")]
    project: Option<String>,

    /// Search snapshots of this commit, including non-current ones
    #[arg(long, value_name = "COMMIT")]
    commit: Option<String>,

    /// Include older snapshots for an exact coordinate
    #[arg(long)]
    history: bool,

    #[command(flatten)]
    page: InventoryPage,
}

#[derive(Debug, Args)]
#[command(after_long_help = crate::commands::util::help_examples(&[
    ("cloud versions org.apache.logging.log4j:log4j-core --target 2.17.1", "Check which projects still use other versions"),
]))]
struct CloudVersionsArgs {
    /// Exact package to compare
    #[arg(value_name = "GROUP:ARTIFACT")]
    package: String,

    /// Count projects on this page using a different version
    #[arg(long, value_name = "VERSION", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    target: Option<String>,

    #[command(flatten)]
    page: InventoryPage,
}

#[derive(Debug, Args)]
struct InventoryPage {
    /// Maximum matches to show (1 to 1000)
    #[arg(long, default_value_t = DEFAULT_FIND_LIMIT, value_parser = parse_limit)]
    limit: usize,

    /// Continue the same search from next_cursor in the previous JSON result
    #[arg(long, value_name = "CURSOR")]
    cursor: Option<String>,

    #[command(flatten)]
    cloud: CloudTargetArgs,
}

#[derive(Debug, Args)]
pub(super) struct CloudTargetArgs {
    /// The raeva Cloud API URL; default: RAEVA_CLOUD_URL, else [cloud] url
    #[allow(rustdoc::broken_intra_doc_links)]
    #[arg(long)]
    pub(super) url: Option<String>,

    /// The org's slug or id; default: RAEVA_CLOUD_ORG, else [cloud] org
    #[allow(rustdoc::broken_intra_doc_links)]
    #[arg(long)]
    pub(super) org: Option<String>,
}

fn parse_limit(value: &str) -> std::result::Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|value| (1..=MAX_SEARCH_PAGE).contains(value))
        .ok_or_else(|| format!("must be from 1 to {MAX_SEARCH_PAGE}"))
}

/// Where a Cloud request goes, with the token that may send it.
pub(crate) struct CloudTarget {
    pub(crate) endpoint: reqwest::Url,
    pub(crate) token: secrecy::SecretString,
}

impl CloudTarget {
    pub(crate) fn resolve(
        url: Option<&str>,
        org: Option<&str>,
        cloud: &rv_config::CloudConfig,
        token: Option<String>,
        user_config: &str,
    ) -> Result<Self> {
        let setting = |flag: Option<&str>, env: &str, file: Option<&String>| {
            flag.map(str::to_owned)
                .or_else(|| std::env::var(env).ok().filter(|value| !value.is_empty()))
                .or_else(|| file.cloned())
        };
        let given = url.map(str::to_owned).or_else(|| {
            std::env::var(URL_ENV)
                .ok()
                .filter(|value| !value.is_empty())
        });
        let url = match (given, &cloud.project_url, &cloud.user_url) {
            (Some(given), _, _) => given,
            (None, Some(project), user) => {
                project_origin_named(project, user.as_deref(), user_config)?;
                project.clone()
            }
            (None, None, Some(user)) => user.clone(),
            (None, None, None) => {
                return Err(config_error(format!(
                    "no raeva Cloud URL: pass --url, set {URL_ENV}, or set url in the [cloud] \
                     table of raeva.toml or of the user config {user_config}"
                )));
            }
        };
        let org = setting(org, ORG_ENV, cloud.org.as_ref()).ok_or_else(|| {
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
        Ok(Self {
            endpoint: endpoint(&url, &org)?,
            token: secrecy::SecretString::from(token),
        })
    }

    pub(super) fn route(&self, leaf: &str) -> reqwest::Url {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .expect("validated HTTP URL")
            .push(leaf);
        url
    }
}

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

/// Build the common Cloud client. Proxies are read from the user config, and
/// a loopback server is contacted directly so a local token is not sent to a
/// proxy.
pub(crate) fn client(
    config: &rv_config::Config,
    target: &CloudTarget,
    timeout: Duration,
) -> Result<reqwest::Client> {
    let mut builder = rv_http::client_defaults()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if !loopback(&target.endpoint) {
        for proxy in rv_repo::configured_proxies(config)? {
            builder = builder.proxy(proxy);
        }
    }
    builder
        .build()
        .map_err(|err| CliError::Internal(format!("HTTP client: {err}")))
}

pub(crate) async fn run(args: &CloudArgs, session: &Session) -> Result<Report> {
    let (name, options) = match &args.command {
        CloudCommand::Projects(target) => ("cloud projects", target),
        CloudCommand::Find(args) => ("cloud find", &args.page.cloud),
        CloudCommand::Versions(args) => ("cloud versions", &args.page.cloud),
    };
    let reader = connect(session, name, options).await?;
    match &args.command {
        CloudCommand::Projects(_) => Ok(Report::data(reader.projects().await?)),
        CloudCommand::Find(args) => Ok(Report::data(reader.find(args).await?)),
        CloudCommand::Versions(args) => Ok(Report::data(reader.versions(args).await?)),
    }
}

async fn connect(session: &Session, name: &str, options: &CloudTargetArgs) -> Result<Reader> {
    let token = token_from_env();
    let config = session
        .blocking("config load", Session::lock_config)
        .await?;
    session.require_network(name, "queries raeva Cloud")?;
    let env = session.hint_env();
    let target = CloudTarget::resolve(
        options.url.as_deref(),
        options.org.as_deref(),
        &config.cloud,
        token,
        &env.user_config_location(),
    )?;
    let timeout = Duration::from_secs(config.network.timeout);
    Ok(Reader {
        client: client(&config, &target, timeout)?,
        policy: RetryPolicy::new(config.network.retries, timeout),
        target,
        env,
    })
}

pub(super) async fn version_targets(
    session: &Session,
    options: &CloudTargetArgs,
) -> Result<Vec<super::lock_check_versions::Target>> {
    #[derive(Deserialize)]
    struct Response {
        targets: Vec<super::lock_check_versions::Target>,
    }
    let reader = connect(session, "lock check-versions --cloud", options).await?;
    let answer: Response = reader
        .get(reader.target.route("targets"), "version targets")
        .await?;
    Ok(answer.targets)
}

struct Reader {
    client: reqwest::Client,
    target: CloudTarget,
    policy: RetryPolicy,
    env: HintEnv,
}

fn invalid_reply(problem: &str) -> CliError {
    CliError::Cloud {
        failure: CloudFailure::Refused,
        message: format!("raeva Cloud returned {problem}"),
        hints: Vec::new(),
    }
}

impl Reader {
    async fn get<T: DeserializeOwned>(&self, url: reqwest::Url, what: &str) -> Result<T> {
        let attempt = || async {
            let response = self
                .client
                .get(url.clone())
                .bearer_auth(secrecy::ExposeSecret::expose_secret(&self.target.token))
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|err| transport_outcome(Failure::Transport(err)))?;
            reply(response, MAX_READ_RESPONSE_BYTES).await
        };
        let refused = |_: &_, status, _| Failure::Status {
            status,
            error: None,
            code: None,
        };
        let body = rv_http::retry::run(
            &self.policy,
            &Cooldown::default(),
            attempt,
            |_, _| {},
            refused,
        )
        .await
        .map_err(|failure| read_diagnose(failure, &self.target, &self.env))?;
        serde_json::from_slice(&body)
            .map_err(|_| invalid_reply(&format!("an invalid {what} response")))
    }

    async fn projects(&self) -> Result<ProjectsReport> {
        self.get(self.target.route("projects"), "projects").await
    }

    async fn find(&self, args: &CloudFindArgs) -> Result<FindReport> {
        let commit = args.commit.as_deref().map(valid_commit).transpose()?;
        let history = args.history || commit.is_some();
        let mut search = self.target.route("search");
        let version = package_query(&mut search, &args.package, history)?;
        {
            let mut params = search.query_pairs_mut();
            if let Some(project) = &args.project {
                params.append_pair("project", project);
            }
            if let Some(commit) = &commit {
                params.append_pair("commit", commit);
            }
            if history {
                params.append_pair("history", "true");
            }
        }
        let coverage = async {
            if history {
                return Ok(None);
            }
            let list = self.projects().await?;
            Ok(Some(list.coverage(args.project.as_deref())))
        };
        let ((matches, next_cursor), coverage) = tokio::try_join!(
            self.pages(search, &args.page, |row: &SearchMatch| version
                .is_none_or(|v| row.version == v)),
            coverage
        )?;
        Ok(FindReport {
            query: args.package.clone(),
            history,
            project: args.project.clone(),
            limit: args.page.limit,
            coverage,
            matches,
            truncated: next_cursor.is_some(),
            next_cursor,
        })
    }

    async fn versions(&self, args: &CloudVersionsArgs) -> Result<VersionsReport> {
        let mut url = self.target.route("versions");
        if args.package.matches(':').count() != 1 {
            return Err(CliError::Usage(
                "Use GROUP:ARTIFACT and pass any target version with --target".into(),
            ));
        }
        package_query(&mut url, &args.package, false)?;
        let (matches, next_cursor) = self
            .pages(url, &args.page, |_: &ProjectVersion| true)
            .await?;
        let remaining_on_page = args.target.as_ref().map(|target| {
            matches
                .iter()
                .filter(|row| row.version != *target)
                .map(|row| &row.project)
                .collect::<BTreeSet<_>>()
                .len()
        });
        Ok(VersionsReport {
            query: args.package.clone(),
            target: args.target.clone(),
            remaining_on_page,
            matches,
            next_cursor,
        })
    }

    async fn pages<T: DeserializeOwned>(
        &self,
        base: reqwest::Url,
        args: &InventoryPage,
        keep: impl Fn(&T) -> bool,
    ) -> Result<(Vec<T>, Option<String>)> {
        let mut cursor = args.cursor.clone();
        let mut seen = BTreeSet::new();
        let mut matches = Vec::new();
        loop {
            // Only ask for as many as we can show. A cursor resumes after a whole server page.
            let remaining = args.limit - matches.len();
            let mut url = base.clone();
            url.query_pairs_mut()
                .append_pair("limit", &remaining.to_string());
            if let Some(after) = &cursor {
                url.query_pairs_mut().append_pair("cursor", after);
            }
            let page: InventoryMatches<T> = self.get(url, "inventory").await?;
            if page.matches.len() > remaining {
                return Err(invalid_reply("more matches than requested"));
            }
            matches.extend(page.matches.into_iter().filter(&keep));
            cursor = page.next_cursor;
            match &cursor {
                None if page.truncated => {
                    return Err(invalid_reply("an incomplete page without a cursor"));
                }
                None => break,
                Some(next)
                    if next.is_empty()
                        || args.cursor.as_ref() == Some(next)
                        || !seen.insert(next.clone()) =>
                {
                    return Err(invalid_reply("an invalid or repeated inventory cursor"));
                }
                Some(_) if matches.len() == args.limit || seen.len() == MAX_SEARCH_PAGES => break,
                Some(_) => {}
            }
        }
        Ok((matches, cursor))
    }
}

/// Keep checking the version locally for servers that ignore exact_version.
fn package_query<'a>(
    url: &mut reqwest::Url,
    value: &'a str,
    history: bool,
) -> Result<Option<&'a str>> {
    use super::inventory::PackageQuery;
    let mut params = url.query_pairs_mut();
    match PackageQuery::parse(value)? {
        PackageQuery::Name(_) if history => Err(CliError::Usage(
            "Use GROUP:ARTIFACT or GROUP:ARTIFACT:VERSION with --commit or --history".into(),
        )),
        PackageQuery::Name(name) => {
            params.append_pair("q", name);
            Ok(None)
        }
        PackageQuery::Exact {
            group,
            artifact,
            version,
        } => {
            params
                .append_pair("group", group)
                .append_pair("artifact", artifact);
            if let Some(v) = version {
                params.append_pair("exact_version", v);
            }
            Ok(version)
        }
    }
}

#[derive(Debug, Deserialize)]
struct InventoryMatches<T> {
    matches: Vec<T>,
    #[serde(default)]
    truncated: bool,
    next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SearchMatch {
    project: String,
    branch: Option<String>,
    commit: String,
    committed_at: String,
    push_id: String,
    current: bool,
    platform: String,
    jdk: Option<String>,
    module: SearchModule,
    group: String,
    artifact: String,
    version: String,
    #[serde(rename = "type")]
    type_: String,
    classifier: Option<String>,
    kind: String,
    scope: Option<String>,
    direct: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SearchModule {
    path: String,
    group: String,
    artifact: String,
    version: String,
}

#[derive(Debug, Serialize)]
struct FindReport {
    query: String,
    history: bool,
    project: Option<String>,
    limit: usize,
    coverage: Option<Coverage>,
    matches: Vec<SearchMatch>,
    truncated: bool,
    next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct Coverage {
    known_projects: usize,
    missing: Vec<String>,
}

impl Coverage {
    fn render(&self, human: &mut Human<'_>, project: Option<&str>) -> io::Result<()> {
        if self.known_projects == 0 {
            if let Some(name) = project {
                return human.line(format!(
                    "Unknown project '{name}'. Run 'raeva cloud projects' to see available names."
                ));
            }
            return human.line("No known projects in this selection. Use 'raeva lock push' in CI to report a verified lock.");
        }
        let current = self.known_projects - self.missing.len();
        human.line(format!(
            "Default-branch locks: {current}/{} known projects",
            self.known_projects
        ))?;
        if !self.missing.is_empty() {
            human.line(format!(
                "No default-branch lock: {}",
                self.missing.join(", ")
            ))?;
        }
        Ok(())
    }
}

fn commit_label(commit: &str, when: &str) -> String {
    format!(
        "{}  {}",
        commit.get(..8).unwrap_or(commit),
        when.get(..10).unwrap_or(when)
    )
}

impl SearchMatch {
    fn platform_label(&self) -> String {
        match &self.jdk {
            Some(jdk) => format!("{} · JDK {jdk}", self.platform),
            None => self.platform.clone(),
        }
    }
}

impl CommandOutput for FindReport {
    fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let selection = if self.history {
            "Lock history"
        } else {
            "Default-branch locks"
        };
        human.heading(format!("{selection} for {}", self.query))?;
        if self.matches.is_empty() {
            human.line(if self.truncated {
                "No matches on this page."
            } else {
                "No matches."
            })?;
        } else {
            let by_name = !self.query.contains(':');
            let column = if by_name { "Package" } else { "Version" };
            let mut table = Table::new(["Project", column, "Module", "Use", "Lock"]);
            let first = &self.matches[0];
            let common = self
                .matches
                .iter()
                .all(|m| m.platform == first.platform && m.jdk == first.jdk);
            if common {
                human.line(first.platform_label())?;
            }
            for row in &self.matches {
                let branch = row.branch.as_deref().unwrap_or(if row.current {
                    "current"
                } else {
                    "history"
                });
                let via = if row.direct { "direct" } else { "transitive" };
                let mut version = if by_name {
                    format!("{}:{}:{}", row.group, row.artifact, row.version)
                } else {
                    row.version.clone()
                };
                if row.type_ != "jar" || row.classifier.is_some() {
                    version.push_str(&format!(":{}", row.type_));
                    if let Some(c) = &row.classifier {
                        version.push_str(&format!(":{c}"));
                    }
                }
                table.add_row([
                    format!("{} ({branch})", row.project),
                    version,
                    row.module
                        .path
                        .strip_suffix("/pom.xml")
                        .unwrap_or(&row.module.path)
                        .to_owned(),
                    format!("{} {via}", row.scope.as_ref().unwrap_or(&row.kind)),
                    if common {
                        commit_label(&row.commit, &row.committed_at)
                    } else {
                        format!(
                            "{}  {}",
                            commit_label(&row.commit, &row.committed_at),
                            row.platform_label()
                        )
                    },
                ]);
            }
            human.fitted_table(&table)?;
        }
        if self.truncated {
            human.line("More rows to search. Use --json for next_cursor and pass it to --cursor, or narrow with --project.")?;
        }
        if let Some(coverage) = &self.coverage {
            coverage.render(human, self.project.as_deref())?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ProjectVersion {
    project: String,
    push_id: String,
    version: String,
    modules: u64,
    direct: bool,
    kinds: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VersionsReport {
    query: String,
    target: Option<String>,
    remaining_on_page: Option<usize>,
    matches: Vec<ProjectVersion>,
    next_cursor: Option<String>,
}

impl CommandOutput for VersionsReport {
    fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        human.line(format!("{} in reported default-branch locks", self.query))?;
        if self.matches.is_empty() {
            return human.line("No matches.");
        }
        let mut table = Table::new(["Project", "Version", "Modules", "Use", "Kinds"]);
        for row in &self.matches {
            table.add_row([
                row.project.clone(),
                row.version.clone(),
                row.modules.to_string(),
                if row.direct { "Direct" } else { "Transitive" }.into(),
                row.kinds.join(", "),
            ]);
        }
        human.fitted_table(&table)?;
        if let (Some(target), Some(count)) = (&self.target, self.remaining_on_page) {
            human.line(format!(
                "Target {target} · Projects using another version in these results: {count}"
            ))?;
        }
        if self.next_cursor.is_some() {
            human.line("More results available. Use --json for the next cursor.")?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ProjectsReport {
    projects: Vec<ProjectSummary>,
}

impl ProjectsReport {
    fn coverage(&self, project: Option<&str>) -> Coverage {
        let mut coverage = Coverage {
            known_projects: 0,
            missing: Vec::new(),
        };
        for p in &self.projects {
            if project.is_none_or(|name| name == p.name) {
                coverage.known_projects += 1;
                if p.current.is_none() {
                    coverage.missing.push(p.name.clone());
                }
            }
        }
        coverage
    }
}

impl CommandOutput for ProjectsReport {
    fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        if !self.projects.is_empty() {
            let mut table = Table::new(["Project", "Default branch", "Branches", "Current commit"]);
            for p in &self.projects {
                table.add_row([
                    p.name.clone(),
                    p.default_branch.as_deref().unwrap_or("—").to_owned(),
                    p.branches.len().to_string(),
                    p.current.as_ref().map_or_else(
                        || "—".to_owned(),
                        |head| commit_label(&head.commit, &head.committed_at),
                    ),
                ]);
            }
            human.fitted_table(&table)?;
        }
        self.coverage(None).render(human, None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectSummary {
    name: String,
    default_branch: Option<String>,
    branches: Vec<String>,
    current: Option<ProjectHead>,
    created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectHead {
    push_id: String,
    commit: String,
    committed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    received_at: Option<String>,
}

pub(super) enum Failure {
    Transport(reqwest::Error),
    Status {
        status: StatusCode,
        error: Option<String>,
        code: Option<String>,
    },
    Invalid(String),
    Truncated {
        declared: u64,
        read: u64,
    },
}

pub(super) fn transport_outcome(failure: Failure) -> Outcome<Failure> {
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

pub(super) async fn reply(
    response: reqwest::Response,
    max_bytes: u64,
) -> std::result::Result<bytes::Bytes, Outcome<Failure>> {
    let status = response.status();
    let retry_after = rv_http::headers::retry_after(response.headers());
    if status.is_success() {
        return read_body(response, max_bytes).await;
    }
    let (error, code) = match read_body(response, MAX_ERROR_BODY_BYTES).await {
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

async fn read_body(
    response: reqwest::Response,
    limit: u64,
) -> std::result::Result<bytes::Bytes, Outcome<Failure>> {
    match read_limited(response, limit, |_| {}).await {
        Ok(body) => Ok(body),
        Err(BodyError::Transport(err)) => Err(transport_outcome(Failure::Transport(err))),
        Err(BodyError::Truncated { declared, read }) => {
            Err(Outcome::transient(Failure::Truncated { declared, read }))
        }
        Err(BodyError::TooLarge { .. }) => Err(Outcome::permanent(Failure::Invalid(
            "raeva Cloud's answer is larger than raeva reads".to_string(),
        ))),
    }
}

pub(super) fn is_busy(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT || rv_http::transient::status_is_transient(status)
}

pub(crate) fn server_text(body: &[u8]) -> (Option<String>, Option<String>) {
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

pub(crate) fn truncated(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

pub(super) fn describe(failure: &Failure) -> String {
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

fn read_diagnose(failure: Failure, target: &CloudTarget, env: &HintEnv) -> CliError {
    let host = target.endpoint.host_str().unwrap_or("");
    let description = describe(&failure);
    let (failure_kind, hints) = match &failure {
        Failure::Status { status, .. }
            if matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) =>
        {
            (
                CloudFailure::Auth,
                vec![format!(
                    "{TOKEN_ENV} must hold an API token of the org with the read:inventory scope (or read, admin or *)"
                )],
            )
        }
        Failure::Status { status, .. } if is_busy(*status) => (
            CloudFailure::Network,
            vec!["Retry the inventory query later".to_string()],
        ),
        Failure::Status { status, .. } if *status == StatusCode::PROXY_AUTHENTICATION_REQUIRED => (
            CloudFailure::ProxyAuth,
            crate::error::report::proxy_credentials_hint(env)
                .into_iter()
                .collect(),
        ),
        Failure::Transport(err)
            if rv_http::transient::tunnel_refusal(err)
                == Some(rv_http::transient::TunnelRefusal::AuthRequired) =>
        {
            (
                CloudFailure::ProxyAuth,
                crate::error::report::proxy_credentials_hint(env)
                    .into_iter()
                    .collect(),
            )
        }
        Failure::Transport(err)
            if rv_http::tls_cause(err).is_some_and(rv_http::tls_failure_is_permanent) =>
        {
            (
                CloudFailure::Tls,
                vec!["Check the raeva Cloud certificate and local trust store".to_string()],
            )
        }
        Failure::Transport(_) | Failure::Truncated { .. } => (
            CloudFailure::Network,
            vec!["Retry the inventory query".to_string()],
        ),
        Failure::Status { .. } | Failure::Invalid(_) => (CloudFailure::Refused, Vec::new()),
    };
    CliError::Cloud {
        failure: failure_kind,
        message: format!("could not read raeva Cloud inventory at {host}: {description}"),
        hints,
    }
}

fn config_error(message: String) -> CliError {
    CliError::Cloud {
        failure: CloudFailure::Config,
        message,
        hints: Vec::new(),
    }
}

/// Refuses the URL `project` of raeva.toml unless its origin is that of the
/// user config's URL. A checkout never chooses where the token goes.
fn project_origin_named(project: &str, named: Option<&str>, user_config: &str) -> Result<()> {
    let origin = |url: &str| reqwest::Url::parse(url).ok().map(|url| url.origin());
    let Some(wanted) = origin(project) else {
        return Ok(());
    };
    if named.and_then(origin).is_some_and(|named| named == wanted) {
        return Ok(());
    }
    let named = match named.and_then(origin) {
        Some(named) => format!(
            "the user config {user_config} names {}",
            named.ascii_serialization()
        ),
        None => format!("neither --url, {URL_ENV} nor the user config names one"),
    };
    Err(config_error(format!(
        "raeva.toml sends the push to {}, and {named}: raeva sends {TOKEN_ENV} only where you \
         name raeva Cloud outside the checkout. To send it there, set {URL_ENV}, or url in the \
         [cloud] table of the user config {user_config}, to that URL",
        wanted.ascii_serialization()
    )))
}

/// `{url}/orgs/{org}/inventory`, for an `https:` URL, or `http:` to
/// this machine, without credentials, a query or a fragment.
pub(crate) fn endpoint(url: &str, org: &str) -> Result<reqwest::Url> {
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
    reqwest::Url::parse(&format!("{base}/orgs/{org}/inventory")).map_err(|_| {
        config_error(format!(
            "the raeva Cloud URL {} cannot take a path",
            rv_config::redact_url(url)
        ))
    })
}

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

fn is_org_name(org: &str) -> bool {
    (1..=200).contains(&org.len())
        && org
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !org.starts_with('.')
}

pub(crate) fn valid_commit(commit: &str) -> Result<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_search_distinguishes_names_and_coordinates() {
        let mut url = reqwest::Url::parse("https://example.org/search").unwrap();
        assert_eq!(package_query(&mut url, "org.example", false).unwrap(), None);
        assert_eq!(url.query(), Some("q=org.example"));
        assert!(package_query(&mut url, "org.example", true).is_err());
        assert!(package_query(&mut url, "org.example:lib:", true).is_err());
        assert!(package_query(&mut url, "org/example:lib", false).is_err());
        assert_eq!(
            package_query(&mut url, "org.example:lib", true).unwrap(),
            None
        );
        assert_eq!(
            package_query(&mut url, "org.example:lib:1:extra", true).unwrap(),
            Some("1:extra")
        );
    }

    #[test]
    fn project_without_a_current_head_is_printable() {
        let report = ProjectsReport {
            projects: vec![ProjectSummary {
                name: "new-project".to_string(),
                default_branch: Some("main".to_string()),
                branches: vec!["feature/x".to_string()],
                current: None,
                created_at: "2026-12-12T00:00:00Z".to_string(),
            }],
        };
        let value = report.to_json().unwrap();
        assert!(value["projects"][0]["current"].is_null());
    }

    #[test]
    fn inventory_routes_keep_the_deployment_prefix() {
        let target = CloudTarget {
            endpoint: reqwest::Url::parse("https://cloud.example/api/orgs/acme/inventory").unwrap(),
            token: secrecy::SecretString::from("token-token-token".to_string()),
        };
        assert_eq!(
            target.route("search").as_str(),
            "https://cloud.example/api/orgs/acme/inventory/search"
        );
    }
}
