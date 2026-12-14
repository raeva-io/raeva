use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::auth::{Auth, CredentialFile, SentCredential};
use crate::error::{IntegritySource, RedirectRejectionKind, RepoError, Result};
use crate::proxy::{ProxyEndpoint, TunnelAnswer};
use crate::transport::Routed;
use rv_config::{redact_url, redacted_url};
use rv_http::body::{BodyError, read_limited};
use rv_http::retry::{Cooldown, Cooldowns, Outcome, RetryPolicy};
use rv_http::transient::{
    TunnelRefusal, status_is_transient, transport_is_lookup_failure, transport_is_retryable,
};
use rv_maven_types::{ArtifactCoord, Digest, HashAlgorithm, Sha256};
use rv_store::{Expect, Expectation, PutError, Staged, Store, Verified};

/// How one attempt of a repository request failed, for the shared retry
/// rule in [`rv_http::retry`].
type RetryError = Outcome<RepoError>;

/// Test hook: a build with the `testing` feature sends a request for Maven
/// Central's host to the loopback address this names, over plain HTTP, so a
/// test that leaves Central unstubbed never reaches the real one. Only the
/// request changes: the client, origins, messages and raeva.lock keep
/// Central's URL.
#[cfg(any(test, feature = "testing"))]
pub const CENTRAL_TEST_ENV: &str = "RAEVA_TEST_CENTRAL_ADDR";

/// Test hook: a build with the `testing` feature waits this many
/// milliseconds for a connection, not 10 seconds.
#[cfg(any(test, feature = "testing"))]
pub const CONNECT_TIMEOUT_TEST_ENV: &str = "RAEVA_TEST_CONNECT_TIMEOUT_MS";

/// How long a request waits for a host that has not answered in this run
/// before the wait is told.
pub const WAIT_TOLD: Duration = Duration::from_secs(3);

/// The URL a request for `url` is sent to.
fn wire_url(url: &Url) -> std::borrow::Cow<'_, str> {
    #[cfg(any(test, feature = "testing"))]
    if url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("repo1.maven.org" | "repo.maven.apache.org")
        )
        && let Some(addr) = std::env::var(CENTRAL_TEST_ENV)
            .ok()
            .and_then(|addr| addr.parse::<std::net::SocketAddr>().ok())
            .filter(|addr| addr.ip().is_loopback())
    {
        return format!("http://{addr}{}", &url[url::Position::BeforePath..]).into();
    }
    url.as_str().into()
}

fn request_error(error: reqwest::Error, url: &Url) -> RetryError {
    if let Some(rejected) = crate::transport::redirect_rejection_from_reqwest(&error) {
        return RetryError::permanent(rejected);
    }

    // Strip and reattach a redacted URL so the rendered error never exposes
    // userinfo or presigned query tokens through Debug/Display.
    let error = error.without_url().with_url(redacted_url(url));
    if transport_is_retryable(&error) {
        RetryError::transient(RepoError::Http(error))
    } else if transport_is_lookup_failure(&error) {
        RetryError::Unresolved(RepoError::Http(error))
    } else {
        RetryError::permanent(RepoError::Http(error))
    }
}

/// The failure of the `CONNECT` for `url` behind `error`, naming the proxy
/// `client` sent it to and its answer, shown for `shown`. hyper-util keeps
/// the status only of a 200 or an HTTP/1.1 407, so for another refusal the
/// proxy is asked again: by the request's next attempt, after its wait, so
/// a busy proxy is not asked twice at once, or at once when no retries are
/// configured.
async fn tunnel_error(
    client: &Routed,
    error: &reqwest::Error,
    url: &Url,
    shown: &Url,
    config: &FetchConfig,
) -> Option<RetryError> {
    let refusal = rv_http::transient::tunnel_refusal(error);
    if refusal.is_none() && !rv_http::transient::tunnel_closed(error) {
        return None;
    }
    let endpoint = client.proxy_for(url)?;
    let answer = match refusal {
        Some(TunnelRefusal::AuthRequired) => {
            TunnelAnswer::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        }
        Some(TunnelRefusal::Refused) => {
            match (config.retries > 0).then(|| ON_THE_WAY.try_with(Arc::clone).ok()) {
                Some(Some(on_the_way)) => {
                    lock(&on_the_way).tunnel_refused = Some(tunnel_of(endpoint, url));
                    TunnelAnswer::Unasked
                }
                _ => (endpoint.tunnel_answer(url, config.timeout).await)
                    .err()
                    .unwrap_or(TunnelAnswer::Unread),
            }
        }
        None => TunnelAnswer::Closed,
    };
    Some(tunnel_outcome(endpoint, answer, url, shown, config))
}

/// The outcome of a `CONNECT` for `url` that the proxy at `endpoint`
/// answered with `answer`, shown for `shown`. A busy answer is the proxy's
/// own for a 429 or 503, and for a 502 or 504 that of `url`'s server, which
/// the proxy could not reach.
fn tunnel_outcome(
    endpoint: &ProxyEndpoint,
    answer: TunnelAnswer,
    url: &Url,
    shown: &Url,
    config: &FetchConfig,
) -> RetryError {
    let (proxy, shown) = (endpoint.shown.clone(), redact_url(shown));
    let error = match answer {
        TunnelAnswer::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED) => {
            RepoError::ProxyCredentials {
                proxy,
                url: shown,
                sent: endpoint.sends_credentials(),
            }
        }
        answer => RepoError::ProxyTunnelFailed {
            proxy,
            url: shown,
            answer,
        },
    };
    match answer {
        TunnelAnswer::Status(status) if status_is_transient(status) => {
            let server = match status {
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                    proxy_cooldown(config, endpoint)
                }
                _ => cooldown_of(config, url),
            };
            RetryError::From {
                server,
                outcome: Box::new(RetryError::Busy {
                    error,
                    status,
                    retry_after: None,
                }),
            }
        }
        _ if error.is_transient() => RetryError::transient(error),
        _ => RetryError::permanent(error),
    }
}

/// The cooldown of the requests to `url`'s origin of the kind of the
/// request under way: optional (see [`optional`]) or not.
fn cooldown_of(config: &FetchConfig, url: &Url) -> Arc<Cooldown> {
    let cooldown = match OPTIONAL.try_with(|_| ()) {
        Ok(()) => config.cooldowns.of_optional(url),
        Err(_) => config.cooldowns.of(url),
    };
    apart_for_guess(config, cooldown)
}

/// The cooldown of the requests through the proxy at `endpoint`.
fn proxy_cooldown(config: &FetchConfig, endpoint: &ProxyEndpoint) -> Arc<Cooldown> {
    apart_for_guess(
        config,
        (config.cooldowns).named(&format!("proxy {}", endpoint.shown)),
    )
}

/// `cooldown`, or for a guess one of its own under it.
fn apart_for_guess(config: &FetchConfig, cooldown: Arc<Cooldown>) -> Arc<Cooldown> {
    match is_guess() {
        true => config.cooldowns.apart(cooldown),
        false => cooldown,
    }
}

#[derive(Clone)]
pub(crate) struct FetchConfig {
    pub retries: usize,
    /// Timeout for metadata and sidecars, or for headers and idle gaps in artifact streams.
    /// Artifact idle gaps include waits for the store to consume chunks. EOF ends
    /// the network deadline; total transfer time has no limit.
    pub timeout: Duration,
    /// Upper bound on a single artifact body, guarding against a hostile
    /// server streaming forever.
    pub max_artifact_size: u64,
    /// Minimum artifact throughput in bytes/s; zero disables the check.
    pub low_speed_limit: u64,
    /// Sliding window of network wait time, excluding store backpressure.
    pub low_speed_time: Duration,
    /// Shared by every request of a run, see [`rv_http::retry::Cooldown`].
    pub cooldowns: Arc<Cooldowns>,
    /// Which answer refused each origin of `cooldowns`.
    pub refusers: Arc<Refusers>,
    /// The origins a request found down, and the answers each gave.
    pub unconnected: Arc<Mutex<Unconnected>>,
    /// What the run heard of hosts, for its lines to say.
    pub heard: Arc<Heard>,
    /// Told of every retry, checksum sidecars' included.
    pub progress: Option<Arc<dyn FetchProgress>>,
}

impl Default for FetchConfig {
    fn default() -> Self {
        let network = rv_config::NetworkConfig::default();
        Self {
            retries: network.retries,
            timeout: Duration::from_secs(network.timeout),
            max_artifact_size: network.max_artifact_size,
            low_speed_limit: network.low_speed_limit,
            low_speed_time: Duration::from_secs(network.low_speed_time),
            cooldowns: Arc::default(),
            refusers: Arc::default(),
            unconnected: Arc::default(),
            heard: Arc::default(),
            progress: None,
        }
    }
}

/// The origins a request found down, every attempt having timed out
/// connecting with no answer from there since it started, with that
/// failure: no later request is sent there unless one already under way
/// connects. Maven tries again for every file.
#[derive(Default)]
pub(crate) struct Unconnected {
    pub(crate) down: HashMap<String, Arc<RepoError>>,
    /// How many answers each origin gave.
    answers: HashMap<String, u64>,
}

impl Unconnected {
    fn answers(&self, origin: &str) -> u64 {
        self.answers.get(origin).copied().unwrap_or(0)
    }

    fn answered(&mut self, origin: &str) {
        self.down.remove(origin);
        match self.answers.get_mut(origin) {
            Some(answers) => *answers += 1,
            None => {
                self.answers.insert(origin.to_string(), 1);
            }
        }
    }
}

/// The hosts a server answered at in this run, and those a wait was told
/// for, so a line about a host is true for the run and told once. Only
/// output reads it: no request is sent or held for it.
#[derive(Default)]
pub struct Heard(Mutex<HeardHosts>);

#[derive(Default)]
struct HeardHosts {
    answered: std::collections::HashSet<String>,
    waited: std::collections::HashSet<String>,
    hosts: HashMap<String, Host>,
}

/// The requests of the run to one host, as its lines and warnings tell
/// them.
#[derive(Default)]
struct Host {
    under_way: UnderWay,
    /// How often a client sent it nothing more, every attempt of a request
    /// there having timed out connecting, how often a line said so, and
    /// the most attempts such a request made.
    written_off: usize,
    told: usize,
    attempts: usize,
    /// The repositories requests there were asked for in this run, sent or
    /// not.
    asked: std::collections::BTreeSet<Asked>,
}

/// The time requests to one host were under way, overlapping requests
/// counted once: from an attempt sent there until the requests there end or
/// a client writes the host off, as its line says the run goes on without it
/// from then. An attempt under way there by then runs on, uncounted, and an
/// attempt refused unsent is not counted.
#[derive(Debug, Default)]
struct UnderWay {
    /// Requests that sent an attempt there since the last write-off and
    /// have not ended.
    sent: usize,
    /// Since when the time counts, unless the host was written off since.
    since: Option<Instant>,
    /// The time counted before that.
    counted: Duration,
    /// How many write-offs came: a request counts in `sent` of the one it
    /// last sent an attempt under.
    generation: u64,
}

impl UnderWay {
    /// A request that last sent an attempt under generation `of`, if any,
    /// sends one; returns the generation it now counts under.
    fn attempt(&mut self, now: Instant, of: Option<u64>) -> u64 {
        if of != Some(self.generation) {
            self.sent += 1;
        }
        self.since.get_or_insert(now);
        self.generation
    }

    /// A request that last sent an attempt under generation `of` ends; one
    /// of before the last write-off counts no more.
    fn end(&mut self, now: Instant, of: u64) {
        if of == self.generation {
            self.sent = self.sent.saturating_sub(1);
            if self.sent == 0 {
                self.close(now);
            }
        }
    }

    /// The host was written off: the time stops until an attempt is sent
    /// there again, by a client that has not written it off or in a later
    /// pass, and the attempts under way run on uncounted.
    fn stop(&mut self, now: Instant) {
        self.close(now);
        self.generation += 1;
        self.sent = 0;
    }

    fn close(&mut self, now: Instant) {
        if let Some(since) = self.since.take() {
            self.counted += now.saturating_duration_since(since);
        }
    }

    fn counted(&self, now: Instant) -> Duration {
        let running = self.since.map(|since| now.saturating_duration_since(since));
        self.counted + running.unwrap_or_default()
    }
}

/// A request to a host, from [`Heard::sent`] until dropped.
pub(crate) struct Sent<'a> {
    heard: &'a Heard,
    origin: &'a str,
    /// The [`UnderWay`] generation of its last attempt, [`UNSENT`] before
    /// one.
    generation: AtomicU64,
}

/// [`Sent::generation`] of a request that sent no attempt.
const UNSENT: u64 = u64::MAX;

impl Sent<'_> {
    /// The request sends an attempt.
    fn attempt(&self) {
        let mut hosts = lock(&self.heard.0);
        let host = hosts.hosts.entry(self.origin.to_string()).or_default();
        let of = Some(self.generation.load(Ordering::Relaxed)).filter(|of| *of != UNSENT);
        let generation = host.under_way.attempt(Instant::now(), of);
        self.generation.store(generation, Ordering::Relaxed);
    }
}

impl Drop for Sent<'_> {
    fn drop(&mut self) {
        let generation = *self.generation.get_mut();
        if generation != UNSENT {
            let mut hosts = lock(&self.heard.0);
            let host = hosts.hosts.entry(self.origin.to_string()).or_default();
            host.under_way.end(Instant::now(), generation);
        }
    }
}

/// A host every attempt of a request timed out connecting to, as
/// [`Heard::written_off`] gives it.
#[derive(Clone, Debug)]
pub struct WrittenOff {
    /// How long requests to it were under way in this run, overlapping
    /// requests counted once, from the first attempt sent there until it
    /// was written off; again in each pass that asked it again.
    pub waited: Duration,
    /// The attempts each request made: 1 when retries are off.
    pub attempts: usize,
    /// Its origin: scheme, host and port.
    pub host: String,
    /// The other repositories asked of it in this run, which share that
    /// wait, as their warnings name them, three at most: "`a`, `b` and 2
    /// more". `None` when there are none.
    pub shared: Option<String>,
}

/// A host no server answered at in this run, as a line about it names it.
#[derive(Clone, Debug)]
pub struct Unanswered {
    /// Its origin: scheme, host and port.
    pub origin: String,
    /// The repositories asked of it in this run, by id, and its origin:
    /// "repositories `a` and `b` at https://host". The URL path, which may
    /// hold a token, is left out.
    pub name: String,
}

/// What every client of this process shares, once [`Heard::share`] was
/// called.
static HEARD: std::sync::OnceLock<Arc<Heard>> = std::sync::OnceLock::new();

impl Heard {
    /// Let every client built from now on share one, as the clients of one
    /// command do. Without it, each client has its own.
    pub fn share() {
        HEARD.get_or_init(Arc::default);
    }

    pub(crate) fn for_client() -> Arc<Self> {
        HEARD.get().cloned().unwrap_or_default()
    }

    fn answered(&self, origin: &str) {
        let mut hosts = lock(&self.0);
        if !hosts.answered.contains(origin) {
            hosts.answered.insert(origin.to_string());
        }
    }

    /// Whether a wait for `origin` is to be told: the first one, while no
    /// server answered there.
    fn waiting(&self, origin: &str) -> bool {
        let mut hosts = lock(&self.0);
        !hosts.answered.contains(origin) && hosts.waited.insert(origin.to_string())
    }

    /// Whether a server answered at `origin` in this run.
    fn has_answered(&self, origin: &str) -> bool {
        lock(&self.0).answered.contains(origin)
    }

    /// A request to `origin`, asked for the repository of `asked`, until
    /// the guard drops.
    fn sent<'a>(&'a self, origin: &'a str, asked: Option<&Asked>) -> Sent<'a> {
        if let Some(asked) = asked {
            let mut hosts = lock(&self.0);
            let host = hosts.hosts.entry(origin.to_string()).or_default();
            if !host.asked.contains(asked) {
                host.asked.insert(asked.clone());
            }
        }
        Sent {
            heard: self,
            origin,
            generation: AtomicU64::new(UNSENT),
        }
    }

    /// How lines name the host at `origin`, with the repositories asked of
    /// it so far.
    fn unanswered(&self, origin: &str) -> Unanswered {
        let hosts = lock(&self.0);
        let asked = hosts.hosts.get(origin).map(|host| &host.asked);
        Unanswered {
            origin: origin.to_string(),
            name: host_name(origin, asked.into_iter().flatten()),
        }
    }

    /// A client sends `origin` nothing more after `attempts` that timed out
    /// connecting, and a line says so when `told`; returns whether a line
    /// said so before in this run.
    fn wrote_off(&self, origin: &str, attempts: usize, told: bool) -> bool {
        let mut hosts = lock(&self.0);
        let host = hosts.hosts.entry(origin.to_string()).or_default();
        let before = host.told > 0;
        host.under_way.stop(Instant::now());
        host.written_off += 1;
        host.told += usize::from(told);
        host.attempts = host.attempts.max(attempts);
        before
    }

    /// The host at `origin`, when a client of this run wrote it off, a
    /// request there was asked for `repository`, as a `REPOSITORY_FALLBACK`
    /// warning names it as skipped, and no server there answered in the
    /// run.
    pub fn written_off(origin: &str, repository: &str) -> Option<WrittenOff> {
        HEARD
            .get()?
            .written_off_at(origin, repository, Instant::now())
    }

    /// [`Self::written_off`] in this one, at `now`.
    fn written_off_at(&self, origin: &str, repository: &str, now: Instant) -> Option<WrittenOff> {
        let hosts = lock(&self.0);
        if hosts.answered.contains(origin) {
            return None;
        }
        let host = (hosts.hosts.get(origin)).filter(|host| {
            host.written_off > 0
                && host
                    .asked
                    .iter()
                    .any(|asked| asked.repository == repository)
        })?;
        let others: std::collections::BTreeSet<&str> = (host.asked.iter())
            .map(|asked| asked.repository.as_str())
            .filter(|other| *other != repository)
            .collect();
        // A repository with no id is named by its URL, which is not shown.
        let (unnamed, named): (Vec<&str>, Vec<&str>) =
            (others.into_iter()).partition(|other| other.is_empty() || other.contains("://"));
        let named: Vec<String> = (named.iter())
            .map(|other| format!("`{}`", rv_maven_types::bounded(other)))
            .collect();
        let shared = (!named.is_empty() || !unnamed.is_empty()).then(|| {
            listed(
                &named,
                unnamed.len(),
                "a repository with no id",
                "repositories with no id",
            )
        });
        Some(WrittenOff {
            waited: host.under_way.counted(now),
            attempts: host.attempts,
            host: origin.to_string(),
            shared,
        })
    }

    /// The hosts clients of this run wrote off, at which no server answered
    /// in the run, named as their lines name them.
    pub fn all_written_off() -> Vec<String> {
        let Some(heard) = HEARD.get() else {
            return Vec::new();
        };
        let hosts = lock(&heard.0);
        let names: std::collections::BTreeSet<String> = (hosts.hosts.iter())
            .filter(|(origin, host)| host.written_off > 0 && !hosts.answered.contains(*origin))
            .map(|(origin, host)| host_name(origin, &host.asked))
            .collect();
        names.into_iter().collect()
    }
}

/// Receives download progress from a [`crate::RepoClient`] built with
/// [`crate::RepoClient::with_progress`]. Every method has an empty default.
///
/// Transfers run concurrently, so calls for different URLs interleave, and
/// [`FetchProgress::on_chunk`] does not say which transfer the bytes belong
/// to. The `url` passed is the request URL after [`rv_config::redact_url`],
/// with userinfo removed and any query masked.
pub trait FetchProgress: Send + Sync {
    /// A response arrived for `url`, or a `file:` read began. `total` is
    /// its `Content-Length` (the file size for `file:`), when known. Called
    /// again for each retry, after the failed attempt's
    /// [`FetchProgress::on_finish`].
    fn on_start(&self, _url: &str, _total: Option<u64>) {}
    /// `bytes` more of a body arrived: metadata, a POM, a sidecar or an
    /// artifact streaming into the store.
    fn on_chunk(&self, _bytes: usize) {}
    /// The transfer [`FetchProgress::on_start`] began for `url` ended, once
    /// per `on_start`: `Some(total)` when the body is complete (`total`
    /// bytes, verified when it was an artifact), `None` when it failed or
    /// was cancelled.
    fn on_finish(&self, _url: &str, _total: Option<usize>) {}
    /// A request for `url` failed with `error` and is sent again after
    /// `wait`, as attempt `attempt` of at most `attempts`. Also called for
    /// checksum sidecars, which report no transfers.
    fn on_retry(
        &self,
        _url: &str,
        _error: &RepoError,
        _wait: Duration,
        _attempt: usize,
        _attempts: usize,
    ) {
    }
    /// [`FetchProgress::on_retry`] for a request to `host`, at which no
    /// server answered in this run.
    fn on_unanswered_retry(
        &self,
        _host: &Unanswered,
        url: &str,
        error: &RepoError,
        wait: Duration,
        attempt: usize,
        attempts: usize,
    ) {
        self.on_retry(url, error, wait, attempt, attempts);
    }
    /// A request to `host`, at which no server answered this run, has
    /// waited [`WAIT_TOLD`] for an answer; told once per host.
    fn on_waiting(&self, _host: &Unanswered) {}
    /// Every one of the `attempts` of a request to `host` timed out
    /// connecting, and the client sends nothing more there; `again` when a
    /// client of this run did so before.
    fn on_down(&self, _host: &Unanswered, _attempts: usize, _again: bool) {}
}

/// One transfer as a [`FetchProgress`] sees it: `on_start` when it begins
/// and `on_finish` exactly once, with `None` when it is dropped unfinished,
/// as on an error or a cancelled request.
pub(crate) struct Transfer {
    progress: Option<Arc<dyn FetchProgress>>,
    url: String,
    finished: bool,
}

impl Transfer {
    fn start(progress: Option<&Arc<dyn FetchProgress>>, url: &Url, total: Option<u64>) -> Self {
        let url = progress.map(|_| redact_url(url)).unwrap_or_default();
        if let Some(progress) = progress {
            progress.on_start(&url, total);
        }
        Self {
            progress: progress.cloned(),
            url,
            finished: false,
        }
    }

    pub(crate) fn arrived(
        progress: Option<&Arc<dyn FetchProgress>>,
        url: &Url,
        total: u64,
    ) -> Self {
        let transfer = Self::start(progress, url, Some(total));
        transfer.chunk(total as usize);
        transfer
    }

    fn chunk(&self, bytes: usize) {
        if let Some(progress) = &self.progress {
            progress.on_chunk(bytes);
        }
    }

    fn finish(mut self, total: usize) {
        self.finished = true;
        if let Some(progress) = &self.progress {
            progress.on_finish(&self.url, Some(total));
        }
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if !self.finished
            && let Some(progress) = &self.progress
        {
            progress.on_finish(&self.url, None);
        }
    }
}

/// The largest version listing or other metadata file raeva downloads.
pub const MAX_METADATA_SIZE: u64 = 20 * 1024 * 1024;
/// Checksum sidecars (`.sha256`, `.sha1`, `.md5`) carry a single hex token plus an
/// optional filename, a few dozen bytes in practice. `fetch_text` is only
/// ever used to pull these sidecars, so it gets a tight dedicated cap rather
/// than sharing the 20MB metadata limit; this bounds buffering and the
/// whitespace scan in `parse_checksum` against a hostile or oversized
/// sidecar.
const MAX_CHECKSUM_SIZE: u64 = 4 * 1024; // 4KB

/// Classify `status`, the answer from `answered` to a request of
/// `requested`, `left_origin` when a redirect between them left the
/// origin, though it may have led back to `requested`. The answer is named
/// by the request URL, and after a redirect that left the origin by the
/// origin that answered too, never the redirected path or query, which may
/// hold a download ticket no configuration registered as a secret; a
/// refusal from another origin by that origin alone, the party that
/// refused. A 401 or 403 names the credential `sent`. A 429, 502, 503 or
/// 504 carries the `Retry-After` of `headers` (delta-seconds or HTTP-date,
/// per RFC 9110 §10.2.3), which the retry layer waits for, or which ends
/// the retries at once when it is past [`rv_http::retry::MAX_BUSY_WAIT`].
///
/// Only a 200 is the file: raeva asks for no range, so any other 2xx, such
/// as a 206 with part of it or a 204 with none, fails as a status the
/// request did not ask for.
fn classify_response_status_with_headers(
    status: StatusCode,
    requested: &Url,
    answered: &Url,
    left_origin: bool,
    headers: Option<&HeaderMap>,
    sent: Option<&SentCredential>,
    config: &FetchConfig,
) -> std::result::Result<(), RetryError> {
    if status == StatusCode::OK {
        return Ok(());
    }
    let origin = answered.origin().ascii_serialization();
    let redirected_to = left_origin.then(|| origin.clone());
    let request = redact_url(requested);
    let url = match &redirected_to {
        Some(origin) => format!("{request} (redirected to {origin})"),
        None => request.clone(),
    };
    let (refuser, refused_after) = match answered.origin() == requested.origin() {
        true => (request.clone(), redirected_to.clone()),
        false => (format!("{origin}/"), None),
    };
    Err(match status {
        StatusCode::NOT_FOUND => {
            RetryError::permanent(RepoError::NotFound(format!("{url} (HTTP 404)").into()))
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            RetryError::permanent(RepoError::Unauthorized {
                status,
                url: refuser,
                redirected_to: refused_after,
                sent: sent.cloned().map(Box::new),
                kept: false,
            })
        }
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            RetryError::permanent(RepoError::Unauthorized {
                status,
                url: refuser,
                redirected_to: refused_after,
                sent: None,
                kept: false,
            })
        }
        _ if status_is_transient(status) => {
            let retry_after = headers.and_then(rv_http::headers::retry_after);
            // The answer is that of the server that gave it, not of the
            // origin that redirected there.
            let busy = RetryError::Busy {
                error: RepoError::HttpStatus {
                    status,
                    url: request,
                    redirected_to,
                    retry_after,
                },
                status,
                retry_after,
            };
            match answered.origin() == requested.origin() {
                true => busy,
                false => RetryError::From {
                    server: cooldown_of(config, answered),
                    outcome: Box::new(busy),
                },
            }
        }
        _ => RetryError::permanent(RepoError::HttpStatus {
            status,
            url: request,
            redirected_to,
            retry_after: None,
        }),
    })
}

/// The most of an error response's body that is read and dropped so its
/// connection can carry the next request. A longer body, or one slower
/// than [`ERROR_BODY_DRAIN_TIME`], closes the connection instead.
const MAX_DRAINED_ERROR_BODY: u64 = 64 * 1024;
const ERROR_BODY_DRAIN_TIME: Duration = Duration::from_secs(2);

/// Read and drop the body of an error response, so an HTTP/1 connection
/// goes back to the pool instead of closing, as dropping an unread body
/// would. A 404 for a missing `.sha256` would otherwise cost a new
/// connection, with its DNS lookup and TLS handshake. The body is server
/// text and is never looked at.
async fn drain_error_body(response: reqwest::Response) {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DRAINED_ERROR_BODY)
    {
        return;
    }
    let _ = tokio::time::timeout(
        ERROR_BODY_DRAIN_TIME,
        read_limited(response, MAX_DRAINED_ERROR_BODY, |_| {}),
    )
    .await;
}

/// What the attempts of one request met on the way to its server.
#[derive(Debug, Default)]
struct OnTheWay {
    /// The proxy and target of a refused `CONNECT` not asked about yet:
    /// the next attempt asks that proxy first.
    tunnel_refused: Option<(String, String)>,
    /// The servers on the way whose hold the request waited out: they do
    /// not hold it back again, so that a server that stays busy does not
    /// keep it waiting one hold after another.
    waited: Vec<Arc<Cooldown>>,
}

/// The proxy at `endpoint` and the host and port of a `CONNECT` to `url`.
fn tunnel_of(endpoint: &ProxyEndpoint, url: &Url) -> (String, String) {
    let target = format!(
        "{}:{}",
        url.host_str().unwrap_or_default(),
        url.port_or_known_default().unwrap_or_default()
    );
    (endpoint.shown.clone(), target)
}

tokio::task_local! {
    static ADMITTED: bool;
    static ON_THE_WAY: Arc<Mutex<OnTheWay>>;
    static OPTIONAL: Arc<Mutex<OptionalAnswer>>;
    static ASKED: Arc<Asked>;
    static GUESS: bool;
    static ONCE_UNANSWERED: bool;
}

/// Run `fetch` as requests that end at their first timeout, waiting for
/// the response head or its body, without a retry.
pub(crate) async fn once_unanswered<T>(fetch: impl Future<Output = T>) -> T {
    ONCE_UNANSWERED.scope(true, fetch).await
}

/// The path of the request `err` ended, when it timed out waiting for the
/// response head: raeva's own wait, or reqwest's before the head arrived.
pub(crate) fn unanswered_path(err: &RepoError) -> Option<&str> {
    match err.cause() {
        RepoError::Http(http) if http.is_timeout() && http.is_request() && !http.is_connect() => {
            http.url().map(Url::path)
        }
        RepoError::Transfer(io) => (io.get_ref())
            .and_then(|io| io.downcast_ref::<NoHeaders>())
            .map(|timeout| timeout.path.as_str()),
        _ => None,
    }
}

/// Whether `err` ended a request for a checksum file by its timeout, waiting
/// for the response head, as [`unanswered_path`] sees, or for the body.
pub(crate) fn sidecar_unanswered(err: &RepoError) -> bool {
    unanswered_path(err).is_some()
        || matches!(err.cause(), RepoError::Http(http) if http.is_timeout() && !http.is_connect())
        || matches!(err.cause(), RepoError::Transfer(io)
            if io.get_ref().is_some_and(|io| io.is::<NoData>()))
}

/// Run `fetch`, when `guess`, as requests for a file the caller only
/// guesses it will need: each is sent once, what it meets holds back,
/// refuses, writes off and announces nothing, and a busy answer or a host
/// that does not answer is kept for no other read, which asks for itself.
pub async fn guessing<T>(guess: bool, fetch: impl Future<Output = T>) -> T {
    GUESS.scope(guess, fetch).await
}

/// Whether the request under way is a guess, see [`guessing`].
pub(crate) fn is_guess() -> bool {
    GUESS.try_with(|guess| *guess).unwrap_or(false)
}

/// The repository a request was asked for, as lines about a host that does
/// not answer name it, by ids and hosts only, and as a
/// `REPOSITORY_FALLBACK` warning names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Asked {
    /// The settings mirror that serves the repository, when one does, by
    /// its id: `Some(None)` for a mirror with no id.
    mirror: Option<Option<String>>,
    /// The repository's id.
    id: Option<String>,
    /// The origin of the repository a mirror serves.
    mirrored: Option<String>,
    /// The repository as a `REPOSITORY_FALLBACK` warning names it.
    repository: String,
}

impl Asked {
    fn of(route: &crate::routing::Route<'_>) -> Self {
        // An id that is a URL is shown as none: its path may hold a token.
        let id = |id: Option<&str>| {
            (id.filter(|id| !id.is_empty() && !id.contains("://")))
                .map(|id| rv_maven_types::bounded(id).to_string())
        };
        let repository = crate::repository_fallback::repository_name(&route.endpoint);
        match &route.mirror {
            Some(mirror) => Self {
                mirror: Some(id(mirror.id.as_deref())),
                id: id(route.origin_id.as_deref()),
                mirrored: (Url::parse(&route.origin).ok())
                    .map(|url| url.origin())
                    .filter(url::Origin::is_tuple)
                    .map(|origin| origin.ascii_serialization()),
                repository,
            },
            None => Self {
                mirror: None,
                id: id(route.endpoint.id.as_deref()),
                mirrored: None,
                repository,
            },
        }
    }
}

/// The repository requests on `route` are asked of, for [`asked`].
pub(crate) fn asking(route: &crate::routing::Route<'_>) -> Arc<Asked> {
    Arc::new(Asked::of(route))
}

/// Run `fetch` as requests asked of the repository of `asked`, so a line
/// about a host that does not answer names it. Boxed, as the callers'
/// futures would otherwise outgrow a thread's stack.
pub(crate) fn asked<T>(
    asked: Arc<Asked>,
    fetch: impl Future<Output = T>,
) -> impl Future<Output = T> {
    ASKED.scope(asked, Box::pin(fetch))
}

/// How lines name the host at `origin`: the repositories `asked` of it, by
/// id, three at most, and the origin, without a URL path, which may hold a
/// token. A mirror names the repository it serves, and that one's origin
/// when it serves one only, as a pin mismatch names them: "mirror `m` at
/// <origin> of repository `r` (<origin>)".
fn host_name<'a>(origin: &str, asked: impl IntoIterator<Item = &'a Asked>) -> String {
    let mut plain = Vec::new();
    let mut mirrors: std::collections::BTreeMap<Option<&str>, Vec<&Asked>> =
        std::collections::BTreeMap::new();
    for asked in asked {
        match &asked.mirror {
            Some(mirror) => mirrors.entry(mirror.as_deref()).or_default().push(asked),
            None => plain.push(asked),
        }
    }
    let mirror_name = |mirror: Option<&str>| match mirror {
        Some(mirror) => format!("mirror `{mirror}`"),
        None => "a mirror with no id".to_string(),
    };
    if let ([], [(mirror, [one])]) = (
        plain.as_slice(),
        (mirrors.iter())
            .map(|(mirror, of)| (*mirror, of.as_slice()))
            .collect::<Vec<_>>()
            .as_slice(),
    ) {
        return format!("{} at {origin} of {}", mirror_name(*mirror), served(one));
    }
    let mut parts = Vec::new();
    if !plain.is_empty() {
        parts.push(repositories(&plain));
    }
    for (mirror, of) in mirrors {
        let of = match of.as_slice() {
            [one] => served(one),
            of => repositories(of),
        };
        parts.push(format!("{} of {of}", mirror_name(mirror)));
    }
    match parts.is_empty() {
        true => origin.to_string(),
        false => format!("{} at {origin}", and_joined(&capped(parts))),
    }
}

/// The repository a mirror serves for `asked`, with its origin.
fn served(asked: &Asked) -> String {
    let repository = match &asked.id {
        Some(id) => format!("repository `{id}`"),
        None => "a repository with no id".to_string(),
    };
    match &asked.mirrored {
        Some(host) => format!("{repository} ({host})"),
        None => repository,
    }
}

/// The repositories of `asked` by id, each once, three at most, and those
/// with no id by their count.
fn repositories(asked: &[&Asked]) -> String {
    let ids: std::collections::BTreeSet<&str> = asked
        .iter()
        .filter_map(|asked| asked.id.as_deref())
        .collect();
    // `asked` holds each once, so those with no id are as many as listed.
    let unnamed = asked.iter().filter(|asked| asked.id.is_none()).count();
    match (ids.len(), unnamed) {
        (1, 0) => return format!("repository `{}`", ids.iter().next().unwrap_or(&"")),
        (0, 1) => return "a repository with no id".to_string(),
        _ => {}
    }
    let named: Vec<String> = ids.iter().map(|id| format!("`{id}`")).collect();
    format!(
        "repositories {}",
        listed(&named, unnamed, "one with no id", "with no id")
    )
}

/// `named`, three at most, then how many more there are, or else then the
/// `unnamed` with no id: `one` for one, "<count> `many`" for more.
fn listed(named: &[String], unnamed: usize, one: &str, many: &str) -> String {
    let mut items: Vec<String> = named.iter().take(3).cloned().collect();
    if named.len() > 3 || (named.len() == 3 && unnamed > 0) {
        items.push(format!("{} more", named.len() + unnamed - 3));
    } else {
        match unnamed {
            0 => {}
            1 => items.push(one.to_string()),
            n => items.push(format!("{n} {many}")),
        }
    }
    and_joined(&items)
}

/// The first three of `items`, then how many more there are.
fn capped(mut items: Vec<String>) -> Vec<String> {
    if items.len() > 3 {
        let more = items.len() - 3;
        items.truncate(3);
        items.push(format!("{more} more"));
    }
    items
}

/// "a", "a and b", "a, b and c".
fn and_joined(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// What became of a request run with [`optional`] that a caller may come to
/// need after all.
#[derive(Clone, Debug, Default)]
pub(crate) enum OptionalAnswer {
    /// It got some other answer, or none yet.
    #[default]
    Other,
    /// It was not sent: an optional request to the server, or another
    /// request, had been refused.
    Unsent,
    /// The server whose cooldown is named `server` answered `status` with
    /// a `Retry-After` past [`rv_http::retry::MAX_BUSY_WAIT`], at
    /// `answered`.
    Refused {
        status: StatusCode,
        retry_after: Duration,
        answered: tokio::time::Instant,
        server: String,
    },
}

/// The answers that refused each origin, so that a request a refusal keeps
/// unsent fails as such an answer did: of those in force, the first by URL,
/// so that one input fails with one message whichever of its requests met a
/// refusal first.
#[derive(Debug, Default)]
pub(crate) struct Refusers(Mutex<HashMap<String, Vec<Refuser>>>);

#[derive(Debug)]
struct Refuser {
    until: tokio::time::Instant,
    /// Redacted, as the answer's error names it.
    url: String,
    redirected_to: Option<String>,
    status: StatusCode,
    retry_after: Duration,
}

impl Refusers {
    /// Note that the answer `status` to `url` at `answered`, from the
    /// server whose cooldown is named `server`, after a redirect to
    /// `redirected_to` if any, refused that server for `retry_after`.
    pub(crate) fn note(
        &self,
        server: &str,
        url: &Url,
        redirected_to: Option<String>,
        status: StatusCode,
        retry_after: Duration,
        answered: tokio::time::Instant,
    ) {
        let until = answered + retry_after.min(Duration::from_secs(100 * 365 * 24 * 60 * 60));
        let mut refusers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = refusers.entry(server.to_string()).or_default();
        let url = redact_url(url);
        let now = tokio::time::Instant::now();
        if (held.iter()).any(|refuser| refuser.url == url && refuser.until >= until) {
            return;
        }
        held.retain(|refuser| refuser.until > now && refuser.url != url);
        held.push(Refuser {
            until,
            url,
            redirected_to,
            status,
            retry_after,
        });
    }

    /// The error of a request to `url` that a refusal of the server whose
    /// cooldown is named `server` keeps unsent: that of an answer whose
    /// refusal of that server is in force, or else one with `status` and
    /// `retry_after` for `url` itself.
    pub(crate) fn refused(
        &self,
        server: &str,
        url: &Url,
        status: StatusCode,
        retry_after: Duration,
    ) -> RepoError {
        let refusers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = tokio::time::Instant::now();
        let refuser = (refusers.get(server)).and_then(|held| {
            (held.iter())
                .filter(|refuser| refuser.until > now)
                .min_by(|a, b| a.url.cmp(&b.url))
        });
        match refuser {
            Some(refuser) => RepoError::HttpStatus {
                status: refuser.status,
                url: refuser.url.clone(),
                redirected_to: refuser.redirected_to.clone(),
                retry_after: Some(refuser.retry_after),
            },
            None => RepoError::HttpStatus {
                status,
                url: redact_url(url),
                redirected_to: None,
                retry_after: Some(retry_after),
            },
        }
    }
}

/// Run `fetch` as a request whose answer no caller may need: its busy
/// answers hold back only other such requests (see
/// [`rv_http::retry::Cooldowns::of_optional`]), and what became of it is
/// returned beside its output.
pub(crate) async fn optional<T>(fetch: impl Future<Output = T>) -> (T, OptionalAnswer) {
    let answer = Arc::new(Mutex::new(OptionalAnswer::default()));
    let output = OPTIONAL.scope(Arc::clone(&answer), fetch).await;
    let answer = answer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    (output, answer)
}

/// Run `fetch`, when `admitted` a request that
/// [`rv_http::retry::Cooldown::ready`] let through with others to its
/// server, with no await since: see [`rv_http::retry::run_admitted`].
pub(crate) async fn admitted<T>(admitted: bool, fetch: impl Future<Output = T>) -> T {
    ADMITTED.scope(admitted, fetch).await
}

async fn execute_retry<F, Fut, T>(config: &FetchConfig, url: &Url, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::result::Result<T, RetryError>>,
{
    let mut retries = 0;
    let refused = AtomicBool::new(false);
    let optional = OPTIONAL.try_with(Arc::clone).ok();
    let guess = is_guess();
    let once_unanswered = ONCE_UNANSWERED.try_with(|once| *once).unwrap_or(false);
    let cooldown = cooldown_of(config, url);
    let on_the_way = Arc::new(Mutex::new(OnTheWay::default()));
    let origin = url.origin().ascii_serialization();
    // A `file:` read has no host to wait for.
    let remote = url.origin().is_tuple();
    let asked = ASKED.try_with(Arc::clone).ok();
    let sent = config.heard.sent(&origin, asked.as_deref());
    let heard = lock(&config.unconnected).answers(&origin);
    let attempts = Mutex::new(Attempts::default());
    let result = rv_http::retry::run_admitted(
        ADMITTED.try_with(|admitted| *admitted).unwrap_or(false),
        &RetryPolicy::new(if guess { 0 } else { config.retries }, config.timeout),
        &cooldown,
        || {
            // Asked after the cooldown, so a refusal in force comes first,
            // and passed through `connect_outcome`, so an answer before it
            // still holds the search.
            let down = lock(&config.unconnected).down.get(&origin).cloned();
            let attempt = match down {
                Some(down) => Err(RetryError::permanent(RepoError::Shared(down))),
                None => {
                    sent.attempt();
                    Ok(ON_THE_WAY.scope(Arc::clone(&on_the_way), op()))
                }
            };
            let optional = optional.clone();
            let (origin, attempts, on_the_way) = (&origin, &attempts, &on_the_way);
            async move {
                let outcome = match attempt {
                    Ok(attempt) => {
                        let mut attempt = std::pin::pin!(attempt);
                        tokio::select! {
                            outcome = &mut attempt => outcome,
                            () = tokio::time::sleep(WAIT_TOLD) => {
                                if let Some(progress) = &config.progress
                                    && remote
                                    && config.heard.waiting(origin)
                                {
                                    progress.on_waiting(&config.heard.unanswered(origin));
                                }
                                attempt.await
                            }
                        }
                    }
                    Err(down) => Err(down),
                };
                let outcome = match connect_outcome(outcome, origin, attempts, config) {
                    Err(Outcome::Transient(error))
                        if once_unanswered && sidecar_unanswered(&error) =>
                    {
                        Err(RetryError::permanent(error))
                    }
                    outcome => outcome,
                };
                if let Err(Outcome::Held { server, .. }) = &outcome {
                    lock(on_the_way).waited.push(Arc::clone(server));
                }
                let (busy, server) = match &outcome {
                    Err(Outcome::From { server, outcome }) => (Some(&**outcome), server.name()),
                    Err(outcome) => (Some(outcome), None),
                    Ok(_) => (None, None),
                };
                if let Some(Outcome::Busy {
                    error,
                    status,
                    retry_after: Some(retry_after),
                }) = busy
                    && *retry_after > rv_http::retry::MAX_BUSY_WAIT
                    && !guess
                {
                    let answered = tokio::time::Instant::now();
                    let server = server.unwrap_or(origin).to_string();
                    match optional {
                        Some(optional) => {
                            *optional
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                OptionalAnswer::Refused {
                                    status: *status,
                                    retry_after: *retry_after,
                                    answered,
                                    server,
                                };
                        }
                        None => {
                            let redirected_to = match error {
                                RepoError::HttpStatus { redirected_to, .. } => {
                                    redirected_to.clone()
                                }
                                _ => None,
                            };
                            let (status, retry_after) = (*status, *retry_after);
                            (config.refusers).note(
                                &server,
                                url,
                                redirected_to,
                                status,
                                retry_after,
                                answered,
                            );
                        }
                    }
                }
                outcome
            }
        },
        |error, wait| {
            retries += 1;
            // A prefetch prints too: the read that needs the file joins it
            // and waits out the same retries.
            if let Some(progress) = &config.progress {
                let attempts = config.retries.saturating_add(1);
                let url = redact_url(url);
                match !remote || config.heard.has_answered(&origin) {
                    true => progress.on_retry(&url, error, wait, retries + 1, attempts),
                    false => progress.on_unanswered_retry(
                        &config.heard.unanswered(&origin),
                        &url,
                        error,
                        wait,
                        retries + 1,
                        attempts,
                    ),
                }
            }
        },
        |server, status, retry_after| {
            refused.store(true, Ordering::Relaxed);
            let server = server.name().unwrap_or(&origin);
            config.refusers.refused(server, url, status, retry_after)
        },
    )
    .await;
    let result = match result {
        Err(RepoError::Http(error)) if lock(&attempts).timed_out && !guess => {
            // Every later request shows it, so it names the origin, not
            // this request's file.
            let down = Arc::new(RepoError::Http(match Url::parse(&origin) {
                Ok(origin) => error.with_url(origin),
                Err(_) => error.without_url(),
            }));
            // Decided under one lock with the answers, so an answer that
            // came while this request waited keeps the origin up.
            let mut unconnected = lock(&config.unconnected);
            let unanswered = unconnected.answers(&origin) == heard;
            let fresh = unanswered
                && (unconnected.down.insert(origin.clone(), Arc::clone(&down))).is_none();
            drop(unconnected);
            if fresh {
                let told = config.progress.is_some();
                let again = config.heard.wrote_off(&origin, retries + 1, told);
                if let Some(progress) = &config.progress {
                    progress.on_down(&config.heard.unanswered(&origin), retries + 1, again);
                }
            }
            Err(RepoError::Shared(down))
        }
        result => result,
    };
    if let Some(optional) = &optional
        && refused.load(Ordering::Relaxed)
    {
        *optional
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = OptionalAnswer::Unsent;
    }
    result.map_err(|error| {
        // A refusal was never sent, so it ends the attempts unwrapped.
        if retries == 0 || refused.load(Ordering::Relaxed) || !error.is_transient() {
            return error;
        }
        RepoError::Retried {
            attempts: retries + 1,
            error: Box::new(error),
        }
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the attempts of one request met so far.
#[derive(Default)]
struct Attempts {
    /// The first answer a server gave, as its error shows it.
    answer: Option<String>,
    /// Every attempt so far timed out connecting.
    timed_out: bool,
    /// An attempt failed otherwise.
    other: bool,
}

/// Whether `error` came before any server answered: the connection or the
/// host name lookup failed, or raeva refused the address. A TLS handshake
/// that failed, or ended early, was answered.
fn unconnected(error: &RepoError) -> bool {
    match error.cause() {
        RepoError::Http(http) => {
            http.is_dns()
                || error.timed_out_connecting()
                || rv_http::transient::transport_is_unreachable(http)
        }
        RepoError::RedirectRejected { kind, .. } => *kind == RedirectRejectionKind::NonGlobalTarget,
        RepoError::NonGlobalAddress { .. } | RepoError::ProxiedUntrustedHost(_) => true,
        _ => false,
    }
}

/// `outcome` as the request's attempts so far make it. After an attempt a
/// server answered, a failure to connect stands for that
/// answer, which holds the search, as a repository no attempt reached does
/// not.
fn connect_outcome<T>(
    outcome: std::result::Result<T, RetryError>,
    origin: &str,
    attempts: &Mutex<Attempts>,
    config: &FetchConfig,
) -> std::result::Result<T, RetryError> {
    if matches!(outcome, Err(Outcome::Held { .. })) {
        return outcome;
    }
    let mut attempts = lock(attempts);
    let error = outcome.as_ref().err().map(Outcome::error);
    if !error.is_some_and(unconnected) {
        lock(&config.unconnected).answered(origin);
        config.heard.answered(origin);
        if let Some(error) = error {
            attempts.answer.get_or_insert_with(|| error.to_string());
        }
        attempts.other = true;
        attempts.timed_out = false;
        return outcome;
    }
    let Err(outcome) = outcome else {
        unreachable!("an answer connected");
    };
    let timed_out = matches!(&outcome, Outcome::Transient(error) if error.timed_out_connecting());
    attempts.timed_out = timed_out && !attempts.other;
    attempts.other |= !timed_out;
    if let Some(answer) = &attempts.answer {
        let error = RepoError::Transfer(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("{answer}, then no connection"),
        ));
        return Err(match outcome {
            Outcome::Transient(_) => RetryError::transient(error),
            Outcome::Unresolved(_) => Outcome::Unresolved(error),
            _ => RetryError::permanent(error),
        });
    }
    Err(outcome)
}

/// What a bounded read takes: the limit and the name its size error uses.
struct Bounded {
    limit: u64,
    what: &'static str,
}

const METADATA: Bounded = Bounded {
    limit: MAX_METADATA_SIZE,
    what: "metadata",
};

const SIDECAR: Bounded = Bounded {
    limit: MAX_CHECKSUM_SIZE,
    what: "checksum sidecar",
};

pub(crate) async fn fetch_bytes(
    client: &Routed,
    url: &Url,
    repository_root: Option<&Url>,
    auth: Option<&Auth>,
    config: &FetchConfig,
    progress: Option<&Arc<dyn FetchProgress>>,
) -> Result<Bytes> {
    fetch_bounded(
        client,
        url,
        repository_root,
        auth,
        config,
        METADATA,
        progress,
    )
    .await
}

async fn fetch_bounded(
    client: &Routed,
    url: &Url,
    repository_root: Option<&Url>,
    auth: Option<&Auth>,
    config: &FetchConfig,
    bounded: Bounded,
    progress: Option<&Arc<dyn FetchProgress>>,
) -> Result<Bytes> {
    if url.scheme() == "file" {
        return read_local_bytes(url, repository_root, bounded.limit, progress).await;
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err(RepoError::NoTransport);
    }
    execute_retry(config, url, || async {
        let answer = send_for_headers(client, url, auth, config, |request| request).await?;
        let response = answer.response;
        let content_length = response.content_length();
        if let Err(error) = classify_response_status_with_headers(
            response.status(),
            url,
            &answer.url,
            answer.left_origin,
            Some(response.headers()),
            answer.sent,
            config,
        ) {
            drain_error_body(response).await;
            return Err(error);
        }

        let transfer = Transfer::start(progress, url, content_length);
        let activity = Mutex::new(Some(tokio::time::Instant::now()));
        let read = read_limited(response, bounded.limit, |len| {
            *lock(&activity) = Some(tokio::time::Instant::now());
            transfer.chunk(len);
        });
        let Some(read) = while_receiving(read, &activity, config.timeout).await else {
            return Err(RetryError::transient(RepoError::Transfer(
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    NoData {
                        timeout: config.timeout,
                        context: download_context(None, url),
                    },
                ),
            )));
        };
        let bytes = read.map_err(|error| match error {
            BodyError::Transport(error) => request_error(error, url),
            BodyError::Truncated { declared, read } => {
                let context = download_context(None, url);
                RetryError::transient(RepoError::Transfer(truncated(declared, read, &context)))
            }
            BodyError::TooLarge { limit, declared } => RetryError::permanent(RepoError::TooLarge {
                subject: format!("{} at {}", bounded.what, redact_url(url)),
                limit,
                declared,
                setting: None,
            }),
        })?;
        transfer.finish(bytes.len());
        Ok(bytes)
    })
    .await
}

/// Run `read` to its end, or `None` once `timeout` passes after the
/// `activity` it last noted, so a slow body that keeps sending data is
/// never cut off.
async fn while_receiving<T>(
    read: impl Future<Output = T>,
    activity: &Mutex<Option<tokio::time::Instant>>,
    timeout: Duration,
) -> Option<T> {
    let mut read = std::pin::pin!(read);
    let mut deadline = std::pin::pin!(tokio::time::sleep(timeout));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = read.as_mut().poll(cx) {
            return Poll::Ready(Some(value));
        }
        // EOF clears the timer, even if the store is still writing.
        // A timeout too large to add to an instant never fires.
        let Some(next) = lock(activity).and_then(|last| last.checked_add(timeout)) else {
            return Poll::Pending;
        };
        if deadline.deadline() != next {
            deadline.as_mut().reset(next);
        }
        deadline.as_mut().poll(cx).map(|()| None)
    })
    .await
}

/// The timeout of a body that sent no data in time.
#[derive(Debug, thiserror::Error)]
#[error("timed out: no data received for {timeout:?}{context} (raise RAEVA_TIMEOUT)")]
struct NoData {
    timeout: Duration,
    context: String,
}

/// Names what was being downloaded, and from where, for a mid-body failure.
///
/// An artifact body is streamed straight into the store, so a transport error
/// partway through the response has to cross a `std::io::Error` boundary to
/// reach `Store::put_stream*`. Coming back out as `RepoError::Store` it lost
/// every bit of request identity: a dropped connection rendered as the bare
/// `store error: io error: error decoding response body`, naming neither the
/// artifact nor the repository, which is useless for deciding whether a
/// transient sync failure is worth retrying or points at one bad mirror.
///
/// The URL is redacted (no query, no `user:pass@`) exactly as elsewhere.
fn download_context(coordinate: Option<&ArtifactCoord>, url: &Url) -> String {
    let url = redact_url(url);
    match coordinate {
        Some(coordinate) => format!(" while downloading {coordinate} from {url}"),
        None => format!(" while downloading {url}"),
    }
}

/// The error of a body that ended after `read` of the `declared` bytes of
/// its Content-Length.
fn truncated(declared: u64, read: u64, context: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!("the body ended after {read} of its {declared} bytes{context}"),
    )
}

type ByteStream = std::pin::Pin<
    Box<dyn futures_core::Stream<Item = std::result::Result<Bytes, std::io::Error>> + Send>,
>;

/// Map a `file://` repository URL to a local path for reading.
///
/// Only root and parent POMs may authorize these read-only repositories.
/// Transitive declarations cannot. Reject decoded `..` segments because percent
/// encoding can hide them from the URL join check.
fn local_path(url: &Url) -> Result<std::path::PathBuf> {
    let path = rv_lock::file_url_path(url).ok_or_else(|| {
        RepoError::InvalidFileUrl(format!("'{}' names no local path", redact_url(url)))
    })?;
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(RepoError::InvalidCoord(format!(
            "file:// path '{}' contains a parent-directory segment",
            redact_url(url)
        )));
    }
    Ok(path)
}

/// Why a `file:` repository read was refused: a link that leads out of the
/// repository, or too many links.
#[derive(Debug)]
struct Confinement(&'static str);

impl std::fmt::Display for Confinement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Confinement {}

fn refused(reason: &'static str) -> std::io::Error {
    std::io::Error::other(Confinement(reason))
}

/// The error for reading the file at `url`, which names it by its URL as
/// messages show it: the path may hold a secret a mirror URL takes.
fn local_open_error(err: std::io::Error, url: &Url) -> RepoError {
    let shown = redact_url(url);
    if let Some(refusal) = (err.get_ref()).and_then(|inner| inner.downcast_ref::<Confinement>()) {
        return RepoError::InvalidCoord(format!("file:// path {shown}: {refusal}"));
    }
    if err.kind() == std::io::ErrorKind::NotFound {
        RepoError::NotFound(shown.into())
    } else {
        RepoError::Io(std::io::Error::new(err.kind(), format!("{shown}: {err}")))
    }
}

/// Every local read (including metadata and checksum sidecars) must carry its
/// repository root. A bare file URL is not authority to read an arbitrary file.
async fn open_local_file(url: &Url, repository_root: Option<&Url>) -> Result<tokio::fs::File> {
    let root = repository_root.ok_or_else(|| {
        RepoError::InvalidCoord("file:// read requires a repository root".to_string())
    })?;
    let root = local_path(root)?;
    let path = local_path(url)?;
    let relative = path
        .strip_prefix(&root)
        .map_err(|_| {
            RepoError::InvalidCoord("file:// path escapes the repository root".to_string())
        })?
        .to_path_buf();
    if relative.as_os_str().is_empty() {
        return Err(RepoError::InvalidCoord(
            "file:// path names the repository root".to_string(),
        ));
    }
    let (root_url, file_url) = (repository_root.cloned(), url.clone());
    let file = tokio::task::spawn_blocking(move || {
        let canonical_root = root
            .canonicalize()
            .map_err(|err| local_open_error(err, root_url.as_ref().unwrap_or(&file_url)))?;
        open_confined_file(&canonical_root, &root, &relative)
            .map_err(|err| local_open_error(err, &file_url))
    })
    .await
    .map_err(|err| RepoError::Internal(format!("local read task failed: {err}")))??;
    Ok(tokio::fs::File::from_std(file))
}

/// Open a file relative to a directory descriptor, never letting the kernel
/// follow a link. A link is read instead and its target walked as the
/// kernel would walk it, a `..` after a link going up from where the link
/// led. The walk opens nothing outside the root: above it, it goes only
/// down the root's own path, and a step anywhere else is refused, even if
/// a link out there would lead back in. An absolute target may name the
/// root as `given_root` spells it. Walking the canonical `root` from `/`
/// prevents ancestor substitution after canonicalization.
#[cfg(unix)]
fn open_confined_file(
    root: &std::path::Path,
    given_root: &std::path::Path,
    relative: &std::path::Path,
) -> std::io::Result<File> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, open, openat, readlinkat, statat};
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    /// As many as Linux follows in one path.
    const MAX_LINKS: usize = 40;
    let directory_flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let mut root_directory = open("/", directory_flags, Mode::empty())?;
    for component in root.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                root_directory = openat(&root_directory, name, directory_flags, Mode::empty())?
            }
            _ => return Err(std::io::Error::other("invalid canonical repository root")),
        }
    }
    // The parts still to walk, the next one last.
    let mut pending: Vec<OsString> = Vec::new();
    let push = |pending: &mut Vec<OsString>, path: &Path| {
        let parts = path.components().filter(|part| *part != Component::RootDir);
        pending.extend(parts.rev().map(|part| part.as_os_str().to_owned()));
    };
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(std::io::Error::other("invalid repository path component"));
        }
    }
    push(&mut pending, relative);
    // The directories opened below the root, with their names, or the
    // ancestor of the root the walk is in.
    let mut walked: Vec<(OsString, rustix::fd::OwnedFd)> = Vec::new();
    let mut above: Option<PathBuf> = None;
    let mut links = 0;
    let not_a_file = || refused("the repository entry is not a regular file");
    while let Some(part) = pending.pop() {
        let last = pending.is_empty();
        if part == "." || part == ".." {
            if part == ".." {
                match &mut above {
                    Some(ancestor) => {
                        ancestor.pop();
                    }
                    None if walked.pop().is_none() => above = root.parent().map(Into::into),
                    None => {}
                }
            }
            if last {
                return Err(not_a_file());
            }
            continue;
        }
        if let Some(ancestor) = &above {
            let next = ancestor.join(&part);
            if next == root {
                above = None;
            } else if root.starts_with(&next) {
                above = Some(next);
            } else {
                return Err(refused("a symbolic link leads out of the repository"));
            }
            if last {
                return Err(not_a_file());
            }
            continue;
        }
        let directory = walked.last().map_or(&root_directory, |(_, fd)| fd);
        let opened = if last {
            // NONBLOCK prevents an adversarial FIFO from hanging the read before
            // the regular-file check can reject it.
            openat(
                directory,
                &part,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
        } else {
            openat(directory, &part, directory_flags, Mode::empty())
        };
        let err = match opened {
            Ok(fd) if last => {
                let file = File::from(fd);
                if !file.metadata()?.is_file() {
                    return Err(not_a_file());
                }
                return Ok(file);
            }
            Ok(fd) => {
                walked.push((part, fd));
                continue;
            }
            Err(err) => err,
        };
        let Ok(target) = readlinkat(directory, &part, Vec::new()) else {
            // A socket cannot be opened at all.
            let kind = statat(directory, &part, AtFlags::SYMLINK_NOFOLLOW)
                .map(|stat| FileType::from_raw_mode(stat.st_mode));
            if last && kind.is_ok_and(|kind| kind != FileType::RegularFile) {
                return Err(not_a_file());
            }
            return Err(err.into());
        };
        links += 1;
        if links > MAX_LINKS {
            return Err(refused("too many symbolic links"));
        }
        let target = Path::new(OsStr::from_bytes(target.as_bytes()));
        if target.has_root() {
            walked.clear();
            above = (root != Path::new("/")).then(|| PathBuf::from("/"));
            // Through `given_root`, a `..` would go up from where it leads,
            // which only the kernel knows.
            let aliased = (target.strip_prefix(given_root).ok())
                .filter(|inside| !inside.components().any(|part| part == Component::ParentDir));
            match aliased {
                Some(inside) => {
                    push(&mut pending, inside);
                    above = None;
                }
                None => push(&mut pending, target),
            }
        } else {
            push(&mut pending, target);
        }
    }
    // The last link led to the root itself.
    Err(not_a_file())
}

/// Check each resolved component, not only the final target: a directory link
/// must not leave the repository even if a later link points back inside it.
#[cfg(not(unix))]
fn open_confined_file(
    root: &std::path::Path,
    _given_root: &std::path::Path,
    relative: &std::path::Path,
) -> std::io::Result<File> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(std::io::Error::other("invalid repository path component"));
        };
        path.push(name);
        path = path.canonicalize()?;
        if !path.starts_with(root) {
            return Err(refused("a symbolic link leads out of the repository"));
        }
    }
    open_checked_repository_entry(&path)
}

#[cfg(not(unix))]
fn open_checked_repository_entry(path: &std::path::Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        // Without it a directory does not open, and fails as a store error
        // instead of the refusal below.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(refused("the repository entry is not a regular file"));
    }
    Ok(file)
}

async fn read_local_bytes(
    url: &Url,
    repository_root: Option<&Url>,
    limit: u64,
    progress: Option<&Arc<dyn FetchProgress>>,
) -> Result<Bytes> {
    use tokio::io::AsyncReadExt;
    let file = open_local_file(url, repository_root).await?;
    let mut bytes = Vec::new();
    // Read one byte past the limit so an oversized file is detected, not truncated.
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|err| local_open_error(err, url))?;
    if bytes.len() as u64 > limit {
        return Err(RepoError::TooLarge {
            subject: redact_url(url),
            limit,
            declared: None,
            setting: None,
        });
    }
    let transfer = Transfer::start(progress, url, Some(bytes.len() as u64));
    transfer.chunk(bytes.len());
    transfer.finish(bytes.len());
    Ok(Bytes::from(bytes))
}

async fn open_local_stream(
    url: &Url,
    repository_root: Option<&Url>,
) -> Result<(Option<u64>, ByteStream)> {
    use tokio::io::AsyncReadExt;
    let file = open_local_file(url, repository_root).await?;
    let len = file
        .metadata()
        .await
        .map_err(|err| local_open_error(err, url))?
        .len();
    let stream = futures::stream::unfold(file, |mut file| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Bytes::from(buf)), file))
            }
            Err(err) => Some((Err(err), file)),
        }
    });
    Ok((Some(len), Box::pin(stream)))
}

/// The response that ended a GET's redirect chain.
struct Answer<'a> {
    response: reqwest::Response,
    /// The URL that gave it, without userinfo.
    url: Url,
    /// Whether a redirect on the way left the request's origin.
    left_origin: bool,
    /// The credential that went with that last request.
    sent: Option<&'a SentCredential>,
}

/// What a request carrying a redirect target's userinfo sent.
static REDIRECT_USERINFO: SentCredential = SentCredential {
    id: None,
    file: CredentialFile::Redirect,
    unset_variables: Vec::new(),
};

/// Whether `answered` is another URL than `requested`, userinfo aside: an
/// answer after a redirect.
fn redirected(requested: &Url, answered: &Url) -> bool {
    let bare = |url: &Url| {
        let mut url = url.clone();
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url
    };
    bare(requested) != bare(answered)
}

/// The credential a hop of a redirect chain sends.
enum HopAuth<'a> {
    Configured(&'a Auth),
    /// A redirect target's userinfo, sent as Basic auth to its origin.
    Userinfo {
        username: String,
        password: Option<SecretString>,
    },
}

/// Take `url`'s userinfo off it, percent-decoded. Userinfo that does not
/// decode to UTF-8 is dropped.
fn take_userinfo(url: &mut Url) -> Option<HopAuth<'static>> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let username = rv_config::percent_decode(url.username());
    let password = url.password().map(rv_config::percent_decode);
    // The target's path or a later message may repeat the userinfo, which
    // no configuration registered. A username beside a password may be an
    // ordinary word; alone it is the token.
    let register = match url.password() {
        Some(_) => rv_config::register_named_secret,
        None => rv_config::register_secret,
    };
    for value in [Some(url.username()), username.as_deref()]
        .into_iter()
        .flatten()
    {
        register(value);
    }
    for value in [url.password(), password.as_ref().and_then(|p| p.as_deref())]
        .into_iter()
        .flatten()
    {
        rv_config::register_secret(value);
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    let password = match password {
        Some(password) => Some(SecretString::from(password?)),
        None => None,
    };
    Some(HopAuth::Userinfo {
        username: username?,
        password,
    })
}

static REQUESTS: AtomicU64 = AtomicU64::new(0);

/// How many requests this process sent to repositories and mirrors, or
/// tried to: each redirect followed is one more, one whose connection
/// failed is one, and one sent again at once because its connection
/// closed before any answer is one with its first send. What a Maven that
/// raeva runs, or a plugin, asks is not among them.
pub fn requests_sent() -> u64 {
    REQUESTS.load(Ordering::Relaxed)
}

/// Send a GET of `url`, following redirects by `client`'s rules, and wait
/// for the headers of the last response without imposing a deadline on its
/// body. One deadline covers the whole chain. Each request counts toward
/// [`requests_sent`].
///
/// `auth` goes only to `url`'s origin, and never again once a hop leaves it
/// or the URLs its entry lists.
/// A hop target's userinfo, which no request puts on the wire, is sent as
/// Basic auth to that target's origin until a hop leaves it, as Maven does.
async fn send_for_headers<'a>(
    client: &Routed,
    url: &Url,
    auth: Option<&'a Auth>,
    config: &FetchConfig,
    decorate: impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> std::result::Result<Answer<'a>, RetryError> {
    let follow = async {
        let mut chain = vec![url.clone()];
        let mut hop_auth = auth.map(HopAuth::Configured);
        loop {
            let current = chain.last().expect("the chain starts at url");
            // An entry that lists its URLs goes with no request outside them,
            // nor with any hop after one.
            if matches!(&hop_auth, Some(HopAuth::Configured(auth)) if !auth.sends_to(current)) {
                hop_auth = None;
            }
            let request = decorate(client.client.get(wire_url(current).as_ref()));
            let request = match &hop_auth {
                Some(HopAuth::Configured(auth)) => auth.apply(request),
                Some(HopAuth::Userinfo { username, password }) => {
                    request.basic_auth(username, password.as_ref().map(ExposeSecret::expose_secret))
                }
                None => request,
            };
            // A redirected hop is named as a status it answers is: by the
            // request URL on its origin, else by its own origin alone.
            let shown = match (redirected(url, current), current.origin() == url.origin()) {
                (false, _) => current.clone(),
                (true, true) => url.clone(),
                (true, false) => current.join("/").unwrap_or_else(|_| current.clone()),
            };
            // The repository answered with a redirect, or the way out is a
            // proxy that does not answer: either holds the search.
            let held = |to: String, detail: String| {
                RetryError::transient(RepoError::Transfer(std::io::Error::other(format!(
                    "{to}: {detail}"
                ))))
            };
            // A host found down is not asked unless it answered this chain.
            let before = &chain[..chain.len() - 1];
            if !before.is_empty()
                && !before.iter().any(|hop| hop.origin() == current.origin())
                && (lock(&config.unconnected).down)
                    .contains_key(&current.origin().ascii_serialization())
            {
                let detail = "connection timed out earlier in this run".to_string();
                return Err(held(redact_url(&shown), detail));
            }
            // A server on the way that holds back or refuses its requests
            // gets none: the request waits for it, or fails with its
            // refusal.
            let endpoint = client.proxy_for(current);
            let proxy = endpoint.map(|endpoint| proxy_cooldown(config, endpoint));
            let target = (current.origin() != url.origin()).then(|| cooldown_of(config, current));
            let waited = |server: &Arc<Cooldown>| {
                ON_THE_WAY
                    .try_with(|on_the_way| {
                        let waited = &lock(on_the_way).waited;
                        waited.iter().any(|other| Arc::ptr_eq(other, server))
                    })
                    .unwrap_or(false)
            };
            let in_the_way = (proxy.iter().chain(&target)).filter(|server| {
                server.refusal().is_some() || !(server.is_clear() || waited(server))
            });
            if let Some(server) = in_the_way.min_by_key(|server| server.refusal().is_none()) {
                return Err(RetryError::Held {
                    error: RepoError::Transfer(std::io::Error::other(format!(
                        "{}: held back",
                        redact_url(&shown)
                    ))),
                    server: Arc::clone(server),
                });
            }
            if let Some(endpoint) = endpoint
                && current.scheme() == "https"
                && ON_THE_WAY
                    .try_with(|on_the_way| {
                        lock(on_the_way).tunnel_refused == Some(tunnel_of(endpoint, current))
                    })
                    .unwrap_or(false)
            {
                match endpoint.tunnel_answer(current, config.timeout).await {
                    Ok(()) => {
                        let _ = ON_THE_WAY
                            .try_with(|on_the_way| lock(on_the_way).tunnel_refused.take());
                        if let Some(proxy) = &proxy {
                            proxy.served();
                        }
                    }
                    Err(answer) => {
                        return Err(tunnel_outcome(endpoint, answer, current, &shown, config));
                    }
                }
            }
            REQUESTS.fetch_add(1, Ordering::Relaxed);
            let response = match rv_http::send(request, || client.fresh()).await {
                Ok(response) => {
                    config
                        .heard
                        .answered(&current.origin().ascii_serialization());
                    if let Some(proxy) = &proxy {
                        proxy.served();
                    }
                    if !status_is_transient(response.status()) {
                        cooldown_of(config, current).served();
                    }
                    response
                }
                Err(error) => {
                    if let Some(tunnel) =
                        tunnel_error(client, &error, current, &shown, config).await
                    {
                        return Err(tunnel);
                    }
                    let proxy = client.proxy_for(current).map(|proxy| proxy.shown.as_str());
                    let timed_out = error.is_connect() && error.is_timeout();
                    let redirected = chain.len() > 1 && timed_out;
                    if redirected || (proxy.is_some() && timed_out) {
                        let to = proxy.map_or_else(
                            || redact_url(&shown),
                            |proxy| format!("the proxy {proxy}"),
                        );
                        let detail = rv_http::transient::transport_detail(&error)
                            .unwrap_or_else(|| "connection failed".to_string());
                        return Err(held(to, detail));
                    }
                    return Err(request_error(error, &shown));
                }
            };
            // A plain `http:` request goes to the proxy itself, so its 407 is
            // the proxy's; through a tunnel it would be the origin's.
            if response.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                && current.scheme() == "http"
                && let Some(endpoint) = client.proxy_for(current)
            {
                return Err(RetryError::permanent(RepoError::ProxyCredentials {
                    proxy: endpoint.shown.clone(),
                    url: redact_url(&shown),
                    sent: endpoint.sends_credentials(),
                }));
            }
            let target = matches!(
                response.status(),
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            )
            .then(|| response.headers().get(reqwest::header::LOCATION))
            .flatten()
            .and_then(|location| location.to_str().ok())
            .and_then(|location| current.join(location).ok());
            let Some(mut target) = target else {
                let sent = match hop_auth {
                    Some(HopAuth::Configured(auth)) => Some(&auth.sent),
                    Some(HopAuth::Userinfo { .. }) => Some(&REDIRECT_USERINFO),
                    None => None,
                };
                let left_origin = chain.iter().any(|hop| hop.origin() != url.origin());
                let url = current.clone();
                return Ok(Answer {
                    response,
                    url,
                    left_origin,
                    sent,
                });
            };
            let userinfo = take_userinfo(&mut target);
            client
                .may_follow(&chain, &target)
                .map_err(RetryError::permanent)?;
            // Followed on its headers: a body it declares and sends late
            // would spend the timeout.
            drop(response);
            if target.origin() != current.origin() {
                hop_auth = None;
            }
            if userinfo.is_some() {
                hop_auth = userinfo;
            }
            chain.push(target);
        }
    };
    match tokio::time::timeout(config.timeout, follow).await {
        Ok(result) => result,
        Err(_) => Err(RetryError::transient(RepoError::Transfer(
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                NoHeaders {
                    secs: config.timeout.as_secs(),
                    shown: redact_url(url),
                    path: url.path().to_string(),
                },
            ),
        ))),
    }
}

/// The timeout of a request that got no response headers in time.
#[derive(Debug, thiserror::Error)]
#[error("timed out after {secs}s waiting for response headers from {shown} (raise RAEVA_TIMEOUT)")]
struct NoHeaders {
    secs: u64,
    shown: String,
    path: String,
}

/// How an artifact body failed before the store had all of it.
#[derive(Debug)]
enum BodyFault {
    Transfer(std::io::Error),
    TooLarge,
}

type ArtifactStream = std::pin::Pin<
    Box<dyn futures_core::Stream<Item = std::result::Result<Bytes, BodyFault>> + Send>,
>;

struct ArtifactIdleDeadline {
    /// When the body last delivered data, `None` once it ended. The critical
    /// section only copies an Instant; it never covers I/O.
    activity: Arc<Mutex<Option<tokio::time::Instant>>>,
    timeout: Duration,
    context: String,
}

impl ArtifactIdleDeadline {
    /// Enforce the idle deadline even while the store awaits filesystem work.
    /// A timeout around the stream alone cannot fire when its consumer stops polling.
    ///
    /// EOF ends this deadline. The store uses its own locking policy for publication;
    /// canceling a `spawn_blocking` commit cannot stop it from publishing after a retry.
    async fn run<T>(
        self,
        operation: impl Future<Output = std::result::Result<T, PutError<BodyFault>>>,
    ) -> std::result::Result<T, PutError<BodyFault>> {
        while_receiving(operation, &self.activity, self.timeout)
            .await
            .unwrap_or_else(|| {
                Err(PutError::Stream(BodyFault::Transfer(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "timed out: no data received for {:?}{} (raise RAEVA_TIMEOUT)",
                        self.timeout, self.context
                    ),
                ))))
            })
    }
}

/// Bounded rolling history that retains the boundary bucket in full.
/// This overestimates speed by at most one bucket's bytes, avoiding false rejections
/// when a chunk straddles the window boundary.
struct ArtifactSpeedWindow {
    elapsed: Duration,
    window: Duration,
    bucket_width: Duration,
    buckets: VecDeque<(Duration, Duration, u64)>,
}

impl ArtifactSpeedWindow {
    fn new(window: Duration) -> Self {
        Self {
            elapsed: Duration::ZERO,
            window,
            bucket_width: (window / 32).max(Duration::from_nanos(1)),
            buckets: VecDeque::new(),
        }
    }

    fn observe(&mut self, elapsed: Duration, bytes: u64) -> Option<f64> {
        self.elapsed += elapsed;
        let cutoff = self.elapsed.saturating_sub(self.window);
        while self.elapsed >= self.window
            && self
                .buckets
                .front()
                .is_some_and(|(_, end, _)| *end <= cutoff)
        {
            self.buckets.pop_front();
        }
        if bytes != 0 {
            if let Some((start, end, count)) = self.buckets.back_mut()
                && self.elapsed - *start < self.bucket_width
            {
                *end = self.elapsed;
                *count += bytes;
            } else {
                self.buckets.push_back((self.elapsed, self.elapsed, bytes));
            }
        }
        (self.elapsed >= self.window).then(|| {
            // From 0.0: the sum of no floats is -0.0, which prints as "-0".
            self.buckets
                .iter()
                .fold(0.0, |sum, (_, _, bytes)| sum + *bytes as f64)
                / self.window.as_secs_f64()
        })
    }
}

/// Measure throughput using only time spent awaiting network reads.
/// Exclude headers, file creation, writes, and store publication.
fn low_speed_body_stream(
    mut raw: ByteStream,
    context: String,
    limit: u64,
    window: Duration,
) -> ByteStream {
    if limit == 0 || window.is_zero() {
        return raw;
    }
    let mut history = ArtifactSpeedWindow::new(window);
    let mut pending_since = None;
    let mut tick = Box::pin(tokio::time::sleep(history.bucket_width));
    Box::pin(futures::stream::poll_fn(move |cx| {
        let now = tokio::time::Instant::now();
        let elapsed = pending_since
            .take()
            .map_or(Duration::ZERO, |since| now - since);
        let item = raw.as_mut().poll_next(cx);
        // Completion and transport errors win over the throughput check.
        if matches!(item, Poll::Ready(None | Some(Err(_)))) {
            return item;
        }
        let bytes = match &item {
            Poll::Ready(Some(Ok(bytes))) => bytes.len() as u64,
            _ => 0,
        };
        if let Some(rate) = history.observe(elapsed, bytes)
            && rate < limit as f64
        {
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "artifact download too slow{context}: {rate:.0} bytes/s over {:.3}s \
                     (minimum {limit} bytes/s); lower RAEVA_LOW_SPEED_LIMIT (0 disables) or \
                     raise RAEVA_LOW_SPEED_TIME, or set network.low_speed_limit / network.low_speed_time in raeva.toml",
                    window.as_secs_f64(),
                ),
            ))));
        }
        if item.is_pending() {
            pending_since = Some(now);
            // Register a wakeup to check throughput even if no more bytes arrive.
            tick.as_mut().reset(now + history.bucket_width);
            let _ = tick.as_mut().poll(cx);
        }
        item
    }))
}

/// Enforce the size cap and the `total` length, track body progress for the
/// idle deadline and report each chunk to `progress`. Return the deadline
/// separately so it can be polled even when the store is awaiting
/// filesystem work rather than polling this stream.
fn artifact_body_stream(
    raw_stream: ByteStream,
    total: Option<u64>,
    context: String,
    config: &FetchConfig,
    progress: Option<Arc<dyn FetchProgress>>,
) -> (ArtifactStream, ArtifactIdleDeadline) {
    let limit = config.max_artifact_size;
    let mut raw_stream = low_speed_body_stream(
        raw_stream,
        context.clone(),
        config.low_speed_limit,
        config.low_speed_time,
    );
    let activity = Arc::new(Mutex::new(Some(tokio::time::Instant::now())));
    let idle = ArtifactIdleDeadline {
        activity: activity.clone(),
        timeout: config.timeout,
        context: context.clone(),
    };
    let mut read = 0u64;
    let stream = futures::stream::poll_fn(move |cx| {
        raw_stream.as_mut().poll_next(cx).map(|item| match item {
            Some(Ok(bytes)) => {
                read += bytes.len() as u64;
                if read > limit {
                    return Some(Err(BodyFault::TooLarge));
                }
                if !bytes.is_empty() {
                    *lock(&activity) = Some(tokio::time::Instant::now());
                    if let Some(progress) = &progress {
                        progress.on_chunk(bytes.len());
                    }
                }
                Some(Ok(bytes))
            }
            None => {
                *lock(&activity) = None;
                let short = total.filter(|total| *total != read);
                short.map(|total| Err(BodyFault::Transfer(truncated(total, read, &context))))
            }
            Some(Err(error)) => Some(Err(BodyFault::Transfer(error))),
        })
    });
    (Box::pin(stream), idle)
}

/// What one artifact download must match, and the coordinate it is
/// recorded under.
#[derive(Clone, Copy, Default)]
pub(crate) struct ArtifactChecks<'a> {
    /// The repository's published checksum.
    pub(crate) sidecar: Option<&'a Digest>,
    /// The SHA-256 raeva.lock pins.
    pub(crate) pin: Option<&'a Sha256>,
    pub(crate) index: Option<&'a ArtifactCoord>,
    /// The route the bytes came by, which a pin mismatch names.
    pub(crate) served_by: Option<&'a crate::routing::Route<'a>>,
}

/// Download an artifact into the store. The bytes are hashed while they are
/// written to a private temporary file and published, and indexed, only
/// when they match every checksum in `checks`; see
/// [`Store::put_stream_verified`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_artifact_into_store(
    client: &Routed,
    url: &Url,
    repository_root: Option<&Url>,
    auth: Option<&Auth>,
    config: &FetchConfig,
    progress: Option<&Arc<dyn FetchProgress>>,
    store: &Store,
    checks: ArtifactChecks<'_>,
) -> Result<Verified> {
    let sha1 = (checks.sidecar).is_some_and(|digest| digest.algorithm() == HashAlgorithm::Sha1);
    let (staged, transfer, _) = fetch_artifact_staged(
        client,
        url,
        repository_root,
        auth,
        config,
        progress,
        store,
        checks.index,
        sha1,
    )
    .await?;
    publish_artifact(url, transfer, store, staged, checks).await
}

/// Download an artifact into a private temporary file of the store,
/// hashed with SHA-256 and, with `sha1`, SHA-1, retrying as configured,
/// with the SHA-1 the server sent in a header ([`included_sha1`]).
/// Nothing is published; see [`publish_artifact`], which also ends the
/// returned transfer. `index` only names the artifact in errors.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_artifact_staged(
    client: &Routed,
    url: &Url,
    repository_root: Option<&Url>,
    auth: Option<&Auth>,
    config: &FetchConfig,
    progress: Option<&Arc<dyn FetchProgress>>,
    store: &Store,
    index: Option<&ArtifactCoord>,
    sha1: bool,
) -> Result<(Staged, Transfer, Option<Digest>)> {
    let attempts = AtomicU64::new(0);
    let local = url.scheme() == "file";
    if !local && !matches!(url.scheme(), "http" | "https") {
        return Err(RepoError::NoTransport);
    }
    execute_retry(config, url, || async {
        let retry = attempts.fetch_add(1, Ordering::Relaxed) != 0;
        let context = download_context(index, url);
        let (total, raw_stream, included) = if local {
            let (total, stream) = open_local_stream(url, repository_root)
                .await
                .map_err(RetryError::permanent)?;
            (total, stream, None)
        } else {
            // Dropping an incomplete HTTP/1 body discards its connection.
            // Close retry connections too, preserving the configured proxy, TLS, and redirect policy.
            let answer = send_for_headers(client, url, auth, config, |request| match retry {
                true => request.header(reqwest::header::CONNECTION, "close"),
                false => request,
            })
            .await?;
            let response = answer.response;
            let content_length = response.content_length();
            let included = included_sha1(response.headers());
            if let Err(error) = classify_response_status_with_headers(
                response.status(),
                url,
                &answer.url,
                answer.left_origin,
                Some(response.headers()),
                answer.sent,
                config,
            ) {
                drain_error_body(response).await;
                return Err(error);
            }
            let http_context = context.clone();
            let stream: ByteStream = Box::pin(response.bytes_stream().map(move |chunk| {
                chunk.map_err(|error| {
                    // Keep the artifact and repository name on a mid-body
                    // transport failure.
                    // The cause as a transport error names it: h2's own text
                    // carries data the server chose.
                    let reason = match rv_http::transient::transport_detail(&error) {
                        Some(cause) => format!("{error}: {cause}"),
                        None => error.to_string(),
                    };
                    std::io::Error::other(format!("{reason}{http_context}"))
                })
            }));
            (content_length, stream, included)
        };
        let too_large = |declared| {
            RetryError::permanent(RepoError::TooLarge {
                subject: format!("artifact{context}"),
                limit: config.max_artifact_size,
                declared,
                setting: Some(rv_config::MAX_ARTIFACT_SIZE_ENV),
            })
        };
        if let Some(len) = total
            && len > config.max_artifact_size
        {
            return Err(too_large(Some(len)));
        }

        let transfer = Transfer::start(progress, url, total);
        let (body, idle) = artifact_body_stream(
            raw_stream,
            total,
            context.clone(),
            config,
            progress.cloned(),
        );
        match idle.run(store.stage_stream(body, sha1)).await {
            Ok(staged) => Ok((staged, transfer, included.clone())),
            Err(PutError::Stream(BodyFault::TooLarge)) => Err(too_large(None)),
            Err(PutError::Stream(BodyFault::Transfer(err))) if local => {
                Err(RetryError::permanent(RepoError::Io(err)))
            }
            Err(PutError::Stream(BodyFault::Transfer(err))) => {
                Err(RetryError::transient(RepoError::Transfer(err)))
            }
            Err(PutError::Mismatch { .. }) => Err(RetryError::permanent(RepoError::Internal(
                "staging checks no checksum".to_string(),
            ))),
            Err(PutError::Store(err)) => Err(RetryError::permanent(RepoError::Store(err))),
        }
    })
    .await
}

/// The SHA-1 a server sent with a file, which maven-resolver 1.9's HTTP
/// transport checks before the checksum files and, when it matches, instead
/// of them: `X-Checksum-SHA1`, which Central sends,
/// else, when neither it nor `X-Checksum-MD5` came, Google Cloud Storage's
/// `x-goog-meta-checksum-sha1`, which Central's Google mirror sends, else
/// Nexus 2's `ETag` of `{SHA1{<hex>}}`, whole and maybe quoted, where
/// maven-resolver takes a `SHA1{...}` anywhere in it. A value that is no
/// SHA-1 is none.
fn included_sha1(headers: &HeaderMap) -> Option<Digest> {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let checksum = if header("x-checksum-sha1").is_some() || header("x-checksum-md5").is_some() {
        header("x-checksum-sha1")
    } else {
        header("x-goog-meta-checksum-sha1")
    };
    let nexus2 = || {
        let etag = header("etag")?;
        let etag = (etag.strip_prefix('"'))
            .and_then(|etag| etag.strip_suffix('"'))
            .unwrap_or(etag);
        etag.strip_prefix("{SHA1{")?.strip_suffix("}}")
    };
    Digest::from_hex(HashAlgorithm::Sha1, checksum.or_else(nexus2)?).ok()
}

/// Publish an artifact [`fetch_artifact_staged`] downloaded from `url`, if
/// it matches every checksum in `checks`, and index it under `checks.index`.
/// `transfer` ends complete only if it is published.
pub(crate) async fn publish_artifact(
    url: &Url,
    transfer: Transfer,
    store: &Store,
    staged: Staged,
    checks: ArtifactChecks<'_>,
) -> Result<Verified> {
    let expect = Expect {
        sidecar: checks.sidecar,
        pin: checks.pin,
    };
    // Read before the bytes leave for the store, only for other bytes than
    // the pin's, for the message alone.
    let unlike = match checks.pin {
        Some(pin) if pin != staged.blob() => crate::unlike::of_staged(url.path(), &staged).await,
        _ => None,
    };
    match store
        .publish_staged::<std::convert::Infallible>(staged, expect, checks.index)
        .await
    {
        Ok(verified) => {
            transfer.finish(verified.size as usize);
            Ok(verified)
        }
        Err(PutError::Mismatch {
            against,
            expected,
            actual,
        }) => {
            let (subject, check) = match (against, checks.index) {
                (Expectation::Pin, Some(key)) => (
                    format!("{key} from {}", rv_config::redact_url(url.as_str())),
                    IntegritySource::LockPin,
                ),
                (Expectation::Pin, None) => (
                    redacted_url(url).path().to_string(),
                    IntegritySource::LockPin,
                ),
                (Expectation::Sidecar, _) => (
                    rv_config::redact_url(url.as_str()),
                    IntegritySource::Sidecar,
                ),
            };
            let served = (check == IntegritySource::LockPin)
                .then_some(checks.served_by)
                .flatten()
                .map(|route| route.served(unlike));
            Err(RepoError::ChecksumMismatch {
                subject: subject.into(),
                artifact: checks.index.map(|key| Box::new(key.clone())),
                expected,
                actual,
                check,
                served,
            })
        }
        Err(PutError::Store(err)) => Err(RepoError::Store(err)),
        Err(PutError::Stream(never)) => match never {},
    }
}

/// Fetch a checksum sidecar (`.sha256`, `.sha1`, `.md5`) as trimmed UTF-8 text.
///
/// Buffering and the post-fetch whitespace scan are bounded by the small
/// [`MAX_CHECKSUM_SIZE`] cap rather than the 20MB metadata limit, since a
/// sidecar is only ever a single hex token plus an optional filename.
pub(crate) async fn fetch_text(
    client: &Routed,
    url: &Url,
    repository_root: Option<&Url>,
    auth: Option<&Auth>,
    config: &FetchConfig,
) -> Result<String> {
    let bytes = fetch_bounded(client, url, repository_root, auth, config, SIDECAR, None).await?;
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        RepoError::InvalidMetadata(if url.scheme() == "file" {
            err.to_string()
        } else {
            format!("failed to decode response text from {}", redact_url(url))
        })
    })?;
    Ok(text.trim().to_string())
}

/// The `algorithm` digest a checksum sidecar holds, read as Maven's
/// `DefaultChecksumProcessor.readChecksum` reads one: its first non-empty
/// line, and of that the text after the last space when the line ends in
/// `= ` and hex, as in `SHA256(file)= <hex>`, else the text before the
/// first space. A body whose token is no such digest, such as an HTML error
/// page, holds none.
pub(crate) fn parse_checksum(text: &str, algorithm: HashAlgorithm) -> Option<Digest> {
    // Java's `trim` drops every character up to the space.
    let trim = |line: &str| line.trim_matches(|c: char| c <= ' ').to_string();
    let line = (text.split(['\n', '\r']).map(trim)).find(|line| !line.is_empty())?;
    let token = match line.rsplit_once(' ') {
        Some((head, hex))
            if head.len() > 1
                && head.ends_with('=')
                && !hex.is_empty()
                && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            hex
        }
        _ => line.split(' ').next().unwrap_or_default(),
    };
    Digest::from_hex(algorithm, token).ok()
}

pub(crate) fn verify_checksum(bytes: &[u8], checksum: &Digest, path: &str) -> Result<()> {
    let actual = Digest::of_bytes(checksum.algorithm(), bytes);
    // The expected checksum here is fetched from a public sidecar (e.g.
    // `.sha256`) on the same repository as the artifact, so it is not a
    // secret: there is no timing-side-channel benefit to a constant-time
    // compare. Use plain equality.
    if actual == *checksum {
        Ok(())
    } else {
        Err(RepoError::ChecksumMismatch {
            subject: path.into(),
            artifact: None,
            expected: checksum.clone(),
            actual,
            check: IntegritySource::Sidecar,
            served: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// A window in which no byte arrived reads 0 bytes/s, not -0.
    #[test]
    fn a_window_without_bytes_reads_zero() {
        let mut window = super::ArtifactSpeedWindow::new(Duration::from_secs(30));
        assert_eq!(window.observe(Duration::from_secs(10), 0), None);
        let rate = window
            .observe(Duration::from_secs(20), 0)
            .expect("a full window");
        assert_eq!(format!("{rate:.0}"), "0");
    }

    use crate::transport::Routed;

    use rv_maven_types::{ArtifactCoord, BlobId, Sha256};
    use rv_store::Store;
    use rv_test_support::http::{Response, StubServer};
    use tokio::io::AsyncWriteExt;
    use url::Url;

    use super::{
        ArtifactChecks, Digest, FetchConfig, FetchProgress, HashAlgorithm, MAX_CHECKSUM_SIZE,
        RetryError, classify_response_status_with_headers, execute_retry,
        fetch_artifact_into_store, fetch_text, included_sha1, parse_checksum, verify_checksum,
        wire_url,
    };
    use crate::error::{IntegritySource, RepoError};

    /// Which header gives the SHA-1 a server sends with a file, in
    /// maven-resolver 1.9.27's order.
    #[test]
    fn the_included_sha1_follows_maven_resolver() {
        let sha1 = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
        let other = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let included = |headers: &[(&str, &str)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (name, value) in headers {
                map.insert(
                    reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            included_sha1(&map).map(|digest| digest.hex().to_string())
        };
        assert_eq!(
            included(&[("X-Checksum-SHA1", sha1)]).as_deref(),
            Some(sha1)
        );
        assert_eq!(
            included(&[("x-goog-meta-checksum-sha1", sha1)]).as_deref(),
            Some(sha1)
        );
        assert_eq!(
            included(&[
                ("X-Checksum-SHA1", sha1),
                ("x-goog-meta-checksum-sha1", other)
            ])
            .as_deref(),
            Some(sha1)
        );
        // An `X-Checksum-MD5` alone keeps the Google headers unread.
        assert_eq!(
            included(&[
                ("X-Checksum-MD5", "5d41402abc4b2a76b9719d911017c592"),
                ("x-goog-meta-checksum-sha1", sha1)
            ]),
            None
        );
        assert_eq!(
            included(&[("ETag", &format!("\"{{SHA1{{{sha1}}}}}\""))]).as_deref(),
            Some(sha1)
        );
        assert_eq!(
            included(&[("ETag", &format!("{{SHA1{{{sha1}}}}}"))]).as_deref(),
            Some(sha1)
        );
        // Only the whole of Nexus 2's form is a checksum.
        for opaque in [
            format!("\"build-SHA1{{{sha1}}}-v1\""),
            format!("W/\"{{SHA1{{{sha1}}}}}\""),
            format!("\"{{SHA1{{{sha1}}}}}x\""),
            format!("{{SHA1{{{sha1}}}}}\""),
        ] {
            assert_eq!(included(&[("ETag", &opaque)]), None, "{opaque}");
        }
        assert_eq!(included(&[("ETag", "\"5d41402a\"")]), None);
        assert_eq!(included(&[("X-Checksum-SHA1", "<html>")]), None);
    }

    fn client() -> Routed {
        Routed::same_origin(
            rv_http::client_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("client"),
        )
    }

    fn config(retries: usize, timeout: Duration) -> FetchConfig {
        FetchConfig {
            retries,
            timeout,
            ..Default::default()
        }
    }

    /// The default timeout, for tests whose subject is not a deadline:
    /// under load macOS can hold a new loopback connection for several
    /// seconds before its handshake completes.
    fn retrying(retries: usize) -> FetchConfig {
        FetchConfig {
            retries,
            ..Default::default()
        }
    }

    /// The Central hook moves only Central's requests, and only to loopback.
    #[test]
    fn the_central_hook_sends_only_central_to_loopback() {
        let central = Url::parse("https://repo1.maven.org/maven2/g/a/1/a-1.pom?q=1").unwrap();
        let other = Url::parse("https://repo.example/maven2/g/a/1/a-1.pom").unwrap();
        let hook = super::CENTRAL_TEST_ENV;
        temp_env::with_var(hook, Some("127.0.0.1:9"), || {
            assert_eq!(
                wire_url(&central),
                "http://127.0.0.1:9/maven2/g/a/1/a-1.pom?q=1"
            );
            assert_eq!(wire_url(&other), other.as_str());
        });
        for value in [Some("192.0.2.1:80"), Some("127.0.0.1"), None] {
            temp_env::with_var(hook, value, || {
                assert_eq!(wire_url(&central), central.as_str(), "{value:?}");
            });
        }
    }

    fn big_key() -> ArtifactCoord {
        ArtifactCoord::new("org.ex", "big", "1.0", "jar", None)
    }

    /// Download into the store against `sidecar`, indexing under `key` when
    /// one is given.
    async fn fetch_into(
        url: &Url,
        root: Option<&Url>,
        cfg: &FetchConfig,
        store: &Store,
        key: Option<&ArtifactCoord>,
        sidecar: Option<&Digest>,
    ) -> crate::error::Result<BlobId> {
        let checks = ArtifactChecks {
            sidecar,
            index: key,
            ..Default::default()
        };
        fetch_artifact_into_store(&client(), url, root, None, cfg, None, store, checks)
            .await
            .map(|verified| verified.blob)
    }

    /// A request a refusal keeps unsent fails as the first by URL of the
    /// answers that refused the server did, its status and wait with its
    /// URL, whichever answered first.
    #[tokio::test(start_paused = true)]
    async fn a_request_kept_unsent_fails_as_one_refusing_answer_did() {
        use reqwest::StatusCode;

        let busy = |status: u16, wait: u64, after: u64| async move {
            tokio::time::sleep(Duration::from_secs(after)).await;
            Err::<(), _>(RetryError::Busy {
                error: RepoError::Transfer(std::io::ErrorKind::Other.into()),
                status: StatusCode::from_u16(status).unwrap(),
                retry_after: Some(Duration::from_secs(wait)),
            })
        };
        let base = Url::parse("https://repo.example/").unwrap();
        let (a, b) = (
            base.join("a.pom.sha256").unwrap(),
            base.join("b.pom.sha256").unwrap(),
        );
        for order in [(1, 2), (2, 1)] {
            let cfg = config(0, Duration::from_secs(30));
            let (sent_a, sent_b) = tokio::join!(
                execute_retry(&cfg, &a, || busy(503, 600, order.0)),
                execute_retry(&cfg, &b, || busy(429, 900, order.1)),
            );
            assert!(sent_a.is_err() && sent_b.is_err());
            let c = base.join("c.pom").unwrap();
            let held =
                (execute_retry(&cfg, &c, || async { Ok::<(), RetryError>(()) }).await).unwrap_err();
            assert!(
                matches!(&held, RepoError::HttpStatus { status, url, retry_after: Some(wait), .. }
                    if status.as_u16() == 503
                        && url.ends_with("/a.pom.sha256")
                        && *wait == Duration::from_secs(600)),
                "{order:?}: {held:?}"
            );
        }
    }

    /// A refusal a redirect target answers refuses that target, not the
    /// origin that redirected there: another file of the origin is sent,
    /// and a request to the target is refused unsent with that answer.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_from_a_redirect_target_refuses_the_target_only() {
        use reqwest::StatusCode;
        use reqwest::header::{HeaderMap, RETRY_AFTER};

        let cfg = config(1, Duration::from_secs(30));
        let origin = Url::parse("https://repo.example/").unwrap();
        let cdn = Url::parse("https://cdn.example/").unwrap();
        let requested = origin.join("a.pom").unwrap();
        let answered = cdn.join("files/a.pom").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, "600".parse().unwrap());
        let refused = execute_retry(&cfg, &requested, || async {
            let status = StatusCode::TOO_MANY_REQUESTS;
            classify_response_status_with_headers(
                status,
                &requested,
                &answered,
                true,
                Some(&headers),
                None,
                &cfg,
            )
        })
        .await
        .unwrap_err();
        assert!(
            matches!(
                &refused,
                RepoError::HttpStatus {
                    retry_after: Some(_),
                    ..
                }
            ),
            "{refused:?}"
        );
        let sent = AtomicUsize::new(0);
        let send = || {
            sent.fetch_add(1, Ordering::SeqCst);
            async { Ok::<(), RetryError>(()) }
        };
        let other = execute_retry(&cfg, &origin.join("b.pom").unwrap(), send).await;
        assert!(other.is_ok(), "{other:?}");
        let held = execute_retry(&cfg, &cdn.join("c.pom").unwrap(), send)
            .await
            .unwrap_err();
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        assert!(
            matches!(&held, RepoError::HttpStatus { status, url, retry_after: Some(wait), .. }
                if status.as_u16() == 429
                    && url.ends_with("/a.pom")
                    && *wait == Duration::from_secs(600)),
            "{held:?}"
        );
    }

    /// A host that answers another request while one waits for it is not
    /// written off when that one's connection times out: the next request
    /// is sent, as a checksum sidecar's after its POM's answer is.
    #[tokio::test]
    async fn a_host_that_answered_meanwhile_is_not_written_off() {
        let mute = rv_test_support::net::MutePort::bind();
        let client = rv_http::client_builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let cfg = config(0, Duration::from_secs(5));
        let url = Url::parse(&format!("https://{}/a.pom", mute.addr())).unwrap();
        let waiting = execute_retry(&cfg, &url, || {
            let request = client.get(url.clone()).send();
            let url = &url;
            async move {
                request
                    .await
                    .map(drop)
                    .map_err(|err| super::request_error(err, url))
            }
        });
        let answered = execute_retry(&cfg, &url, || async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok::<(), RetryError>(())
        });
        let (waited, answered) = tokio::join!(waiting, answered);
        assert!(waited.unwrap_err().timed_out_connecting());
        answered.unwrap();
        let tried = AtomicUsize::new(0);
        execute_retry(&cfg, &url, || {
            tried.fetch_add(1, Ordering::SeqCst);
            async { Ok::<(), RetryError>(()) }
        })
        .await
        .unwrap();
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    /// A wait for a host that has not answered is told while it lasts, once
    /// for the run, and so is the host's write-off after it, with the
    /// attempts made; neither changes what is sent.
    #[tokio::test]
    async fn a_wait_for_a_host_that_has_not_answered_is_told() {
        #[derive(Default)]
        struct Told(std::sync::Mutex<Vec<String>>);
        impl FetchProgress for Told {
            fn on_waiting(&self, host: &super::Unanswered) {
                self.0
                    .lock()
                    .unwrap()
                    .push(format!("waiting {}", host.name));
            }
            fn on_down(&self, host: &super::Unanswered, attempts: usize, again: bool) {
                let name = &host.name;
                (self.0.lock().unwrap()).push(format!("down {name} {attempts} {again}"));
            }
        }
        let mute = rv_test_support::net::MutePort::bind();
        let client = rv_http::client_builder()
            .no_proxy()
            .connect_timeout(super::WAIT_TOLD + Duration::from_millis(500))
            .build()
            .unwrap();
        let told = Arc::new(Told::default());
        let cfg = FetchConfig {
            progress: Some(told.clone()),
            ..config(0, Duration::from_secs(30))
        };
        let origin = format!("https://{}/", mute.addr());
        let tried = AtomicUsize::new(0);
        let request = |path: &str| {
            let url = Url::parse(&format!("{origin}{path}")).unwrap();
            let (client, cfg, tried) = (&client, &cfg, &tried);
            async move {
                execute_retry(cfg, &url, || {
                    tried.fetch_add(1, Ordering::SeqCst);
                    let request = client.get(url.clone()).send();
                    let url = &url;
                    async move {
                        request
                            .await
                            .map(drop)
                            .map_err(|err| super::request_error(err, url))
                    }
                })
                .await
            }
        };
        let (a, b) = tokio::join!(request("a.pom"), request("b.pom"));
        assert!(a.is_err() && b.is_err());
        assert!(request("c.pom").await.is_err());
        assert_eq!(tried.load(Ordering::SeqCst), 2);
        let told = told.0.lock().unwrap().clone();
        let host = origin.trim_end_matches('/');
        assert_eq!(
            told,
            [format!("waiting {host}"), format!("down {host} 1 false")]
        );
    }

    /// The time requests to a host were under way, as [`super::UnderWay`]
    /// counts it from instants given.
    struct Clock {
        start: Instant,
        under_way: super::UnderWay,
    }

    impl Clock {
        fn new() -> Self {
            Self {
                start: Instant::now(),
                under_way: super::UnderWay::default(),
            }
        }
        fn at(&self, seconds: u64) -> Instant {
            self.start + Duration::from_secs(seconds)
        }
        /// A request sends its first attempt; returns its generation.
        fn begin(&mut self, seconds: u64) -> u64 {
            self.under_way.attempt(self.at(seconds), None)
        }
        /// A request of generation `of` sends another attempt.
        fn retry(&mut self, seconds: u64, of: u64) -> u64 {
            self.under_way.attempt(self.at(seconds), Some(of))
        }
        fn end(&mut self, seconds: u64, of: u64) {
            self.under_way.end(self.at(seconds), of);
        }
        fn write_off(&mut self, seconds: u64) {
            self.under_way.stop(self.at(seconds));
        }
        fn counted(&self, seconds: u64) -> u64 {
            self.under_way.counted(self.at(seconds)).as_secs()
        }
    }

    #[test]
    fn overlapping_requests_to_a_host_count_their_time_once() {
        let mut clock = Clock::new();
        let (a, b, c) = (clock.begin(0), clock.begin(1), clock.begin(2));
        assert_eq!(clock.counted(4), 4);
        clock.end(5, a);
        clock.end(6, b);
        clock.end(8, c);
        assert_eq!(clock.counted(20), 8);
    }

    #[test]
    fn requests_that_overlap_partly_count_the_time_any_was_under_way() {
        let mut clock = Clock::new();
        let (a, b) = (clock.begin(0), clock.begin(2));
        clock.end(4, a);
        clock.end(6, b);
        // Nothing under way from 6 to 10.
        let c = clock.begin(10);
        clock.end(12, c);
        assert_eq!(clock.counted(30), 8);
    }

    /// The count ends with the write-off, as the line says the run goes on
    /// without the host: an attempt still under way runs on uncounted, and
    /// a request refused unsent never begins.
    #[test]
    fn a_write_off_ends_the_count_while_attempts_run_on() {
        let mut clock = Clock::new();
        let (a, b) = (clock.begin(0), clock.begin(3));
        clock.write_off(10);
        assert_eq!(clock.counted(11), 10);
        clock.end(10, a);
        clock.end(13, b);
        assert_eq!(clock.counted(20), 10);
    }

    /// A client that has not written the host off sends it its next
    /// attempt after another one did: that wait counts again.
    #[test]
    fn an_attempt_sent_after_a_write_off_counts_again() {
        let mut clock = Clock::new();
        let a = clock.begin(0);
        let b = clock.begin(1);
        clock.write_off(10);
        clock.end(10, a);
        let b = clock.retry(11, b);
        clock.write_off(21);
        clock.end(21, b);
        assert_eq!(clock.counted(30), 20);
    }

    /// Each pass asks the host again and counts its own wait; an attempt of
    /// the first pass that ends during the second neither ends its count
    /// nor holds it open.
    #[test]
    fn two_passes_count_each_wait_once() {
        let mut clock = Clock::new();
        let a = clock.begin(0);
        let straggler = clock.begin(4);
        clock.write_off(10);
        clock.end(10, a);
        let c = clock.begin(20);
        clock.end(22, straggler);
        assert_eq!(clock.counted(23), 13);
        let second = clock.begin(25);
        clock.write_off(30);
        clock.end(30, c);
        assert_eq!(clock.counted(40), 20);
        // A third pass that ends without a write-off, while an attempt of
        // the second is still under way, stops counting when it ends.
        let e = clock.begin(60);
        clock.end(62, e);
        assert_eq!(clock.counted(70), 22);
        clock.end(75, second);
        assert_eq!(clock.counted(80), 22);
    }

    /// Whatever the requests, the count never exceeds the time from the
    /// first one to the last end, the wall time they spanned.
    #[test]
    fn the_count_never_exceeds_the_wall_time() {
        let mut seed = 0x2545_f491_u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..200 {
            let mut clock = Clock::new();
            let mut now = next(5);
            let first = now;
            let mut open: Vec<u64> = Vec::new();
            for _ in 0..40 {
                now += next(4);
                match next(5) {
                    0 | 1 => open.push(clock.begin(now)),
                    2 if !open.is_empty() => {
                        let of = open.swap_remove(0);
                        clock.end(now, of);
                    }
                    3 if !open.is_empty() => open[0] = clock.retry(now, open[0]),
                    _ => clock.write_off(now),
                }
            }
            for of in open.drain(..) {
                now += next(4);
                clock.end(now, of);
            }
            assert!(clock.counted(now + 100) <= now - first);
        }
    }

    fn asked(
        mirror: Option<Option<&str>>,
        id: Option<&str>,
        mirrored: Option<&str>,
    ) -> super::Asked {
        let repository = match (mirror.flatten(), id) {
            (Some(mirror), _) => mirror.to_string(),
            (None, Some(id)) if mirror.is_none() => id.to_string(),
            _ => format!("https://h.example/{}/", id.unwrap_or("p")),
        };
        super::Asked {
            mirror: mirror.map(|mirror| mirror.map(str::to_string)),
            id: id.map(str::to_string),
            mirrored: mirrored.map(str::to_string),
            repository,
        }
    }

    /// Two repositories on one host the run wrote off share its wait: each
    /// one's warning gets it and names the other, and an answer there in
    /// the run takes it back. A request refused unsent adds no time.
    #[test]
    fn repositories_on_one_host_share_its_wait_until_it_answers() {
        let heard = super::Heard::default();
        let origin = "https://10.255.255.1";
        let (a, b) = (
            asked(None, Some("dead-a"), None),
            asked(None, Some("dead-b"), None),
        );
        let begun = Instant::now();
        let first = heard.sent(origin, Some(&a));
        first.attempt();
        let second = heard.sent(origin, Some(&b));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!heard.wrote_off(origin, 4, true));
        let written_off = begun.elapsed();
        std::thread::sleep(Duration::from_millis(50));
        drop((first, second));
        let of = |repository| heard.written_off_at(origin, repository, Instant::now());
        let (dead_a, dead_b) = (of("dead-a").unwrap(), of("dead-b").unwrap());
        assert_eq!(dead_a.waited, dead_b.waited);
        // From the attempt to the write-off, not to the end of the request.
        assert!(
            dead_a.waited >= Duration::from_millis(50) && dead_a.waited <= written_off,
            "{:?} {written_off:?}",
            dead_a.waited
        );
        assert_eq!(
            (dead_a.shared.as_deref(), dead_b.shared.as_deref()),
            (Some("`dead-b`"), Some("`dead-a`"))
        );
        assert_eq!(dead_a.host, origin);
        assert!(of("other").is_none());
        assert_eq!(
            heard.unanswered(origin).name,
            "repositories `dead-a` and `dead-b` at https://10.255.255.1"
        );
        heard.answered(origin);
        assert!(of("dead-a").is_none());
    }

    #[test]
    fn a_host_is_named_by_the_ids_asked_of_it_and_its_origin() {
        let name = |asked: &[super::Asked]| super::host_name("https://h.example", asked);
        assert_eq!(name(&[]), "https://h.example");
        assert_eq!(
            name(&[asked(None, Some("a"), None)]),
            "repository `a` at https://h.example"
        );
        let many: Vec<super::Asked> = (["a", "b", "c", "d", "e"].iter())
            .map(|id| asked(None, Some(id), None))
            .collect();
        assert_eq!(
            name(&many),
            "repositories `a`, `b`, `c` and 2 more at https://h.example"
        );
        assert_eq!(
            name(&[asked(None, None, None)]),
            "a repository with no id at https://h.example"
        );
        let mut unnamed = asked(None, None, None);
        unnamed.repository = "https://h.example/q/".to_string();
        assert_eq!(
            name(&[asked(None, None, None), unnamed]),
            "repositories 2 with no id at https://h.example"
        );
        assert_eq!(
            name(&[asked(
                Some(Some("inner-mirror")),
                Some("inner"),
                Some("https://repo.inner.example")
            )]),
            "mirror `inner-mirror` at https://h.example of repository `inner` \
             (https://repo.inner.example)"
        );
        assert_eq!(
            name(&[asked(
                Some(None),
                Some("central"),
                Some("https://c.example")
            )]),
            "a mirror with no id at https://h.example of repository `central` (https://c.example)"
        );
        assert_eq!(
            name(&[
                asked(None, None, None),
                asked(
                    Some(Some("corp")),
                    Some("central"),
                    Some("https://c.example")
                ),
                asked(
                    Some(Some("corp")),
                    Some("central"),
                    Some("https://c2.example")
                ),
                asked(
                    Some(Some("corp")),
                    Some("jitpack"),
                    Some("https://j.example")
                ),
            ]),
            "a repository with no id and mirror `corp` of repositories `central` and `jitpack` \
             at https://h.example"
        );
        let unnamed = |url: &str| {
            let mut asked = asked(None, None, None);
            asked.repository = url.to_string();
            asked
        };
        let mut mixed: Vec<super::Asked> = (["a", "b", "c"].iter())
            .map(|id| asked(None, Some(id), None))
            .collect();
        mixed.extend((1..=5).map(|n| unnamed(&format!("https://h.example/{n}/"))));
        assert_eq!(
            name(&mixed),
            "repositories `a`, `b`, `c` and 5 more at https://h.example"
        );
        mixed.truncate(5);
        mixed.remove(2);
        assert_eq!(
            name(&mixed),
            "repositories `a`, `b` and 2 with no id at https://h.example"
        );
        let behind = |mirrored: &str| {
            let mut asked = asked(Some(Some("corp")), None, Some(mirrored));
            asked.repository = "corp".to_string();
            asked
        };
        assert_eq!(
            name(&[behind("https://a.example"), behind("https://b.example")]),
            "mirror `corp` of repositories 2 with no id at https://h.example"
        );
        let mirrors: Vec<super::Asked> = (["m1", "m2", "m3", "m4"].iter())
            .map(|mirror| asked(Some(Some(mirror)), Some("r"), None))
            .collect();
        assert_eq!(
            name(&mirrors),
            "mirror `m1` of repository `r`, mirror `m2` of repository `r`, mirror `m3` of \
             repository `r` and 1 more at https://h.example"
        );
    }

    /// A route names its repository by the ids the route has: a mirror by
    /// its own id or as one with none, never by the id it inherits, and an
    /// id that is a URL as none.
    #[test]
    fn a_route_is_named_by_its_ids_and_hosts_only() {
        use crate::repository::Repository;
        let name = |mirror_id: Option<&str>, mirror_url: &str, repo_id: &str, repo_url: &str| {
            let mut mirror = rv_config::MirrorConfig::new(mirror_id, mirror_url);
            mirror.mirror_of = vec!["*".to_string()];
            let router = crate::routing::Router::new(
                crate::mirror::MirrorSelector::from_mirrors(vec![mirror]),
                crate::auth::AuthStore::default(),
            );
            let repo = Repository::new(Some(repo_id.to_string()), repo_url, true, false);
            let asked = super::Asked::of(&router.route(&repo));
            super::host_name("https://10.255.255.1", [&asked])
        };
        assert_eq!(
            name(
                None,
                "https://10.255.255.1/tok/m2/",
                "central",
                "https://repo1.example/maven2/"
            ),
            "a mirror with no id at https://10.255.255.1 of repository `central` \
             (https://repo1.example)"
        );
        assert_eq!(
            name(
                None,
                "https://10.255.255.1/b/",
                "first",
                "https://10.255.255.1/a/"
            ),
            "a mirror with no id at https://10.255.255.1 of repository `first` \
             (https://10.255.255.1)"
        );
        assert_eq!(
            name(
                Some("https://10.255.255.1/tok/m2/"),
                "https://10.255.255.1/tok/m2/",
                "https://10.255.255.1/tok/r/",
                "https://repo1.example/maven2/"
            ),
            "a mirror with no id at https://10.255.255.1 of a repository with no id \
             (https://repo1.example)"
        );
    }

    /// A guess is sent once, and a connection of its that timed out leaves
    /// the origin to the other requests, which make their own attempts.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_guess_that_timed_out_connecting_leaves_the_origin_to_the_others() {
        let silent = rv_test_support::net::SilentPort::bind();
        let client = rv_http::client_builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let cfg = config(1, Duration::from_secs(5));
        let url = Url::parse(&format!("http://{}/a.pom", silent.addr())).unwrap();
        let tried = AtomicUsize::new(0);
        let send = || {
            tried.fetch_add(1, Ordering::SeqCst);
            let request = client.get(url.clone()).send();
            async {
                request
                    .await
                    .map(drop)
                    .map_err(|err| super::request_error(err, &url))
            }
        };
        let guess = super::guessing(true, execute_retry(&cfg, &url, send)).await;
        assert!(guess.unwrap_err().timed_out_connecting());
        assert_eq!(tried.load(Ordering::SeqCst), 1);
        execute_retry(&cfg, &url, send).await.unwrap_err();
        assert_eq!(tried.load(Ordering::SeqCst), 3);
    }

    /// A connection that timed out on every attempt passes the search on,
    /// and no request is sent to that origin again until one under way
    /// there connects.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_origin_whose_connections_time_out_is_not_asked_again() {
        let silent = rv_test_support::net::SilentPort::bind();
        let client = rv_http::client_builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let cfg = config(1, Duration::from_secs(5));
        let url = Url::parse(&format!("http://{}/a.pom", silent.addr())).unwrap();
        let tried = AtomicUsize::new(0);
        let send = || {
            tried.fetch_add(1, Ordering::SeqCst);
            let request = client.get(url.clone()).send();
            async {
                request
                    .await
                    .map(drop)
                    .map_err(|err| super::request_error(err, &url))
            }
        };
        let err = execute_retry(&cfg, &url, send).await.unwrap_err();
        assert!(
            err.timed_out_connecting() && err.moves_to_next_repository(),
            "{err:?}"
        );
        assert!(!err.holds_search(), "{err:?}");
        assert_eq!(tried.load(Ordering::SeqCst), 2);
        let unsent = execute_retry(&cfg, &url, send).await.unwrap_err();
        assert_eq!(tried.load(Ordering::SeqCst), 2);
        assert!(
            unsent.timed_out_connecting() && unsent.moves_to_next_repository(),
            "{unsent:?}"
        );
        assert!(!unsent.to_string().contains("a.pom"), "{unsent}");
        // A request already under way that connects takes the origin back.
        let origin = url.origin().ascii_serialization();
        super::connect_outcome(Ok(()), &origin, &std::sync::Mutex::default(), &cfg).unwrap();
        execute_retry(&cfg, &url, send).await.unwrap_err();
        assert_eq!(tried.load(Ordering::SeqCst), 4);
        super::lock(&cfg.unconnected).down.clear();

        // After a server answered, a connection that times out holds the
        // search, and the origin is not marked.
        let answered = AtomicUsize::new(0);
        let err = execute_retry(&cfg, &url, || {
            let first = answered.fetch_add(1, Ordering::SeqCst) == 0;
            let request = client.get(url.clone()).send();
            let url = &url;
            async move {
                if first {
                    return Err(RetryError::transient(RepoError::HttpStatus {
                        status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                        url: "http://repo.example/a.pom".into(),
                        redirected_to: None,
                        retry_after: None,
                    }));
                }
                request
                    .await
                    .map(drop)
                    .map_err(|err| super::request_error(err, url))
            }
        })
        .await
        .unwrap_err();
        assert!(
            err.holds_search() && err.to_string().contains("503"),
            "{err}"
        );
        execute_retry(&cfg, &url, send).await.unwrap_err();
        assert_eq!(tried.load(Ordering::SeqCst), 6);
    }

    /// A request whose retry another request's refusal ends reports that
    /// refusal, not the attempts it never made.
    #[tokio::test(start_paused = true)]
    async fn a_refused_retry_reports_the_refusal() {
        use reqwest::StatusCode;

        let cfg = config(3, Duration::from_secs(30));
        let url = Url::parse("https://repo.example/a.pom").unwrap();
        let tried = AtomicUsize::new(0);
        let first = execute_retry(&cfg, &url, || {
            tried.fetch_add(1, Ordering::SeqCst);
            async {
                Err::<(), _>(RetryError::transient(RepoError::Transfer(
                    std::io::ErrorKind::ConnectionReset.into(),
                )))
            }
        });
        let busy = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            execute_retry(&cfg, &url, || async {
                Err::<(), _>(RetryError::Busy {
                    error: RepoError::Transfer(std::io::ErrorKind::Other.into()),
                    status: StatusCode::TOO_MANY_REQUESTS,
                    retry_after: Some(Duration::from_secs(600)),
                })
            })
            .await
        };
        let (first, _) = tokio::join!(first, busy);
        assert_eq!(tried.load(Ordering::SeqCst), 1);
        assert!(
            matches!(&first, Err(RepoError::HttpStatus { status, retry_after: Some(wait), .. })
                if status.as_u16() == 429 && *wait == Duration::from_secs(600)),
            "{first:?}"
        );
    }

    /// A refusal still in force answers before an origin found down, as
    /// does an answer an earlier attempt got, and a lookup that fails after
    /// a server answered is made once more, not twice.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_and_a_second_lookup_outrank_an_origin_found_down() {
        use reqwest::StatusCode;

        let cfg = config(3, Duration::from_secs(30));
        let url = Url::parse("https://repo.example/a.pom").unwrap();
        let unreachable = || RepoError::NonGlobalAddress {
            url: "https://repo.example/a.pom".into(),
            addr: std::net::Ipv4Addr::LOCALHOST.into(),
        };
        let tried = AtomicUsize::new(0);
        execute_retry(&cfg, &url, || {
            let attempt = tried.fetch_add(1, Ordering::SeqCst);
            async move {
                match attempt {
                    0 => Err(RetryError::transient(RepoError::Transfer(
                        std::io::ErrorKind::ConnectionReset.into(),
                    ))),
                    1 | 2 => Err(super::Outcome::Unresolved(unreachable())),
                    _ => Ok(()),
                }
            }
        })
        .await
        .unwrap_err();
        assert_eq!(tried.load(Ordering::SeqCst), 3);

        execute_retry(&cfg, &url, || async {
            Err::<(), _>(RetryError::Busy {
                error: RepoError::Transfer(std::io::ErrorKind::Other.into()),
                status: StatusCode::TOO_MANY_REQUESTS,
                retry_after: Some(Duration::from_secs(600)),
            })
        })
        .await
        .unwrap_err();
        let origin = url.origin().ascii_serialization();
        (super::lock(&cfg.unconnected).down).insert(origin, Arc::new(unreachable()));
        let held = execute_retry(&cfg, &url, || async { Ok::<(), RetryError>(()) })
            .await
            .unwrap_err();
        assert!(held.holds_search(), "{held:?}");

        // A request that met a 503 before the origin was found down.
        let cfg = config(3, Duration::from_secs(30));
        let origin = url.origin().ascii_serialization();
        let tried = AtomicUsize::new(0);
        let request = execute_retry(&cfg, &url, || {
            tried.fetch_add(1, Ordering::SeqCst);
            async {
                Err::<(), _>(RetryError::transient(RepoError::HttpStatus {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    url: "https://repo.example/a.pom".into(),
                    redirected_to: None,
                    retry_after: None,
                }))
            }
        });
        let found_down = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            (super::lock(&cfg.unconnected).down).insert(origin.clone(), Arc::new(unreachable()));
        };
        let (answered, ()) = tokio::join!(request, found_down);
        let answered = answered.unwrap_err();
        assert!(
            answered.holds_search() && answered.to_string().contains("503"),
            "{answered}"
        );
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn checksums_parse_and_verify() {
        let sha1 = parse_checksum(
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d  file.jar",
            HashAlgorithm::Sha1,
        )
        .unwrap();
        assert_eq!(sha1.hex(), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
        verify_checksum(b"hello", &sha1, "hello.txt").unwrap();
        let sha256 = parse_checksum(
            "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824  file.jar",
            HashAlgorithm::Sha256,
        )
        .unwrap();
        verify_checksum(b"hello", &sha256, "hello.txt").unwrap();
        let hex = sha256.hex();
        for (text, digest) in [
            (format!("SHA256(hello.txt)= {hex}"), true),
            (format!("\n  \r\n{hex}\nother"), true),
            (format!("{hex}\tfile.jar"), false),
            (format!("name\n{hex}"), false),
            (
                format!("<html><body>Not found {hex} extra</body></html>"),
                false,
            ),
            (format!("= {hex}"), false),
        ] {
            let parsed = parse_checksum(&text, HashAlgorithm::Sha256);
            assert_eq!(parsed.is_some(), digest, "{text:?}");
        }

        // A `:` in the path, as on a Windows `file://` repository, keeps the
        // failure a sidecar one, with the sidecar's algorithm.
        let err = verify_checksum(b"other", &sha1, "/C:/repo/g/a/1/a-1.jar").unwrap_err();
        assert_eq!(
            err.class(),
            crate::ErrorClass::Integrity(IntegritySource::Sidecar)
        );
        let RepoError::ChecksumMismatch {
            expected, actual, ..
        } = err
        else {
            panic!("expected a checksum mismatch");
        };
        assert_eq!(expected, sha1);
        assert_eq!(actual, Digest::of_bytes(HashAlgorithm::Sha1, b"other"));
    }

    #[test]
    fn status_errors_are_redacted_and_classified() {
        use reqwest::StatusCode;
        use reqwest::header::{HeaderMap, HeaderValue};

        let cfg = FetchConfig::default();

        let url = Url::parse("https://alice:hunter2@repo.example/com/foo/1.0/foo.jar").unwrap();
        for status in [401, 403, 404, 407, 418, 503] {
            let status = StatusCode::from_u16(status).unwrap();
            let err =
                classify_response_status_with_headers(status, &url, &url, false, None, None, &cfg)
                    .unwrap_err();
            let rendered = format!("{err:?}");
            assert!(
                !rendered.contains("hunter2") && !rendered.contains("alice"),
                "{status}: {rendered}"
            );
        }
        let proxy_auth = classify_response_status_with_headers(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            &url,
            &url,
            false,
            None,
            None,
            &cfg,
        )
        .unwrap_err()
        .into_error()
        .to_string();
        assert!(
            !proxy_auth.contains("  ") && proxy_auth.contains("wants credentials: username"),
            "{proxy_auth}"
        );

        let mut headers = HeaderMap::new();
        headers.insert("Retry-After", HeaderValue::from_static("42"));
        let err = classify_response_status_with_headers(
            StatusCode::TOO_MANY_REQUESTS,
            &url,
            &url,
            false,
            Some(&headers),
            None,
            &cfg,
        )
        .unwrap_err();
        assert!(
            matches!(err, RetryError::Busy { retry_after: Some(d), .. } if d == Duration::from_secs(42)),
            "{err:?}"
        );

        let url = Url::parse("https://u:pass@repo.example/m2/junit-4.13.2.jar?sig=abc").unwrap();
        let key = ArtifactCoord::new("junit", "junit", "4.13.2", "jar", None);
        let context = super::download_context(Some(&key), &url);
        assert!(
            context.contains("junit:junit:4.13.2:jar from "),
            "{context}"
        );
        for context in [context, super::download_context(None, &url)] {
            assert!(
                context.contains("repo.example/m2/junit-4.13.2.jar"),
                "{context}"
            );
            assert!(!context.contains("sig=abc") && !context.contains("pass"));
        }
    }

    /// Bytes that do not match the lock pin never enter the store and are
    /// not retried, and a blob the store already holds for
    /// another artifact keeps its bytes and index row.
    #[tokio::test]
    async fn mismatched_bytes_store_nothing_and_are_not_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path()).expect("open");
        let payload = b"shared-jar-contents".to_vec();
        let served = store.put_bytes(&payload).await.expect("put");
        let first_key = ArtifactCoord::new("com.example", "first", "1.0.0", "jar", None);
        store.add_artifact(&first_key, &served).await.unwrap();
        let server = StubServer::start(move |_| Response::new(200, payload.clone()));
        let url = Url::parse(&format!("http://{}/a.jar", server.addr())).expect("url");
        let key = ArtifactCoord::new("com.example", "a", "1.0.0", "jar", None);
        let wrong: Sha256 = "1".repeat(64).parse().unwrap();
        let cfg = retrying(2);
        let checks = ArtifactChecks {
            pin: Some(&wrong),
            index: Some(&key),
            ..Default::default()
        };
        let result =
            fetch_artifact_into_store(&client(), &url, None, None, &cfg, None, &store, checks)
                .await;
        let Err(RepoError::ChecksumMismatch {
            subject,
            artifact,
            expected,
            actual,
            check: IntegritySource::LockPin,
            served: None,
        }) = result
        else {
            panic!("expected a lock pin mismatch, got {result:?}");
        };
        assert_eq!(
            &*subject,
            format!(
                "com.example:a:1.0.0:jar from {}",
                rv_config::redact_url(url.as_str())
            )
        );
        assert_eq!(artifact.as_deref(), Some(&key));
        assert_eq!(
            (expected, actual),
            (Digest::Sha256(wrong), Digest::Sha256(served.clone()))
        );
        assert_eq!(server.answered(), 1);
        server.stop();
        assert_eq!(BlobId::from_file(&store.get_path(&served)).unwrap(), served);
        assert_eq!(
            store.lookup_artifact(&first_key).await.unwrap(),
            Some(served)
        );
        assert_eq!(store.lookup_artifact(&key).await.expect("lookup"), None);
    }

    #[derive(Default)]
    struct RecordedProgress(std::sync::Mutex<Vec<String>>, AtomicUsize);

    impl FetchProgress for RecordedProgress {
        fn on_start(&self, url: &str, total: Option<u64>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("start {url} {total:?}"));
        }
        fn on_chunk(&self, bytes: usize) {
            self.1.fetch_add(bytes, Ordering::SeqCst);
        }
        fn on_finish(&self, url: &str, total: Option<usize>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("finish {url} {total:?}"));
        }
    }

    /// Progress names the redacted URL, and every start ends in one finish:
    /// with the size when the bytes are stored, `None` when refused.
    #[tokio::test]
    async fn artifact_downloads_report_chunks_and_one_finish_per_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path()).expect("open");
        let payload = vec![7u8; 100_000];
        let digest = BlobId::from_bytes(&payload);
        let server = StubServer::start(move |_| Response::new(200, payload.clone()));
        let url = format!("http://user:secret@{}/a.jar?token=t0k", server.addr());
        let url = Url::parse(&url).expect("url");
        let shown = rv_config::redact_url(&url);
        let cfg = retrying(0);
        let recorded = Arc::new(RecordedProgress::default());
        let progress: Arc<dyn FetchProgress> = recorded.clone();
        let wrong: Sha256 = "1".repeat(64).parse().unwrap();
        for pin in [&digest, &wrong] {
            let checks = ArtifactChecks {
                pin: Some(pin),
                ..Default::default()
            };
            let progress = Some(&progress);
            let result = fetch_artifact_into_store(
                &client(),
                &url,
                None,
                None,
                &cfg,
                progress,
                &store,
                checks,
            )
            .await;
            assert_eq!(result.is_ok(), pin == &digest, "{result:?}");
        }
        server.stop();
        assert!(!shown.contains("secret") && !shown.contains("t0k"));
        let start = format!("start {shown} Some(100000)");
        let events = [start.clone(), format!("finish {shown} Some(100000)"), start];
        let events = [&events[..], &[format!("finish {shown} None")]].concat();
        assert_eq!(*recorded.0.lock().unwrap(), events);
        assert_eq!(recorded.1.load(Ordering::SeqCst), 200_000);
    }

    #[tokio::test]
    async fn fetch_text_caps_sidecars() {
        let cfg = retrying(0);
        let cap = MAX_CHECKSUM_SIZE as usize;
        let declared = StubServer::start(move |_| Response::new(200, vec![b'a'; cap + 1]));
        let (streamed, _) =
            spawn_chunked_server(move |_| (1, cap * 2, Duration::ZERO), false).await;
        let declared_url =
            Url::parse(&format!("http://{}/foo.jar.sha256", declared.addr())).unwrap();
        for url in [declared_url, streamed] {
            match fetch_text(&client(), &url, None, None, &cfg).await {
                Err(err @ RepoError::TooLarge { limit, .. }) => {
                    assert_eq!(limit, MAX_CHECKSUM_SIZE);
                    assert!(err.to_string().starts_with("checksum sidecar at "), "{err}");
                }
                other => panic!("expected TooLarge, got {other:?}"),
            }
        }
        declared.stop();

        let server = StubServer::start(|_| {
            Response::new(200, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d  foo.jar\n")
        });
        let url = Url::parse(&format!("http://{}/foo.jar.sha1", server.addr())).unwrap();
        let text = fetch_text(&client(), &url, None, None, &cfg).await.unwrap();
        server.stop();
        assert_eq!(text, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d  foo.jar");

        // A missing sidecar's 404 body is drained, so its connection is reused.
        let server = StubServer::start(|_| Response::new(404, "<html>no such key</html>"));
        let client = client();
        for name in ["a", "b", "c"] {
            let url = Url::parse(&format!("http://{}/{name}.jar.sha256", server.addr())).unwrap();
            let result = fetch_text(&client, &url, None, None, &cfg).await;
            assert!(matches!(result, Err(RepoError::NotFound(_))), "{result:?}");
        }
        assert_eq!(server.connections(), 1);
    }

    /// raeva asks for no range, so a 206 with part of a file, or any other
    /// 2xx but 200, is no file: an artifact, a POM or listing and a sidecar
    /// fail on it once, naming the status, and nothing is stored.
    #[tokio::test]
    async fn only_a_200_is_a_whole_file() {
        let whole = b"PK\x03\x04whole-war-bytes".repeat(64);
        for status in [201, 202, 203, 204, 205, 206] {
            let part = whole[..128].to_vec();
            let server = StubServer::start(move |_| {
                Response::new(status, part.clone())
                    .header("Content-Range", "bytes 0-127/1216".to_string())
            });
            let dir = tempfile::tempdir().expect("tempdir");
            let store = Store::open(dir.path()).expect("open");
            let cfg = retrying(2);
            let refused = |result: crate::error::Result<()>| match result {
                Err(RepoError::HttpStatus { status: got, .. }) => assert_eq!(got.as_u16(), status),
                other => panic!("{status}: expected its status refused, got {other:?}"),
            };
            let url = |name: &str| Url::parse(&format!("http://{}/{name}", server.addr())).unwrap();
            let key = ArtifactCoord::new("org.ex", "web", "1.0", "war", None);
            let (war, pom, sha1) = (
                url("web-1.0.war"),
                url("web-1.0.pom"),
                url("web-1.0.war.sha1"),
            );
            refused(
                fetch_into(&war, None, &cfg, &store, Some(&key), None)
                    .await
                    .map(drop),
            );
            refused(
                super::fetch_bytes(&client(), &pom, None, None, &cfg, None)
                    .await
                    .map(drop),
            );
            refused(
                fetch_text(&client(), &sha1, None, None, &cfg)
                    .await
                    .map(drop),
            );
            assert_eq!(server.answered(), 3, "{status} is not retried");
            assert_eq!(store.lookup_artifact(&key).await.unwrap(), None);
        }
        let server = StubServer::start(move |_| Response::new(200, whole.clone()));
        let url = Url::parse(&format!("http://{}/web-1.0.pom", server.addr())).unwrap();
        let bytes = super::fetch_bytes(&client(), &url, None, None, &retrying(0), None).await;
        assert_eq!(bytes.unwrap().len(), 1216);
    }

    /// Fails the first `fails` lookups, as a resolver that cannot answer
    /// does, then resolves every name to `addr`.
    struct FlakyResolver {
        addr: std::net::SocketAddr,
        fails: usize,
        lookups: AtomicUsize,
    }

    impl reqwest::dns::Resolve for FlakyResolver {
        fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let fail = self.lookups.fetch_add(1, Ordering::SeqCst) < self.fails;
            let addr = self.addr;
            Box::pin(async move {
                if fail {
                    return Err(
                        std::io::Error::other("temporary failure in name resolution").into(),
                    );
                }
                Ok(Box::new(std::iter::once(addr)) as reqwest::dns::Addrs)
            })
        }
    }

    /// A host name that fails to resolve once is looked up again; one that
    /// fails twice fails the request as an unreachable host, which the
    /// search moves on from.
    #[tokio::test]
    async fn a_failed_lookup_is_tried_once_more() {
        let server = StubServer::start(|_| Response::new(200, "abc"));
        let cfg = retrying(3);
        for fails in [1, 2] {
            let resolver = Arc::new(FlakyResolver {
                addr: server.addr(),
                fails,
                lookups: AtomicUsize::new(0),
            });
            let client = Routed::same_origin(
                rv_http::client_builder()
                    .no_proxy()
                    .dns_resolver(Arc::clone(&resolver))
                    .build()
                    .unwrap(),
            );
            let url = format!("http://repo.example:{}/a.sha1", server.addr().port());
            let result = fetch_text(&client, &Url::parse(&url).unwrap(), None, None, &cfg).await;
            assert_eq!(resolver.lookups.load(Ordering::SeqCst), 2);
            if fails == 1 {
                assert_eq!(result.unwrap(), "abc");
                continue;
            }
            let err = result.unwrap_err();
            assert!(matches!(err, RepoError::Http(_)), "{err:?}");
            assert!(err.is_unreachable() && !err.is_transient(), "{err:?}");
            assert!(err.moves_to_next_repository(), "{err:?}");
        }
        assert_eq!(server.answered(), 1);
    }

    type Heads = Arc<std::sync::Mutex<Vec<String>>>;

    /// Serve one chunked 200 response per connection: `plan(attempt)` gives
    /// the chunk count, chunk length and gap; `hang` leaves the response
    /// open. Records each request head.
    async fn spawn_chunked_server(
        plan: impl Fn(usize) -> (usize, usize, Duration) + Send + Sync + 'static,
        hang: bool,
    ) -> (Url, Heads) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Heads::default();
        let (server_heads, plan) = (heads.clone(), Arc::new(plan));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (heads, plan) = (server_heads.clone(), plan.clone());
                tokio::spawn(async move {
                    let Some(head) = rv_test_support::http::read_request_head(&mut sock).await
                    else {
                        return;
                    };
                    let (chunks, chunk_len, gap) = {
                        let mut heads = heads.lock().unwrap();
                        heads.push(String::from_utf8_lossy(&head).to_ascii_lowercase());
                        plan(heads.len() - 1)
                    };
                    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for _ in 0..chunks {
                        let mut frame = format!("{chunk_len:x}\r\n").into_bytes();
                        frame.extend(std::iter::repeat_n(b'x', chunk_len));
                        frame.extend_from_slice(b"\r\n");
                        if sock.write_all(&frame).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(gap).await;
                    }
                    if hang {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    } else {
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    }
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}/org/ex/big/1.0/big-1.0.jar")).unwrap();
        (url, heads)
    }

    #[tokio::test(start_paused = true)]
    async fn body_timeout_covers_stalled_writes_but_ends_at_eof() {
        use super::{ArtifactIdleDeadline, BodyFault, Mutex, PutError, lock};
        let timeout = Duration::from_secs(1);
        let deadline = || ArtifactIdleDeadline {
            activity: Arc::new(Mutex::new(Some(tokio::time::Instant::now()))),
            timeout,
            context: String::new(),
        };
        let stalled = deadline().run::<()>(std::future::pending()).await;
        assert!(matches!(
            stalled,
            Err(PutError::Stream(BodyFault::Transfer(err))) if err.kind() == std::io::ErrorKind::TimedOut
        ));
        let idle = deadline();
        let activity = idle.activity.clone();
        idle.run(async {
            *lock(&activity) = None;
            tokio::time::sleep(timeout * 2).await;
            Ok(())
        })
        .await
        .expect("a finished transfer can still be waiting on the store");
    }

    #[tokio::test]
    async fn low_speed_retries_on_a_new_connection() {
        for fast_retry in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path()).unwrap();
            let trickle = (100, 100, Duration::from_millis(50));
            let plan = move |n| {
                if n > 0 && fast_retry {
                    (1, 10000, Duration::ZERO)
                } else {
                    trickle
                }
            };
            let (url, heads) = spawn_chunked_server(plan, false).await;
            let cfg = FetchConfig {
                low_speed_limit: 10000,
                low_speed_time: Duration::from_millis(300),
                ..retrying(1)
            };
            let key = big_key();
            let fetch = fetch_into(&url, None, &cfg, &store, Some(&key), None);
            let result = tokio::time::timeout(Duration::from_secs(30), fetch)
                .await
                .unwrap();
            if fast_retry {
                let blob = result.expect("fast second connection succeeds");
                assert_eq!(std::fs::read(store.get_path(&blob)).unwrap(), [b'x'; 10000]);
                assert_eq!(store.lookup_artifact(&key).await.unwrap(), Some(blob));
            } else {
                let message = result.unwrap_err().to_string();
                for expected in [
                    "artifact download too slow",
                    "0.300s",
                    "RAEVA_LOW_SPEED_LIMIT",
                    "RAEVA_LOW_SPEED_TIME",
                    url.as_str(),
                ] {
                    assert!(message.contains(expected), "{message}");
                }
            }
            let heads = heads.lock().unwrap().clone();
            assert_eq!(heads.len(), 2);
            assert!(heads[1].contains("connection: close\r\n"), "{}", heads[1]);
            assert_eq!(
                std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
                0
            );
        }
    }

    #[tokio::test]
    async fn artifact_idle_timeout_applies_between_chunks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path()).expect("open");
        let (url, _) =
            spawn_chunked_server(move |_| (10, 1024, Duration::from_millis(250)), false).await;
        let cfg = config(0, Duration::from_millis(800));
        let started = std::time::Instant::now();
        let blob = fetch_into(&url, None, &cfg, &store, Some(&big_key()), None)
            .await
            .expect("slow but steady download must succeed");
        assert!(started.elapsed() > cfg.timeout);
        assert_eq!(
            std::fs::metadata(store.get_path(&blob)).unwrap().len(),
            10 * 1024
        );

        for (indexed, chunks) in [(false, 0), (true, 1)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = Store::open(dir.path()).expect("store");
            let (url, hits) =
                spawn_chunked_server(move |_| (chunks, 16, Duration::ZERO), true).await;
            let cfg = config(2, Duration::from_millis(100));
            let key = big_key();
            let message = tokio::time::timeout(
                Duration::from_secs(10),
                fetch_into(&url, None, &cfg, &store, indexed.then_some(&key), None),
            )
            .await
            .expect("stalled downloads must not hang")
            .expect_err("all attempts stall")
            .to_string();
            assert!(message.contains("timed out: no data received"), "{message}");
            assert!(message.contains(url.as_str()), "{message}");
            if indexed {
                assert!(message.contains("org.ex:big"), "{message}");
            }
            assert_eq!(hits.lock().unwrap().len(), 1 + cfg.retries);
            assert_eq!(store.lookup_artifact(&key).await.unwrap(), None);
            assert_eq!(
                std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
                0
            );
        }
    }

    /// A POM, a listing or a sidecar is bounded as an artifact is: by the
    /// wait between chunks, not by the whole body. A sidecar that stalls
    /// counts as unanswered, as one that sends no headers does.
    #[tokio::test]
    async fn bounded_idle_timeout_applies_between_chunks() {
        let (url, _) =
            spawn_chunked_server(move |_| (10, 1024, Duration::from_millis(250)), false).await;
        let cfg = config(0, Duration::from_millis(800));
        let started = std::time::Instant::now();
        let bytes = super::fetch_bytes(&client(), &url, None, None, &cfg, None)
            .await
            .expect("slow but steady body must succeed");
        assert!(started.elapsed() > cfg.timeout);
        assert_eq!(bytes.len(), 10 * 1024);

        let (url, hits) = spawn_chunked_server(move |_| (1, 16, Duration::ZERO), true).await;
        let cfg = config(2, Duration::from_millis(100));
        for sidecar in [false, true] {
            let fetched = async {
                match sidecar {
                    true => fetch_text(&client(), &url, None, None, &cfg)
                        .await
                        .map(drop),
                    false => (super::fetch_bytes(&client(), &url, None, None, &cfg, None).await)
                        .map(drop),
                }
            };
            let error = tokio::time::timeout(Duration::from_secs(10), fetched)
                .await
                .expect("a stalled body must not hang")
                .expect_err("every attempt stalls");
            let message = error.to_string();
            assert!(message.contains("timed out: no data received"), "{message}");
            assert!(message.contains(url.as_str()), "{message}");
            assert!(super::sidecar_unanswered(&error), "{error:?}");
        }
        assert_eq!(hits.lock().unwrap().len(), 2 * (1 + cfg.retries));
    }

    #[tokio::test]
    async fn artifact_size_cap_is_enforced_and_not_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("store")).expect("open");
        let (url, hits) =
            spawn_chunked_server(move |_| (8, 1024, Duration::from_millis(1)), false).await;
        let small = FetchConfig {
            max_artifact_size: 2048,
            ..retrying(2)
        };
        let msg = fetch_into(&url, None, &small, &store, None, None)
            .await
            .expect_err("over-cap body must fail")
            .to_string();
        assert!(msg.contains("size limit of 2048"), "{msg}");
        assert!(msg.contains("RAEVA_MAX_ARTIFACT_SIZE"), "{msg}");
        assert_eq!(hits.lock().unwrap().len(), 1);

        let file = dir.path().join("big.jar");
        std::fs::write(&file, vec![7u8; 4096]).expect("write");
        let url = Url::from_file_path(&file).expect("file url");
        let root = Url::from_directory_path(dir.path()).unwrap();
        let err = fetch_into(&url, Some(&root), &small, &store, None, None)
            .await
            .expect_err("over-cap file must fail");
        assert!(err.to_string().contains("size limit of 2048"), "{err}");
        let ok = FetchConfig {
            max_artifact_size: 4096,
            ..small
        };
        fetch_into(&url, Some(&root), &ok, &store, None, None)
            .await
            .expect("file within cap is stored");
    }

    #[cfg(windows)]
    #[test]
    fn checked_repository_entry_rejects_a_replaced_final_symlink() {
        use super::open_checked_repository_entry;
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry");
        let target = dir.path().join("target");
        std::fs::write(&entry, b"original").unwrap();
        std::fs::write(&target, b"replacement").unwrap();
        assert!(open_checked_repository_entry(&entry).is_ok());
        std::fs::remove_file(&entry).unwrap();
        if let Err(err) = symlink_file(&target, &entry) {
            // ERROR_PRIVILEGE_NOT_HELD: symlinks need Developer Mode or admin.
            if err.kind() == std::io::ErrorKind::PermissionDenied
                || err.raw_os_error() == Some(1314)
            {
                return;
            }
            panic!("create symlink: {err}");
        }
        assert!(open_checked_repository_entry(&entry).is_err());
    }

    /// Directory and final-component links fail through every local read
    /// entry point, before bytes can enter the content store.
    #[cfg(unix)]
    #[tokio::test]
    async fn local_reads_confine_directory_and_final_symlinks() {
        use std::os::unix::fs::symlink;

        for directory_link in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("repo");
            let outside = tmp.path().join("repo-outside");
            std::fs::create_dir(&root).unwrap();
            std::fs::create_dir(&outside).unwrap();
            let secret = b"outside repository bytes";
            std::fs::write(outside.join("a.jar"), secret).unwrap();
            if directory_link {
                symlink(&outside, root.join("g")).unwrap();
            } else {
                std::fs::create_dir(root.join("g")).unwrap();
                symlink(outside.join("a.jar"), root.join("g/a.jar")).unwrap();
            }
            let root_url = Url::from_directory_path(&root).unwrap();
            let url = root_url.join("g/a.jar").unwrap();
            let config = FetchConfig::default();
            let store = Store::open(&tmp.path().join("store")).unwrap();
            let key = ArtifactCoord::new("g", "a", "1", "jar", None);
            let root = Some(&root_url);
            assert!(
                super::fetch_bytes(&client(), &url, root, None, &config, None)
                    .await
                    .is_err()
            );
            assert!(
                fetch_text(&client(), &url, root, None, &config)
                    .await
                    .is_err()
            );
            for key in [None, Some(&key)] {
                assert!(
                    fetch_into(&url, root, &config, &store, key, None)
                        .await
                        .is_err()
                );
            }
            assert!(!store.exists_async(&BlobId::from_bytes(secret)).await);
        }
    }

    /// A link that stays inside the repository is followed, as Maven
    /// follows it, however it gets there. One that leads out, or
    /// round a loop, is refused as a repository failure, and one inside
    /// that names nothing is a missing file.
    #[cfg(unix)]
    #[tokio::test]
    async fn local_reads_follow_links_that_stay_inside() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        for dir in ["g/a/1", "g/real", "g/dir", "g/nested/deeper"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(root.join("g/real/real.jar"), b"inside").unwrap();
        std::fs::write(root.join("g/dir/d.jar"), b"inside").unwrap();
        std::fs::write(root.join("g/nested/file.jar"), b"nested").unwrap();
        std::fs::write(root.join("g/file.jar"), b"shallow").unwrap();
        // rustix has no mknodat on macOS.
        let made = std::process::Command::new("mkfifo")
            .arg(root.join("g/fifo"))
            .status()
            .unwrap();
        assert!(made.success());
        let _socket = std::os::unix::net::UnixListener::bind(root.join("g/socket")).unwrap();
        std::fs::write(outside.join("a.jar"), b"outside").unwrap();
        let canonical = root.canonicalize().unwrap();
        let links: [(&str, std::path::PathBuf); 17] = [
            ("g/a/1/relative.jar", "../../real/real.jar".into()),
            // `..` goes up from where a link led, as the kernel takes it.
            ("g/alias", "nested/deeper".into()),
            ("g/through.jar", "alias/../file.jar".into()),
            ("g/missing.jar", "none/../file.jar".into()),
            ("g/a/1/to-dir.jar", "../../dir".into()),
            ("g/a/1/to-fifo.jar", "../../fifo".into()),
            ("g/a/1/absolute.jar", canonical.join("g/real/real.jar")),
            ("g/a/1/round.jar", "../../../../repo/g/real/real.jar".into()),
            ("g/a/1/chain.jar", "relative.jar".into()),
            ("g/linked-dir", "dir".into()),
            ("g/a/1/out.jar", "../../../../outside/a.jar".into()),
            ("g/a/1/out-absolute.jar", outside.join("a.jar")),
            ("g/out-dir", "../../outside".into()),
            ("g/a/1/loop.jar", "loop.jar".into()),
            ("g/a/1/dangling.jar", "../../real/none.jar".into()),
            ("g/a/1/to-root.jar", canonical.clone()),
            ("g/a/1/to-socket.jar", "../../socket".into()),
        ];
        for (link, target) in links {
            symlink(target, root.join(link)).unwrap();
        }
        let root_url = Url::from_directory_path(&root).unwrap();
        let read = |path: &str| {
            let url = root_url.join(path).unwrap();
            let root_url = root_url.clone();
            async move { super::read_local_bytes(&url, Some(&root_url), 100, None).await }
        };
        for path in [
            "g/a/1/relative.jar",
            "g/a/1/absolute.jar",
            "g/a/1/round.jar",
            "g/a/1/chain.jar",
            "g/linked-dir/d.jar",
        ] {
            assert_eq!(&read(path).await.expect(path)[..], b"inside", "{path}");
        }
        assert_eq!(&read("g/through.jar").await.unwrap()[..], b"nested");
        let missing = read("g/missing.jar").await;
        assert!(
            matches!(missing, Err(RepoError::NotFound(_))),
            "{missing:?}"
        );
        for path in [
            "g/a/1/out.jar",
            "g/a/1/out-absolute.jar",
            "g/out-dir/a.jar",
            "g/a/1/loop.jar",
            "g/a/1/to-dir.jar",
            "g/a/1/to-fifo.jar",
            "g/fifo",
            "g/a/1/to-root.jar",
            "g/a/1/to-socket.jar",
            "g/socket",
        ] {
            let read = read(path).await;
            assert!(
                matches!(read, Err(RepoError::InvalidCoord(_))),
                "{path}: {read:?}"
            );
        }
        let read = read("g/a/1/dangling.jar").await;
        assert!(matches!(read, Err(RepoError::NotFound(_))), "{read:?}");

        // An absolute target may spell the root as its configuration does.
        let alias = tmp.path().join("alias");
        symlink(&root, &alias).unwrap();
        symlink(alias.join("g/real/real.jar"), root.join("g/a/1/alias.jar")).unwrap();
        let alias_url = Url::from_directory_path(&alias).unwrap();
        let url = alias_url.join("g/a/1/alias.jar").unwrap();
        let bytes = super::read_local_bytes(&url, Some(&alias_url), 100, None).await;
        assert_eq!(&bytes.unwrap()[..], b"inside");
        symlink(&alias, root.join("g/a/1/alias-root.jar")).unwrap();
        let url = alias_url.join("g/a/1/alias-root.jar").unwrap();
        let read = super::read_local_bytes(&url, Some(&alias_url), 100, None).await;
        assert!(matches!(read, Err(RepoError::InvalidCoord(_))), "{read:?}");
    }

    #[tokio::test]
    async fn local_reads_require_a_containing_repository_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.jar"), b"inside").unwrap();
        let outside = tmp.path().join("secret");
        std::fs::write(&outside, b"secret").unwrap();
        let root_url = Url::from_directory_path(&root).unwrap();
        let url = Url::from_file_path(&outside).unwrap();
        for root in [None, Some(&root_url)] {
            assert!(matches!(
                super::open_local_file(&url, root).await,
                Err(RepoError::InvalidCoord(_))
            ));
        }

        // The repository root itself may be a symlink.
        #[cfg(unix)]
        {
            let link = tmp.path().join("root-link");
            std::os::unix::fs::symlink(&root, &link).unwrap();
            let root_url = Url::from_directory_path(&link).unwrap();
            let url = root_url.join("a.jar").unwrap();
            let bytes = super::read_local_bytes(&url, Some(&root_url), 100, None)
                .await
                .unwrap();
            assert_eq!(&bytes[..], b"inside");
        }
    }
}
