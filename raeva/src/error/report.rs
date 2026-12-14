use rv_config::redact_url;
use rv_maven_model::PomError;
use rv_maven_types::{bounded, is_snapshot_version};
use rv_repo::{CredentialFile, RepoError, SentCredential};
use rv_resolver::{CredentialTarget, DroppedRepo, RepoSearchStatus, RepoStatus, ResolveError};
use rv_store::metadata_cache::CacheError;
use rv_store::{DbFailure, StoreError};
use std::fmt::Write;

use super::{ErrorClass, HintEnv, Refetch};

/// How many failures an error lists one per line, after the cause; a dead
/// repository fails every file, and "... and N more" stands for the rest.
pub(crate) const LISTED_FAILURES: usize = 10;

/// Append `heading` and up to [`LISTED_FAILURES`] of `lines`, indented.
pub(crate) fn list_failures(out: &mut String, heading: &str, lines: &[String]) {
    let _ = writeln!(out, "\n  {heading}:");
    for line in lines.iter().take(LISTED_FAILURES) {
        let _ = writeln!(out, "    {line}");
    }
    if let Some(more) = lines.len().checked_sub(LISTED_FAILURES)
        && more > 0
    {
        let _ = writeln!(out, "    ... and {more} more");
    }
}

/// The files of `rerouted` as one count: "N pinned files", and the pronoun
/// for them.
pub(crate) fn rerouted_count(rerouted: &[rv_repo::Rerouted]) -> (String, &'static str) {
    match rerouted.iter().map(|group| group.files.len()).sum() {
        1 => ("1 pinned file".to_string(), "it"),
        count => (format!("{count} pinned files"), "them"),
    }
}

/// The routes of `rerouted` as a message names them, each once: those
/// that fetched the files, then those these settings reach them through.
/// A side of several routes gives each one's share of the files; one
/// route of one side stands for them all.
pub(crate) fn rerouted_routes(rerouted: &[rv_repo::Rerouted]) -> (String, String) {
    let side = |of: fn(&rv_repo::Rerouted) -> &rv_store::ServedRoute| {
        let mut shares: Vec<(String, usize)> = Vec::new();
        for group in rerouted {
            let name = route(of(group));
            match shares.iter_mut().find(|(named, _)| *named == name) {
                Some((_, files)) => *files += group.files.len(),
                None => shares.push((name, group.files.len())),
            }
        }
        let named: Vec<String> = match shares.as_slice() {
            [(name, _)] => vec![name.clone()],
            _ => (shares.iter())
                .map(|(name, files)| match files {
                    1 => format!("{name} (1 file)"),
                    files => format!("{name} ({files} files)"),
                })
                .collect(),
        };
        match named.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
            None => String::new(),
        }
    };
    (side(|group| &group.stored), side(|group| &group.current))
}

/// What the store holds of the files `rerouted` names, as one count, as
/// fetched through routes of their repositories that these settings reach
/// through others, and what to do as `refetch` says why the check did not
/// fetch them again: run once with network access where it could not
/// reach the current routes' hosts, without --offline, or later where the
/// hosts answered with a status the fetch retries.
pub(crate) fn rerouted_files(rerouted: &[rv_repo::Rerouted], refetch: &Refetch) -> String {
    let (files, them) = rerouted_count(rerouted);
    let held = match them {
        "it" => "is in the store but was",
        _ => "are in the store but were",
    };
    let (stored, current) = rerouted_routes(rerouted);
    let mut out = format!(
        "{files} {held} fetched as {stored}; these settings reach {them} as {current}. raeva \
         uses a stored file only through the route that fetched it"
    );
    match refetch {
        Refetch::Offline => {}
        Refetch::Unreached(why) => {
            let mut hosts: Vec<String> = Vec::new();
            for group in rerouted {
                let host = host(&group.current.endpoint_url);
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            let _ = write!(
                out,
                ", and could not reach {} to fetch {them} again",
                hosts.join(" or ")
            );
            if let Some(why) = why {
                let _ = write!(out, " ({why})");
            }
        }
        Refetch::Answered(answers) => {
            let _ = write!(
                out,
                ", and {} when asked for {them} again",
                answers.join(" and ")
            );
        }
    }
    let changed = |group: &rv_repo::Rerouted| {
        let (stored, current) = (&group.stored, &group.current);
        let mirrored =
            stored.endpoint_url != stored.repo_url || current.endpoint_url != current.repo_url;
        match (stored.endpoint_url == current.endpoint_url, mirrored) {
            (true, true) => "mirror id",
            (true, false) => "repository id",
            (false, _) => "mirror",
        }
    };
    let mut earlier = rerouted.iter().map(changed);
    let first = earlier.next().unwrap_or("settings");
    let earlier = match earlier.all(|other| other == first) {
        true => first,
        false => "settings",
    };
    let run = match refetch {
        Refetch::Offline => "Run once without --offline",
        Refetch::Unreached(_) => "Run once with network access",
        Refetch::Answered(_) => "Try again later",
    };
    let _ = write!(out, ". {run}, or restore the earlier {earlier}.");
    out
}

/// The host, and port when the URL names one, of `url`, redacted.
pub(crate) fn host(url: &str) -> String {
    let redacted = redact_url(url);
    url::Url::parse(&redacted)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or(redacted)
}

/// A route as a message names it: the id, then its URL, redacted; a
/// route without a mirror is the repository's own.
pub(crate) fn route(route: &rv_store::ServedRoute) -> String {
    let url = redact_url(&route.endpoint_url);
    match route.endpoint_id.as_str() {
        "" => url,
        id => format!("{} at {url}", crate::output::inline_text(id)),
    }
}

/// An error message and the suggestions that follow it.
///
/// `message` ends with a newline when it spans lines. A hint is the text of
/// one suggestion; a multi-line hint carries its own indentation for the
/// terminal.
#[derive(Debug, Default)]
pub(crate) struct Rendered {
    pub(crate) message: String,
    pub(crate) hints: Vec<String>,
}

impl Rendered {
    pub(crate) fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            hints: Vec::new(),
        }
    }

    fn hint(&mut self, hint: impl Into<String>) {
        self.hints.push(hint.into());
    }

    fn doctor_hint(&mut self) {
        self.hint(format!(
            "Run '{}' to diagnose repository connectivity",
            crate::output::command_line("doctor")
        ));
    }

    fn system_path_hints(&mut self) {
        self.hint(
            "Set <systemPath> to an absolute path inside the project, such as \
             ${project.basedir}/lib/name.jar; raeva refuses a path outside it",
        );
        self.hint(
            "Or deploy the jar to a repository and depend on it without system scope, which \
             is not portable",
        );
    }

    #[cfg(test)]
    pub(crate) fn human(&self) -> String {
        join_hints(&self.message, &self.hints)
    }
}

pub(crate) fn join_hints(message: &str, hints: &[String]) -> String {
    let mut out = message.to_string();
    if hints.is_empty() {
        return out;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n  Suggestions:\n");
    for hint in hints {
        out.push_str("    - ");
        out.push_str(hint);
        out.push('\n');
    }
    out
}

pub(crate) fn render_multiple_artifact_errors(
    first: &ResolveError,
    rest: &[ResolveError],
    env: &HintEnv,
) -> Rendered {
    let first = super::diagnose::diagnose_resolve(first, env);
    let mut hints = first.hints;
    for err in rest.iter().take(LISTED_FAILURES) {
        for hint in super::diagnose::diagnose_resolve(err, env).hints {
            if !hints.contains(&hint) {
                hints.push(hint);
            }
        }
    }
    let mut out = format!(
        "{} artifact fetch error(s); the first:\n\n{}\n",
        1 + rest.len(),
        first.message.trim_end()
    );
    let lines: Vec<String> = (rest.iter())
        .map(|err| match err {
            ResolveError::Repo {
                coord: Some(coord),
                source,
                ..
            } => format!("{coord}: {source}"),
            other => other.to_string(),
        })
        .map(|line| crate::output::inline_text(&line).into_owned())
        .collect();
    list_failures(&mut out, "Also failed", &lines);
    Rendered {
        message: out,
        hints,
    }
}

pub(crate) fn render_repo_error(
    err: &RepoError,
    searched: Option<&[RepoSearchStatus]>,
    env: &HintEnv,
) -> Rendered {
    let class = ErrorClass::of(err);
    if matches!(class, ErrorClass::Auth | ErrorClass::ProxyAuth) {
        return render_auth_error(err, searched, env);
    }
    // A TLS failure counts even when it is not retried, so the error still
    // names its cause and where the trust roots come from.
    if err.is_transient() || err.is_unreachable() || err.tls_cause().is_some() {
        return render_network_error(err, searched, env);
    }
    match err {
        RepoError::NoTransport => return render_no_transport(searched),
        RepoError::InvalidMetadata(_) => return render_invalid_metadata(err, searched),
        RepoError::Store(store) => return render_store_error(store, env),
        RepoError::Cache(cache) => return render_metadata_cache_error(cache, env),
        _ => {}
    }

    if let Some(code @ 500..=599) = err.status_code() {
        let mut out = Rendered::plain(format!("Repository error: {err}\n"));
        append_searched_section(&mut out.message, searched);
        out.hint(format!(
            "The repository failed with HTTP {code}, a fault on its side: run the command \
             again later, and if it persists, tell the repository's operator"
        ));
        out.doctor_hint();
        return out;
    }
    let unpinned = matches!(err, RepoError::UnpinnedLockRow(_));
    let unproven = matches!(err, RepoError::UnprovenMissingPom(_));
    let mut out = Rendered::plain(match err {
        // Its text says "invalid configuration", which may name a proxy.
        RepoError::Config(_) => format!("{err}\n"),
        RepoError::UnpinnedLockRow(_) | RepoError::UnprovenMissingPom(_) => {
            format!("Lockfile error: {err}\n")
        }
        _ => format!("Repository error: {err}\n"),
    });
    append_searched_section(&mut out.message, searched);
    if err.is_kept_miss()
        || (searched.into_iter().flatten()).any(|entry| entry.status == RepoStatus::KeptNotFound)
    {
        out.hint(kept_miss_hint());
    }
    if unpinned {
        out.hint(format!(
            "Run '{}' to resolve again and write a lock that pins every artifact",
            crate::output::command_line("sync --update")
        ));
    }
    let unshared = match err {
        RepoError::Shared(inner) => inner,
        other => other,
    };
    match unshared {
        RepoError::MissingChecksum { page: Some(_), .. } => out.hint(NOT_THE_FILE),
        RepoError::MissingChecksum { .. } => {
            out.hint(
                "A repository that is still publishing a release, or a proxy that has not \
                 fetched the checksum file yet, may answer 404 for a while: run the command \
                 again later",
            );
            out.hint(format!(
                "If you trust this repository without checksum files, run '{}' and review \
                 raeva.lock (SUPPLY-CHAIN RISK: the bytes are not checked against a checksum \
                 the server publishes)",
                crate::output::command_line("sync --allow-missing-checksums")
            ));
        }
        RepoError::MissingMetadataChecksum(_) => out.hint(format!(
            "The repository must publish one; to accept the metadata unverified, set its \
             checksum policy to warn or ignore and run '{}', then review raeva.lock",
            crate::output::command_line("sync --allow-missing-checksums")
        )),
        _ => {}
    }
    if unproven {
        out.hint(format!(
            "Run '{}' online once, or restore a seed saved after one: its repositories' 404 \
             proves the POM missing. If raeva.lock was edited, it does not match the project",
            crate::output::command_line("sync --frozen")
        ));
        return out;
    }
    if class == ErrorClass::Offline {
        out.hint(format!(
            "--offline reads only what raeva already downloaded through the mirrors and \
             repository ids these settings use; run '{}' without --offline once with them to \
             download it",
            crate::output::online_retry()
        ));
    }
    let served = match unshared {
        RepoError::ChecksumMismatch {
            check: rv_repo::IntegritySource::LockPin,
            served: Some(served),
            ..
        } => Some(served),
        _ => None,
    };
    if let Some(served) =
        served.filter(|served| !served.unlike.is_some_and(rv_repo::Unlike::is_empty))
    {
        let answer = match served.unlike {
            Some(unlike) => format!("answered with {}", unlike.describe()),
            None => "served these bytes".to_string(),
        };
        let line = format!("The {} {answer}.", served.server());
        out.message
            .push_str(&format!("\n  {}\n", crate::output::inline_text(&line)));
    }
    if served.is_some_and(|served| served.unlike.is_some()) {
        out.hint(NOT_THE_FILE);
    } else if class == ErrorClass::Integrity(rv_repo::IntegritySource::LockPin) {
        out.hint(format!(
            "Ask the publisher, or the operator of the mirror, why the bytes changed: a \
             republished release, a mirror that rewrites files, and tampering look the same \
             here. If the new bytes are intended, run '{}' and review the changes to \
             raeva.lock before committing it",
            crate::output::command_line("sync --update")
        ));
    }
    if class == ErrorClass::Integrity(rv_repo::IntegritySource::Header) {
        out.hint(
            "A broken transfer gives this too, so run the command again; if the header \
             disagrees again, the repository serves bytes its own checksum header does not \
             vouch for: report it to the repository's operator",
        );
    }
    if let RepoError::ChecksumMismatch {
        expected,
        check: rv_repo::IntegritySource::Sidecar,
        ..
    } = unshared
    {
        let sidecar = expected.algorithm().as_str();
        // The search stops at the repository whose file failed its check.
        let failed = searched.and_then(<[_]>::last);
        let id =
            (failed.and_then(|entry| entry.repo_id.as_deref())).map(crate::output::inline_text);
        let mirror = (failed.and_then(|entry| entry.served_by.as_deref())).map(redact_url);
        let server = match (mirror, &id) {
            (Some(mirror), Some(id)) => format!("The mirror {mirror} of the repository '{id}'"),
            (Some(mirror), None) => format!("The mirror {mirror}"),
            (None, Some(id)) => format!("The repository '{id}'"),
            (None, None) => "The repository".to_string(),
        };
        out.message.push_str(&format!(
            "\n  {server} served bytes that do not match the .{sidecar} file it publishes \
             for them.\n",
        ));
        let route_around = match id {
            Some(id) => format!(
                "mirror the repository id '{id}' in settings.xml to one that serves the file \
                 with correct checksum files"
            ),
            None => "take the file from a repository that serves it with correct checksum \
                     files"
                .to_string(),
        };
        // A checksum file can stay wrong for years, so a second run tells
        // a broken transfer from it rather than waiting.
        out.hint(format!(
            "If a second run gets the same checksum, the transfer is not at fault: compare \
             the file's bytes with another repository's copy, and when they match, the \
             repository's .{sidecar} file is wrong. Report it to the repository's operator, \
             and until it is fixed, {route_around}"
        ));
        if expected.algorithm() == rv_maven_types::HashAlgorithm::Sha256 {
            out.hint(
                "No .sha1 or .md5 file of the repository, which Maven checks by default, \
                 vouches for the bytes either",
            );
        }
    }
    out
}

/// The advice for a pinned file a repository answered with something else
/// in place of, where the tampering and `sync --update` advice is wrong.
pub(crate) const NOT_THE_FILE: &str = "A login page, a bot wall or a captive portal answers this \
     way in place of the file, and raeva.lock is not at fault: run the command again later or \
     from another network, or check the repository's access rules and the credentials raeva \
     sends to it";

/// The metadata cache, without the SQLite error text behind it.
fn render_metadata_cache_error(err: &CacheError, env: &HintEnv) -> Rendered {
    if err.is_disk_full() {
        return Rendered::plain(format!(
            "repository metadata cache error: disk full; check available space on the volume \
             of {}",
            env.metadata_cache_location()
        ));
    }
    if err.db_failure() == Some(DbFailure::SharedMemory) {
        return Rendered::plain(format!(
            "repository metadata cache error: {}",
            shared_memory_failure(&env.metadata_cache_location())
        ));
    }
    if matches!(
        err.db_failure(),
        Some(DbFailure::ReadOnly | DbFailure::CannotOpen)
    ) {
        return Rendered::plain(format!(
            "repository metadata cache error: cannot write {}; check the permissions of it and \
             its directory",
            env.metadata_cache_location()
        ));
    }
    if let CacheError::Setup(inner) = err
        && let rv_store::StoreError::NewerDatabase { path, .. } = &**inner
    {
        let mut out = Rendered::plain(format!("repository metadata cache error: {inner}"));
        out.hint(format!(
            "Run the newer raeva, or delete {} and its -wal and -shm files while no raeva runs: \
             it is a cache, and this raeva starts a new one",
            path.display()
        ));
        return out;
    }
    let io;
    let what = match err {
        CacheError::Db { ctx, .. } => ctx.as_str(),
        CacheError::Pool(_) => "no connection available",
        CacheError::Io(err) => {
            io = err.to_string();
            io.as_str()
        }
        // The open takes the bootstrap lock, whose timeout says what to do.
        CacheError::Setup(inner) if matches!(**inner, rv_store::StoreError::IoError(_)) => {
            io = inner.to_string();
            io.as_str()
        }
        _ => "database error",
    };
    Rendered::plain(format!(
        "repository metadata cache error: {what}; run the command again; if the problem \
         persists, delete {}",
        env.metadata_cache_location()
    ))
}

pub(crate) fn render_pom_error(err: &PomError) -> Rendered {
    let mut out = Rendered::default();
    match err {
        PomError::ParentNotFound(group, artifact, version) => {
            out.message = format!(
                "Parent POM not found: {}:{}:{}\n\n  This parent POM could not be resolved.\n",
                bounded(group),
                bounded(artifact),
                bounded(version)
            );
            if is_snapshot_version(version) {
                out.hint("SNAPSHOT parents require a repository with snapshots enabled");
            }
            out.hint(
                "If the parent is internal, declare its repository where Maven looks for it too: \
                 in the POM's <repositories> (<pluginRepositories> for a plugin's parent), or in \
                 an active profile of settings.xml",
            );
            out.hint(
                "raeva does not search a file: repository that a fetched POM, a dependency's or \
                 a plugin's, declares, even with allow_transitive_repositories",
            );
            out.hint(
                "A local <relativePath> parent is read only inside the project directory, or \
                 one level above a single module; run raeva from a directory that contains it",
            );
        }
        PomError::ImportNotFound(group, artifact, version) => {
            out.message = format!(
                "BOM not found: {}:{}:{}\n\n  No repository searched has this BOM, which a \
                 <dependencyManagement> imports.\n",
                bounded(group),
                bounded(artifact),
                bounded(version)
            );
            out.hint(
                "If the BOM is internal, declare its repository where Maven looks for it too: in \
                 the POM's <repositories> (<pluginRepositories> for a plugin's BOM), or in an \
                 active profile of settings.xml",
            );
            out.doctor_hint();
        }
        PomError::Unlockable(_) => {
            out.message = format!(
                "{err}\n\n  Maven builds this POM, but raeva cannot lock it the same way.\n"
            );
        }
        // `raeva doctor` cannot diagnose a missing or relative `<systemPath>`.
        PomError::InvalidSystemPath(msg) => {
            let _ = writeln!(out.message, "Local POM error: {msg}");
            out.system_path_hints();
        }
        _ if err.is_malformed_xml() || matches!(err, PomError::UnparseablePom { .. }) => {
            out.message = format!(
                "Invalid POM metadata: {err}\n\n  The POM is not well-formed XML, and Maven \
                 rejects it too.\n"
            );
            out.hint("Verify the repository is serving a valid POM (not HTML or an error page)");
            out.doctor_hint();
        }
        _ => {
            out.message = format!(
                "Invalid POM metadata: {err}\n\n  The POM was read, but its content is not a \
                 model raeva accepts.\n"
            );
            out.doctor_hint();
        }
    }
    out
}

pub(crate) fn render_local_pom_error(path: &str, err: &rv_maven_model::PomError) -> Rendered {
    use rv_maven_model::PomError;
    let mut out = Rendered::plain(format!("Invalid pom.xml: {err}\n\n  File: {path}\n"));
    match err {
        PomError::InvalidSystemPath(_) => out.system_path_hints(),
        _ if err.is_malformed_xml() || matches!(err, PomError::Deserialize(_)) => {
            out.hint("Check for XML syntax errors (unclosed tags, unescaped characters)");
            out.hint("Verify the file is valid XML by opening it in a browser or XML validator");
        }
        PomError::Unlockable(_) => return out,
        _ => {}
    }
    out.hint("Run 'mvn validate' to check POM validity");
    out
}

pub(crate) fn render_reqwest_error(err: &reqwest::Error) -> Rendered {
    // `reqwest::Error::Display` appends " for url (<url>)" which may contain
    // query-string tokens (e.g. `?token=abc`). Strip the raw URL suffix from
    // the Display string and re-attach a redacted form so the host is still
    // visible for debugging while credentials stay out of error output.
    let raw = err.to_string();
    let base_msg = if let Some(pos) = raw.rfind(" for url (") {
        raw[..pos].to_string()
    } else {
        raw
    };
    let url_suffix = err
        .url()
        .map(|u| format!(" (url: {})", redact_url(u.as_str())))
        .unwrap_or_default();
    let cause = rv_http::transient::transport_detail(err)
        .map(|cause| format!(": {cause}"))
        .unwrap_or_default();
    let mut out = Rendered::plain(format!("HTTP request error: {base_msg}{cause}{url_suffix}"));
    if let Some(tls) = rv_http::tls_cause(err) {
        let _ = write!(out.message, "\nTLS: {}", rv_http::describe_tls_failure(tls));
    }
    if err.is_timeout() || err.is_connect() {
        out.hint(format!(
            "Run '{}' to diagnose network or TLS issues",
            crate::output::command_line("doctor")
        ));
    }
    out
}

pub(crate) fn render_vuln_error(err: &rv_vuln::VulnError) -> Rendered {
    match err {
        rv_vuln::VulnError::Http(source) => render_reqwest_error(source),
        _ => Rendered::plain(err.to_string()),
    }
}

/// The records OSV named but did not serve, with the purls each was named
/// for, then the first fetch error. Ids and purls passed the OSV id and
/// coordinate checks, so they are safe to print. OSV decides how many
/// there are, so the message names the first few; `failed_records` in the
/// JSON output lists them all. `shared` says whether every failure has the
/// same kind of cause, the one the first failure's error shows.
pub(crate) fn render_unfetched_records(
    failures: &[rv_vuln::FailedFetch],
    shared: bool,
) -> Rendered {
    const RECORDS_SHOWN: usize = 10;
    const PURLS_SHOWN: usize = 3;
    let more = |listed: &mut String, total: usize, shown: usize| {
        if total > shown {
            listed.push_str(&format!(" and {} more", total - shown));
        }
    };
    let mut records = failures
        .iter()
        .take(RECORDS_SHOWN)
        .map(|failed| {
            let mut purls = failed
                .purls
                .iter()
                .take(PURLS_SHOWN)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            more(&mut purls, failed.purls.len(), PURLS_SHOWN);
            format!("{} ({purls})", failed.id)
        })
        .collect::<Vec<_>>()
        .join(", ");
    more(&mut records, failures.len(), RECORDS_SHOWN);
    let mut out = match failures.first() {
        Some(first) => {
            let mut cause = render_vuln_error(&first.error);
            cause.message = if shared {
                format!("{records}; {}", cause.message)
            } else {
                format!(
                    "{records}; they failed for different reasons, the first: {}",
                    cause.message
                )
            };
            cause
        }
        None => Rendered::plain(records),
    };
    out.hint("Run the scan again: until every record is fetched, the findings are incomplete");
    out
}

/// Generate a short, unique repository ID for a `[[repositories]]` entry:
/// `central` only for Maven Central itself, since that id replaces Central,
/// and not where the configuration declares `central` at another URL, which
/// that id would replace instead.
fn suggested_repo_id(url: &str, used: &mut Vec<String>, central_replaced: bool) -> String {
    let parsed = url::Url::parse(url).ok();
    let host = parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or("extra");
    let base = match rv_lock::is_central_origin(url) && !central_replaced {
        true => "central".to_string(),
        false => {
            let last = parsed
                .as_ref()
                .and_then(|u| u.path_segments())
                .and_then(|mut segments| segments.rfind(|s| !s.is_empty()))
                .unwrap_or("");
            let label = host.split('.').next().unwrap_or(host);
            format!("{label}-{last}")
        }
    };
    let base = base.replace(|c: char| !(c.is_ascii_alphanumeric() || c == '-'), "-");
    let mut id = base.clone();
    let mut n = 2;
    while used.contains(&id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    used.push(id.clone());
    id
}

/// Show how to enable ignored transitive repositories that could serve the
/// artifact, and name the plain-HTTP ones the HTTP blocker refused.
///
/// `[[repositories]]` adds to the defaults, so the snippet lists only the
/// ignored repositories. Only configured repositories may issue cross-origin
/// redirects. The `[security]` allowlist permits transitive declarations, but
/// does not grant redirect authority.
fn append_dropped_repo_hint(out: &mut String, dropped: &[DroppedRepo], central_replaced: bool) {
    let (blocked, ignored): (Vec<&DroppedRepo>, Vec<&DroppedRepo>) =
        dropped.iter().partition(|repo| repo.http_blocked);
    if !blocked.is_empty() {
        out.push_str(
            "\n  Blocked plain-HTTP repositories, which Maven's default HTTP blocker refuses too:\n",
        );
        for repo in &blocked {
            let _ = writeln!(
                out,
                "    - {} (declared by {})",
                rv_config::redact_repository_url(&repo.url),
                repo.declared_by
            );
        }
        out.push_str(
            "\n  To allow one, mirror it, or declare its URL in [[repositories]] in raeva.toml\n  \
             or config.toml.\n",
        );
    }
    if ignored.is_empty() {
        return;
    }
    out.push_str(
        "\n  Ignored transitive repositories: raeva ignores dependency POM repositories by default.\n  \
         Maven would search these for this artifact:\n",
    );
    let mut urls: Vec<&str> = Vec::new();
    for repo in ignored {
        let _ = writeln!(
            out,
            "    - {} (declared by {})",
            rv_config::redact_repository_url(&repo.url),
            repo.declared_by
        );
        if !urls.contains(&repo.url.as_str()) {
            urls.push(&repo.url);
        }
    }
    out.push_str(
        "\n  To use one, add it to raeva.toml. [[repositories]] adds to Maven Central and the\n  \
         repositories already searched:\n",
    );
    let mut used_ids: Vec<String> = Vec::new();
    for url in urls {
        let redacted = redact_url(url);
        let _ = write!(
            out,
            "\n      [[repositories]]\n      id = \"{}\"\n      url = \"{redacted}\"\n",
            suggested_repo_id(&redacted, &mut used_ids, central_replaced)
        );
    }
    out.push_str(
        "\n  A settings.xml profile <repositories> also works, or add the URL to [security]\n  \
         transitive_repository_allowlist in the user config.toml. A repository that redirects\n  \
         downloads to another host still needs a [[repositories]] entry.\n",
    );
}

/// What to do about a 404 an earlier run met, which raeva did not ask for
/// again.
fn kept_miss_hint() -> String {
    format!(
        "raeva did not ask again for what a repository answered 404 for in an earlier run, \
         until its update policy expires: run '{}' to ask now",
        crate::output::command_line("sync --update")
    )
}

/// What to do about a repository a remote repository filter kept out.
pub(crate) const FILTERED_HINT: &str = "A repository marked as not allowed was not asked: if it \
     serves this artifact, list its groupId or path prefix in that repository's file of the \
     aether.remoteRepositoryFilter rules";

pub(crate) fn render_dependency_not_found(
    coord: &str,
    searched: &[RepoSearchStatus],
    dropped_repos: &[DroppedRepo],
    classifier_like: Option<&str>,
) -> Rendered {
    let mut out = Rendered::default();
    let message = &mut out.message;
    let _ = writeln!(message, "Dependency not found: {coord}");
    if searched.is_empty() {
        message.push_str("\n  This artifact was not found in any configured repository.\n");
    }
    append_searched_section(message, Some(searched));
    let central_replaced = (searched.iter()).any(|entry| {
        entry.repo_id.as_deref() == Some("central") && !rv_lock::is_central_origin(&entry.repo_url)
    });
    append_dropped_repo_hint(message, dropped_repos, central_replaced);
    let classifier = coord.rsplit(':').next().unwrap_or_default();
    if let Some((like, bare)) = classifier_like.and_then(|bare| {
        let like = classifier.strip_prefix(bare)?.strip_prefix('-')?;
        Some((like, bare))
    }) {
        let _ = write!(
            message,
            "\n  This classifier is what os-maven-plugin makes ${{os.detected.classifier}} on this\n  \
             machine: the build's os.detection.classifierWithLikes lists {like}, and this Linux\n  \
             release is like it. Maven 3.9 resolves the same classifier here.\n"
        );
        out.hint(format!(
            "If the dependency's classifier is ${{os.detected.classifier}}, set\n      \
             -Dos.detected.classifier={bare} in .mvn/maven.config or on the command line:\n      \
             {}",
            crate::output::command_line(&format!("sync -Dos.detected.classifier={bare}"))
        ));
    }
    if (searched.iter()).any(|entry| entry.status == RepoStatus::KeptNotFound) {
        out.hint(kept_miss_hint());
    }
    out.hint("Check the group, artifact and version, and that this version is published");
    let filtered = |entry: &RepoSearchStatus| entry.status == RepoStatus::Filtered;
    if searched.iter().any(filtered) {
        out.hint(FILTERED_HINT);
    }
    let configured = |entry: &RepoSearchStatus| !rv_lock::is_central_origin(&entry.repo_url);
    let asked: Vec<_> = searched.iter().filter(|entry| !filtered(entry)).collect();
    let mirrors: Option<std::collections::BTreeSet<String>> = (asked.iter())
        .map(|entry| entry.served_by.as_deref().map(redact_url))
        .collect();
    if asked.iter().any(|entry| configured(entry)) {
        out.hint(
            "Check the URLs of the repositories searched, including the path (such as an \
             organization name), and that their credentials can read the artifact",
        );
    } else if searched.iter().any(configured) {
        // Only the filter kept a configured repository from answering.
    } else if let Some(mirrors) = mirrors.filter(|mirrors| !mirrors.is_empty()) {
        let (noun, through) = match mirrors.len() {
            1 => ("mirror", "it too if the mirror's"),
            _ => ("mirrors", "one of them too if its"),
        };
        out.hint(format!(
            "Every request went through the {noun} {}, so the artifact must be available \
             there; a repository you add goes through {through} mirrorOf matches it",
            crate::commands::util::join_and(mirrors)
        ));
    } else {
        out.hint(
            "If the artifact is in a private repository, add that repository to \
             [[repositories]] in raeva.toml or to settings.xml",
        );
    }
    out.doctor_hint();
    out
}

pub(crate) fn render_version_conflict(coord: &str, requested: &str, selected: &str) -> Rendered {
    let mut out = Rendered::plain(format!(
        "Version conflict: {coord}\n\n  Requested: {requested}\n  Selected: {selected}\n"
    ));
    out.hint("Pin the version in pom.xml, with <dependencyManagement> or a direct dependency");
    out
}

/// Where the credentials of the proxy that asked for them go.
pub(crate) fn proxy_credentials_hint(env: &HintEnv) -> Option<String> {
    if !env.env_proxies.is_empty() {
        Some(format!(
            "The proxy is {}; give it as {}",
            env.env_proxies.join(" and "),
            rv_config::PROXY_FORM
        ))
    } else if !env.file_proxies.is_empty() {
        Some(format!(
            "The proxy is {}, from config.toml or settings.xml; give its credentials in that \
             entry, since HTTPS_PROXY and HTTP_PROXY are not read while a file names a proxy",
            env.file_proxies.join(" and ")
        ))
    } else {
        None
    }
}

fn render_auth_error(
    err: &RepoError,
    searched: Option<&[RepoSearchStatus]>,
    env: &HintEnv,
) -> Rendered {
    let mut out = Rendered::default();
    let code = err.status_code();
    if !matches!(code, Some(401 | 403)) {
        // Proxy refusals and incomplete credential entries explain themselves.
        let text = err.to_string();
        let text = text.strip_prefix("auth error: ").unwrap_or(&text);
        let _ = writeln!(out.message, "Authentication failed: {text}");
        append_searched_section(&mut out.message, searched);
        if err.class() == rv_repo::ErrorClass::ProxyAuth
            && let Some(hint) = proxy_credentials_hint(env)
        {
            out.hint(hint);
        }
        out.doctor_hint();
        return out;
    }

    let mut refused = refused_repositories(searched.unwrap_or_default());
    // A download names no search, only the refused URL and what it carried:
    // the credential's id, which need not be the repository's.
    let downloaded;
    let from_download = refused.is_empty();
    if from_download
        && let RepoError::Unauthorized {
            status,
            url,
            redirected_to,
            sent: Some(sent),
            ..
        } = err
    {
        downloaded = CredentialTarget {
            id: sent.id.clone(),
            url: match redirected_to {
                Some(origin) => format!("{url} (redirected to {origin})"),
                None => url.clone(),
            },
            sent: Some((**sent).clone()),
            redirect_target: false,
        };
        refused.push((&downloaded, status.as_u16()));
    }
    let all_sent = !refused.is_empty() && refused.iter().all(|(target, _)| target.sent.is_some());
    let message = &mut out.message;
    let _ = writeln!(
        message,
        "{}",
        if all_sent {
            "The repository refused the credentials raeva sent"
        } else {
            "Authentication required for repository access"
        }
    );
    if let Some(code) = code {
        let _ = writeln!(message, "\n  The repository returned HTTP {code}.");
    }
    append_searched_section(message, searched);

    if !refused.is_empty() {
        message.push_str("\n  Refused by:\n");
        for (target, code) in &refused {
            let withheld = |id: &str| env.scope_withholds(id, &target.url);
            let reason = match &target.sent {
                None if target.id.as_deref().is_some_and(withheld) => {
                    "Maven 3.10's credential scope withheld the credentials".to_string()
                }
                None if (target.id.as_deref()).is_some_and(|id| env.password_dropped(id)) => {
                    "no credentials were sent: the settings.xml password could not be decrypted"
                        .to_string()
                }
                None if target.redirect_target => "no credentials were sent: a repository's \
                    credentials go only to its own origin"
                    .to_string(),
                None => "no credentials were sent".to_string(),
                Some(sent) if sent.file == CredentialFile::Redirect => match *code {
                    403 => {
                        "the Basic auth of the redirect's userinfo was sent but does not \
                            grant access"
                    }
                    _ => "the Basic auth of the redirect's userinfo was sent but rejected",
                }
                .to_string(),
                Some(sent) => {
                    let outcome = if *code == 403 {
                        "were sent but do not grant access"
                    } else {
                        "were sent but rejected"
                    };
                    let mut reason = format!(
                        "{} from {} {outcome}",
                        credential_label(sent.id.as_deref()),
                        credential_file(sent.file, &env.settings_location())
                    );
                    if let Some(note) = unset_variables_note(&sent.unset_variables) {
                        let _ = write!(reason, "; {note}");
                    }
                    reason
                }
            };
            let name = target
                .id
                .as_deref()
                .map(|id| format!("'{}'", crate::output::inline_text(id)))
                .unwrap_or_else(|| match (target.redirect_target, from_download) {
                    (true, _) => "the redirect target".to_string(),
                    (false, true) => "the repository".to_string(),
                    (false, false) => "repository without an id".to_string(),
                });
            let _ = writeln!(
                message,
                "    - {name} at {} (HTTP {code}: {reason})",
                redact_url(&target.url)
            );
        }
    }

    let mut sent_hints: Vec<String> = Vec::new();
    for (target, code) in &refused {
        let Some(sent) = &target.sent else {
            continue;
        };
        let hint = sent_credential_hint(sent, *code, env);
        if !sent_hints.contains(&hint) {
            sent_hints.push(hint);
        }
    }
    for hint in sent_hints {
        out.hint(hint);
    }

    let unsent: Vec<&CredentialTarget> = refused
        .iter()
        .map(|(target, _)| *target)
        .filter(|target| target.sent.is_none())
        .collect();
    let mut ids: Vec<&str> = Vec::new();
    let mut withheld: Vec<&str> = Vec::new();
    let mut dropped: Vec<&str> = Vec::new();
    for target in &unsent {
        let Some(id) = target.id.as_deref() else {
            continue;
        };
        let list = if env.scope_withholds(id, &target.url) {
            &mut withheld
        } else if env.password_dropped(id) {
            &mut dropped
        } else {
            &mut ids
        };
        if !list.contains(&id) {
            list.push(id);
        }
    }
    // The origin is not shown: sync's ID_CREDENTIAL_WITHHELD warning names
    // it masked.
    for id in withheld {
        out.hint(format!(
            "The username and password of the settings.xml server '{}' were withheld, as \
             Maven 3.10 binds them to the origins of the mirrors and repositories \
             settings.xml gives that id and of the server's <repositoryOrigins>; add this \
             repository's origin there if they belong to it, or set \
             maven.repository.credentialScope=id",
            crate::output::inline_text(id)
        ));
    }
    for id in dropped {
        out.hint(format!(
            "The encrypted password of the settings.xml server '{}' could not be decrypted \
             (see CREDENTIAL_DROPPED). Give raeva the settings-security.xml with the master \
             password that encrypted it, as ~/.m2/settings-security.xml in the user home, or \
             as the file a command-line -Dsettings.security names, which replaces that one; \
             or write the password as ${{env.NAME}}",
            crate::output::inline_text(id)
        ));
    }
    if refused.is_empty() {
        ids.push("repository-id");
    }

    if !ids.is_empty() {
        let mut server = format!(
            "Add a <server> entry to {}. On CI, read the values from\n      environment \
             variables:\n",
            env.settings_location()
        );
        for id in &ids {
            let env = env_var_prefix(id);
            let _ = write!(
                server,
                "\n      <server>\n        <id>{}</id>\n        \
                 <username>${{env.{env}_USER}}</username>\n        \
                 <password>${{env.{env}_TOKEN}}</password>\n      </server>\n",
                // Repository ids can come from POMs; escape before the
                // terminal, including line breaks inside this one-line snippet.
                crate::output::inline_text(id)
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            );
        }
        out.hint(server);
        let mut auth = String::from(
            "Or add an [[auth]] entry to your user config file. Keep credentials out \
             of the\n      project raeva.toml, which is usually committed:\n",
        );
        let _ = writeln!(auth, "\n      # {}", env.user_config_location());
        for (index, id) in ids.iter().enumerate() {
            if index > 0 {
                auth.push('\n');
            }
            let _ = writeln!(
                auth,
                "      [[auth]]\n      id = {}\n      username = \"your-username\"\n      \
                 password = \"your-password\"",
                toml_string(id)
            );
        }
        auth.push_str(
            "\n      A registry token that stands in for a password goes in password; use\n      \
             token = \"...\" only for HTTP Bearer authentication. An entry without an id\n      \
             lists the URLs it may be sent to instead: urls = [\"https://host/path/\"].\n",
        );
        out.hint(auth);
    } else if unsent
        .iter()
        .any(|target| target.id.is_none() && !target.redirect_target)
    {
        out.hint(format!(
            "Give the repository an id to configure its credentials in {} or the user \
             config.toml, or list its URL in the urls of a config.toml [[auth]] entry without \
             an id",
            env.settings_location()
        ));
    }
    out.doctor_hint();
    out
}

/// What to check about a credential a repository refused. Names its source,
/// never its value.
fn sent_credential_hint(sent: &SentCredential, code: u16, env: &HintEnv) -> String {
    if sent.file == CredentialFile::Redirect {
        return "The repository redirected to a URL with credentials in it, which raeva sent \
                as Basic auth, as Maven does; the repository chose them, so check with its \
                operator"
            .to_string();
    }
    let label = credential_label(sent.id.as_deref());
    let file = credential_file(sent.file, &env.settings_location());
    if !sent.unset_variables.is_empty() {
        let names: Vec<String> = sent
            .unset_variables
            .iter()
            .map(|name| crate::output::inline_text(name).into_owned())
            .collect();
        let it = if names.len() == 1 { "it" } else { "them" };
        return format!(
            "Set {} in the environment; the {label} in {file} read {it}",
            names.join(" and ")
        );
    }
    if code == 403 {
        format!(
            "Check that the {label} in {file} grant read access to this repository: the \
             token's scope or organization may not cover it"
        )
    } else {
        format!(
            "Check the {label} in {file}: the username or token may be wrong, or the \
             token expired or was revoked"
        )
    }
}

/// `credentials for id 'x'`, or `default credentials` for an entry
/// without an id.
pub(crate) fn credential_label(id: Option<&str>) -> String {
    match id {
        Some(id) => format!("credentials for id '{}'", crate::output::inline_text(id)),
        None => "default credentials".to_string(),
    }
}

/// Where a credential came from; `settings` is the settings file's location.
pub(crate) fn credential_file(file: CredentialFile, settings: &str) -> String {
    match file {
        CredentialFile::Project => "the project raeva.toml".to_string(),
        CredentialFile::User => "the user config.toml".to_string(),
        CredentialFile::Settings => settings.to_string(),
        CredentialFile::Redirect => "the redirect's userinfo".to_string(),
    }
}

/// Why a settings.xml credential that names unset variables cannot work,
/// or `None` when it names none.
pub(crate) fn unset_variables_note(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    // The names come from settings.xml, so the note shows a few, each cut.
    const SHOWN: usize = 3;
    let verb = if names.len() == 1 { "is" } else { "are" };
    let more = names.len().saturating_sub(SHOWN);
    let mut shown: Vec<String> = names
        .iter()
        .take(SHOWN)
        .map(|name| rv_maven_types::bounded(name).to_string())
        .collect();
    let mut references: Vec<String> = shown
        .iter()
        .map(|name| format!("${{env.{name}}}"))
        .collect();
    if more > 0 {
        shown.push(format!("{more} more"));
        references.push("the others".to_string());
    }
    Some(format!(
        "{} {verb} not set, so the repository received the literal text {}",
        shown.join(" and "),
        references.join(" and ")
    ))
}

/// Each repository that answered 401 or 403, once, with the status it gave.
fn refused_repositories(searched: &[RepoSearchStatus]) -> Vec<(&CredentialTarget, u16)> {
    let mut refused: Vec<(&CredentialTarget, u16)> = Vec::new();
    for entry in searched {
        let (Some(target), RepoStatus::Http(code)) = (&entry.refused_by, &entry.status) else {
            continue;
        };
        if !refused.iter().any(|(known, _)| *known == target) {
            refused.push((target, *code));
        }
    }
    refused
}

fn toml_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `corp-releases` becomes `CORP_RELEASES`, for `${env.CORP_RELEASES_USER}`.
fn env_var_prefix(id: &str) -> String {
    let name = id
        .to_ascii_uppercase()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "_");
    if name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        name
    } else {
        format!("REPO_{name}")
    }
}

fn render_network_error(
    err: &RepoError,
    searched: Option<&[RepoSearchStatus]>,
    env: &HintEnv,
) -> Rendered {
    let mut out = Rendered::plain(format!(
        "Network error while accessing repositories\n\n  {err}\n"
    ));
    let tls = err.tls_cause();
    if let Some(tls) = tls {
        let _ = writeln!(out.message, "  TLS: {}", rv_http::describe_tls_failure(tls));
    }
    append_searched_section(&mut out.message, searched);
    if tls.is_some() {
        out.hint(match rv_http::trust_roots() {
            rv_http::TrustRoots::Environment { .. } => {
                "If the repository uses a private CA, add it to SSL_CERT_FILE or \
                 SSL_CERT_DIR, which replace the OS trust store"
            }
            _ => "If the repository uses a private CA, install it into your OS trust store",
        });
    }
    if let RepoError::HttpStatus {
        status,
        url,
        redirected_to,
        retry_after,
    } = err.cause()
        && err.is_transient()
    {
        let url = redirected_to.as_ref().unwrap_or(url);
        let host = url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| rv_config::redact_url(url));
        let _ = writeln!(
            out.message,
            "\n  {host} answered {status}, as a busy or rate-limited server does. When \
             resolving, raeva does not fall back to another repository after such an \
             answer, on purpose, so raeva.lock does not depend on which repository answered."
        );
        if let Some(wait) = retry_after.filter(|wait| *wait > rv_http::retry::MAX_BUSY_WAIT) {
            let _ = writeln!(
                out.message,
                "  It asked for {} s before the next request, longer than raeva waits ({} s), \
                 so raeva did not ask again.",
                wait.as_secs(),
                rv_http::retry::MAX_BUSY_WAIT.as_secs()
            );
        }
        out.hint("Run the command again later");
        out.hint(format!(
            "Or route {host} through a mirror: [[mirrors]] in config.toml or <mirror> in \
             settings.xml"
        ));
        out.doctor_hint();
        return out;
    }
    if err.holds_search() {
        out.hint(
            "Run the command again later: when resolving, raeva does not fall back to \
             another repository after a failure like this, on purpose, so raeva.lock does \
             not depend on which repository answered",
        );
    }
    if !env.file_proxies.is_empty() {
        out.hint(format!(
            "raeva connects through the proxy {}, from config.toml or settings.xml; check that \
             it answers, or list the hosts to reach directly in its non_proxy_hosts \
             (<nonProxyHosts> in settings.xml)",
            env.file_proxies.join(" and ")
        ));
    } else if env.env_proxies.is_empty() {
        out.hint("Check your network connection and proxy settings");
        out.hint(
            "If you are behind a proxy, set HTTPS_PROXY and HTTP_PROXY (NO_PROXY for hosts \
             to reach directly), or configure one in config.toml or settings.xml",
        );
    } else {
        out.hint(format!(
            "raeva connects through the proxy {}; check that it answers, or list the hosts \
             to reach directly in NO_PROXY",
            env.env_proxies.join(" and ")
        ));
    }
    out.doctor_hint();
    out
}

fn render_invalid_metadata(err: &RepoError, searched: Option<&[RepoSearchStatus]>) -> Rendered {
    let mut out = Rendered::plain(format!(
        "Invalid repository metadata: {err}\n\n  The POM or metadata could not be parsed.\n"
    ));
    append_searched_section(&mut out.message, searched);
    out.hint("Verify the repository is serving valid metadata (not HTML or an error page)");
    out.hint(format!(
        "Try '{}' to refetch metadata",
        crate::output::command_line("sync --update")
    ));
    out.doctor_hint();
    out
}

/// A repository whose URL only a Maven extension reads, such as
/// `mavengem:https://rubygems.org`. It is named by its id: its URL may
/// come from a secret's variable.
fn render_no_transport(searched: Option<&[RepoSearchStatus]>) -> Rendered {
    let ids: Vec<String> = (searched.into_iter().flatten())
        .filter(|entry| entry.served_by.is_none())
        .filter(|entry| {
            url::Url::parse(&entry.repo_url).map_or(true, |url| {
                !matches!(url.scheme(), "http" | "https" | "file")
            })
        })
        .filter_map(|entry| entry.repo_id.as_deref())
        .map(|id| bounded(id).to_string())
        .collect();
    let repository = match ids.as_slice() {
        [] => "a repository".to_string(),
        ids => format!("repository {}", ids.join(", ")),
    };
    let mut out = Rendered::plain(format!(
        "Repository error: {repository} has no http, https or file URL. Maven reads such a URL \
         only through a build extension, such as a wagon, which raeva does not run.\n"
    ));
    append_searched_section(&mut out.message, searched);
    out.hint(
        "raeva cannot lock what only that repository serves: declare a repository with an \
         http, https or file URL that serves it, or build without the module that needs it",
    );
    out
}

pub(crate) fn append_searched_section(out: &mut String, searched: Option<&[RepoSearchStatus]>) {
    let Some(searched) = searched else {
        return;
    };
    if searched.is_empty() {
        return;
    }

    out.push_str("\n  Searched:\n");
    for entry in searched {
        // Redact credentials from the repository URL before printing. A user
        // may have configured `https://user:pass@repo.example.com/` in raeva.toml;
        // that would appear verbatim in `ArtifactNotFound` and similar errors
        // without this guard.
        let mirror = entry
            .served_by
            .as_deref()
            .map(|mirror| format!(" through mirror {}", redact_url(mirror)))
            .unwrap_or_default();
        let url = rv_config::redact_repository_url(&entry.repo_url);
        if url == rv_config::UNRECORDED_URL && mirror.is_empty() {
            // No request went there, and its URL may hold a secret.
            let repository = entry.repo_id.as_deref().map_or_else(
                || "a repository".to_string(),
                |id| format!("repository {}", bounded(id)),
            );
            let _ = writeln!(
                out,
                "    - {repository}, not asked: no http, https or file URL"
            );
            continue;
        }
        match &entry.redirect_refused {
            Some(origin) => {
                let _ = writeln!(out, "    - {url}{mirror} (redirect to {origin} refused)");
            }
            None => {
                let _ = writeln!(out, "    - {url}{mirror} ({})", entry.status);
            }
        }
    }
}

/// Produce a user-facing message for artifact store errors.
///
/// Avoids leaking rusqlite internals such as
/// `SqliteFailure(Error { code: DiskFull, extended_code: … }, …)`.
/// SQLite could not grow a database's `-shm` file: a full volume, most
/// often, though an I/O error does the same.
fn shared_memory_failure(database: &str) -> String {
    format!(
        "could not grow the shared-memory file of {database}, most often because its volume is \
         full; check available space there"
    )
}

pub(crate) fn render_store_error(err: &StoreError, env: &HintEnv) -> Rendered {
    use std::io::ErrorKind;
    const DISK_FULL: &str = "disk full; check available space on the store volume";
    let sync = crate::output::command_line("sync");
    let store = env.store_location();
    let detail = match err {
        // Already says who holds the store and what to do.
        StoreError::LockTimeout { .. } => return Rendered::plain(err.to_string()),
        // The store index is not a cache: deleting it loses what the store
        // holds.
        StoreError::NewerDatabase { .. } => {
            let mut out = Rendered::plain(format!("artifact store error: {err}"));
            out.hint("Run the newer raeva, or give this one its own RAEVA_HOME");
            return out;
        }
        StoreError::IoError(io_err) => match io_err.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded | ErrorKind::OutOfMemory => {
                DISK_FULL.to_string()
            }
            ErrorKind::PermissionDenied => format!(
                "permission denied accessing the store at {store}; check directory permissions"
            ),
            ErrorKind::NotFound => {
                format!("store file or directory not found; run '{sync}' to initialise the store")
            }
            _ => format!("I/O error: {io_err}"),
        },
        StoreError::DbContext { ctx, .. } => match err.db_failure() {
            Some(DbFailure::DiskFull) => DISK_FULL.to_string(),
            Some(DbFailure::SharedMemory) => {
                shared_memory_failure(&format!("the store index in {store}"))
            }
            Some(DbFailure::CannotOpen) => {
                "cannot open the artifact database; check directory permissions".to_string()
            }
            Some(DbFailure::ReadOnly) => format!(
                "cannot write the store index in {store}; check the permissions of {store} and \
                 the files in it"
            ),
            // A run replaces a damaged index while no other process has it
            // open; the blobs stay.
            Some(DbFailure::Corrupt) => format!(
                "the store index in {store} is damaged; run '{sync}' again once no other raeva \
                 process uses the store, and raeva starts a new index"
            ),
            // The store index is not a cache, so never advise deleting it.
            _ => format!("{}; try running '{sync}' again", ctx.as_str()),
        },
        StoreError::PoolError(detail) => {
            format!("no database connection available ({detail}); try again in a moment")
        }
        StoreError::InvalidBlobId(_) => {
            "internal integrity violation (invalid blob id); please file a bug".to_string()
        }
        StoreError::IntegrityError(msg) => format!("integrity check failed: {msg}"),
        _ => err.to_string(),
    };
    Rendered::plain(format!("artifact store error: {detail}"))
}
#[cfg(test)]
mod tests {
    use super::render_vuln_error;
    use crate::error::HintEnv;

    fn env() -> HintEnv {
        HintEnv::discover()
    }

    fn render_resolve_error(err: &ResolveError) -> String {
        crate::error::diagnose::diagnose_resolve(err, &env()).human()
    }

    use rv_resolver::{RepoSearchStatus, RepoStatus, ResolveError};

    /// The store index is not a cache: no store error may advise deleting
    /// it, and one it cannot write names the permissions to check.
    #[test]
    fn store_database_errors_never_advise_deleting_the_store() {
        use rusqlite::ffi;
        let human = |code| {
            let err = rv_store::StoreError::DbContext {
                ctx: "failed to initialize artifacts table".to_string(),
                source: rusqlite::Error::SqliteFailure(ffi::Error::new(code), None),
            };
            super::render_store_error(&err, &env()).human()
        };
        let read_only = human(ffi::SQLITE_READONLY);
        assert!(
            read_only.contains("cannot write the store index"),
            "{read_only}"
        );
        assert!(read_only.contains("check the permissions"), "{read_only}");
        for code in [
            ffi::SQLITE_READONLY,
            ffi::SQLITE_PERM,
            ffi::SQLITE_BUSY,
            ffi::SQLITE_IOERR_WRITE,
        ] {
            let rendered = human(code);
            assert!(!rendered.contains("delete"), "{rendered}");
        }
    }

    #[tokio::test]
    async fn vulnerability_http_error_redacts_base_url_credentials() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept request");
            drop(stream);
        });
        let error = rv_http::client_builder()
            .build()
            .expect("client")
            .get(format!(
                "http://user:secret@{address}/v1/query?token=private"
            ))
            .send()
            .await
            .expect_err("closed connection must fail");
        server.join().expect("test server");

        let rendered = render_vuln_error(&rv_vuln::VulnError::Http(error)).human();
        assert!(!rendered.contains("secret"), "rendered={rendered}");
        assert!(!rendered.contains("private"), "rendered={rendered}");
        assert!(rendered.contains("127.0.0.1"), "rendered={rendered}");
    }

    /// Repository URLs with credentials must not appear verbatim in the
    /// `Searched:` section of `ArtifactNotFound` errors.
    #[test]
    fn artifact_not_found_redacts_repo_url_in_searched_section() {
        let searched = vec![RepoSearchStatus::new(
            "https://user:pass@private.example.com/maven/",
            RepoStatus::Http(404),
        )];
        let err = ResolveError::ArtifactNotFound {
            dropped_repos: Vec::new(),
            coord: "com.example:lib:1.0".to_string(),
            searched,
            classifier_like: None,
        };
        let rendered = render_resolve_error(&err);
        assert!(
            !rendered.contains("pass"),
            "password must not appear in searched section: {rendered}"
        );
        assert!(
            !rendered.contains("user:"),
            "userinfo must not appear in searched section: {rendered}"
        );
        assert!(
            rendered.contains("private.example.com"),
            "host must remain visible: {rendered}"
        );
    }

    /// A URL with no http, https or file scheme, which settings.xml may
    /// have expanded with a variable's value, is not shown: no request went
    /// there.
    #[test]
    fn the_searched_section_hides_a_url_the_lock_does_not_record() {
        let searched = vec![
            RepoSearchStatus::new("ftp://host.example/zqVALUEzq/", RepoStatus::Http(404)),
            RepoSearchStatus::new("zqVALUEzq/x", RepoStatus::Http(404)),
            RepoSearchStatus::new("https://repo1.maven.org/maven2/", RepoStatus::Http(404)),
        ];
        let mut rendered = String::new();
        super::append_searched_section(&mut rendered, Some(&searched));
        assert!(!rendered.contains("zqVALUEzq"), "{rendered}");
        assert!(
            rendered.contains("https://repo1.maven.org/maven2/"),
            "{rendered}"
        );
        assert!(!rendered.contains(rv_config::UNRECORDED_URL), "{rendered}");
        assert_eq!(
            rendered
                .matches("- a repository, not asked: no http, https or file URL")
                .count(),
            2,
            "{rendered}"
        );
    }

    /// A configured repository the filter kept out gets the filter's hint,
    /// not advice to add a repository that is already configured or to check
    /// a URL it was never asked at.
    #[test]
    fn a_filtered_repository_is_not_one_to_add() {
        let searched = vec![
            RepoSearchStatus::new("https://private.example.com/maven/", RepoStatus::Filtered),
            RepoSearchStatus::new("https://repo1.maven.org/maven2/", RepoStatus::Http(404)),
        ];
        let hints = super::render_dependency_not_found("g:a:1", &searched, &[], None).hints;
        assert!(
            hints
                .iter()
                .any(|hint| hint.contains("aether.remoteRepositoryFilter")),
            "{hints:?}"
        );
        assert!(
            !(hints.iter()).any(|hint| hint.contains("add that repository")
                || hint.contains("Check the URLs")),
            "{hints:?}"
        );
    }

    /// Only Maven Central itself goes without the hint to check the URL: a
    /// repository at another path on its host, or over plain HTTP, is one
    /// the configuration names.
    #[test]
    fn a_repository_beside_central_on_its_host_gets_the_url_hint() {
        for url in [
            "https://repo1.maven.org/maven2-staging/",
            "http://repo.maven.apache.org/maven2/",
        ] {
            let searched = vec![RepoSearchStatus::new(url, RepoStatus::Http(404))];
            let hints = super::render_dependency_not_found("g:a:1", &searched, &[], None).hints;
            assert!(
                hints.iter().any(|hint| hint.contains("Check the URLs")),
                "{url}: {hints:?}"
            );
        }
        let central = vec![RepoSearchStatus::new(
            "https://repo.maven.apache.org/maven2/",
            RepoStatus::Http(404),
        )];
        let hints = super::render_dependency_not_found("g:a:1", &central, &[], None).hints;
        assert!(
            !hints.iter().any(|hint| hint.contains("Check the URLs")),
            "{hints:?}"
        );
    }

    /// `id = "central"` takes Maven Central's place, so only Central itself
    /// is suggested under it: a dropped repository beside it on its host,
    /// such as another case of its path, gets an id of its own.
    #[test]
    fn a_dropped_repository_beside_central_is_not_suggested_as_central() {
        let dropped = rv_resolver::DroppedRepo {
            url: "https://repo1.maven.org/Maven2/".to_string(),
            declared_by: "g:dep:1".to_string(),
            releases_enabled: true,
            snapshots_enabled: false,
            http_blocked: false,
        };
        let searched = vec![RepoSearchStatus::new(
            "https://repo1.maven.org/maven2/",
            RepoStatus::Http(404),
        )];
        let message =
            super::render_dependency_not_found("g:a:1", &searched, &[dropped], None).message;
        assert!(!message.contains("id = \"central\""), "{message}");
        assert!(
            message
                .contains("id = \"repo1-Maven2\"\n      url = \"https://repo1.maven.org/Maven2/\""),
            "{message}"
        );
    }

    /// Where the configuration declares `central` at another URL, as a
    /// replacement of Maven Central, Central itself is suggested under an
    /// id of its own, which adds it rather than replace that repository.
    #[test]
    fn a_dropped_central_beside_a_replaced_central_gets_an_id_of_its_own() {
        let dropped = rv_resolver::DroppedRepo {
            url: "https://repo.maven.apache.org/maven2/".to_string(),
            declared_by: "g:dep:1".to_string(),
            releases_enabled: true,
            snapshots_enabled: false,
            http_blocked: false,
        };
        let mut replaced =
            RepoSearchStatus::new("https://nexus.example/central/", RepoStatus::Http(404));
        replaced.repo_id = Some("central".to_string());
        let message =
            super::render_dependency_not_found("g:a:1", &[replaced], &[dropped], None).message;
        assert!(!message.contains("id = \"central\""), "{message}");
        assert!(
            message.contains(
                "id = \"repo-maven2\"\n      url = \"https://repo.maven.apache.org/maven2/\""
            ),
            "{message}"
        );
    }

    /// A filter that kept the request from the one repository, behind a
    /// mirror, does not count as a request that went through the mirror.
    #[test]
    fn a_filtered_request_did_not_go_through_the_mirror() {
        let mut central =
            RepoSearchStatus::new("https://repo1.maven.org/maven2/", RepoStatus::Filtered);
        central.served_by = Some("https://mirror.example/m2/".to_string());
        let hints = super::render_dependency_not_found("g:a:1", &[central], &[], None).hints;
        assert!(
            !hints.iter().any(|hint| hint.contains("went through")),
            "{hints:?}"
        );
    }

    fn refused(url: &str, code: u16, id: Option<&str>, served_by: &str) -> RepoSearchStatus {
        let mut status = RepoSearchStatus::new(url, RepoStatus::Http(code));
        status.refused_by = Some(rv_resolver::CredentialTarget {
            id: id.map(str::to_string),
            url: served_by.to_string(),
            sent: None,
            redirect_target: false,
        });
        status
    }

    fn auth_failure(code: u16, searched: Vec<RepoSearchStatus>) -> ResolveError {
        ResolveError::Repo {
            coord: Some("io.raeva:lib:1.0".to_string()),
            source: Box::new(rv_repo::RepoError::Unauthorized {
                status: reqwest::StatusCode::from_u16(code).expect("status"),
                url: "https://registry.raeva.io/maven/canary/io/raeva/lib/1.0/lib-1.0.pom"
                    .to_string(),
                redirected_to: None,
                sent: None,
                kept: false,
            }),
            searched,
        }
    }

    /// A redirect target on another origin that refused is named as such,
    /// with what went to it, and no hint suggests configuring a repository
    /// credential for it.
    #[test]
    fn a_refusing_redirect_target_is_named_with_what_it_was_sent() {
        let target = "https://cdn.example/files/lib-1.0.pom";
        let redirect = rv_repo::SentCredential {
            id: None,
            file: rv_repo::CredentialFile::Redirect,
            unset_variables: Vec::new(),
        };
        for (sent, reason) in [
            (
                None,
                "no credentials were sent: a repository's credentials go only to its own origin",
            ),
            (
                Some(redirect),
                "the Basic auth of the redirect's userinfo was sent but rejected",
            ),
        ] {
            let mut status =
                RepoSearchStatus::new("https://repo.example/m2/", RepoStatus::Http(401));
            status.refused_by = Some(rv_resolver::CredentialTarget {
                id: None,
                url: target.to_string(),
                sent,
                redirect_target: true,
            });
            let rendered = render_resolve_error(&auth_failure(401, vec![status]));
            let line = format!("the redirect target at {target} (HTTP 401: {reason})");
            assert!(rendered.contains(&line), "{rendered}");
            for hint in ["<server>", "[[auth]]", "Give the repository an id"] {
                assert!(!rendered.contains(hint), "{rendered}");
            }
        }
    }

    #[test]
    fn unauthorized_names_the_refusing_repository_and_keeps_secrets_out_of_rv_toml() {
        let canary = "https://registry.raeva.io/maven/canary/";
        let err = auth_failure(
            401,
            vec![
                RepoSearchStatus::new("https://repo1.maven.org/maven2/", RepoStatus::Http(404)),
                refused(canary, 401, Some("raeva"), canary),
            ],
        );
        let rendered = render_resolve_error(&err);
        assert!(
            rendered.contains(
                "'raeva' at https://registry.raeva.io/maven/canary/ (HTTP 401: no credentials \
                 were sent)"
            ),
            "{rendered}"
        );
        let server = rendered
            .find("<server>\n        <id>raeva</id>\n        <username>${env.RAEVA_USER}</username>\n        <password>${env.RAEVA_TOKEN}</password>")
            .expect("settings.xml suggestion");
        let user_config = rendered
            .find("[[auth]]\n      id = \"raeva\"\n")
            .expect("user config suggestion");
        assert!(server < user_config, "{rendered}");
        assert!(rendered.contains("~/.m2/settings.xml"), "{rendered}");
        assert!(rendered.contains("config.toml"), "{rendered}");
        assert!(!rendered.contains("id = \"private\""), "{rendered}");
        assert!(
            !rendered.contains("credentials in raeva.toml"),
            "must not suggest secrets in the project raeva.toml: {rendered}"
        );
        assert!(rendered.contains("'raeva doctor'"), "{rendered}");
    }

    /// A 401 from a repository Maven 3.10's credential scope kept a
    /// settings.xml password from names the scope, not a missing <server>;
    /// one with no credential for its id still gets that suggestion.
    #[test]
    fn unauthorized_names_the_credential_scope_that_withheld_a_password() {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(root.path().join(".m2")).expect(".m2");
        std::fs::write(
            root.path().join(".m2/settings.xml"),
            "<settings><servers><server><id>corp</id><username>u</username>\
             <password>private-password</password><repositoryOrigins><repositoryOrigin>\
             https://elsewhere.example</repositoryOrigin></repositoryOrigins></server>\
             </servers></settings>",
        )
        .expect("settings.xml");
        std::fs::write(root.path().join("raeva.toml"), "[lock]\nmaven = \"3.10\"\n")
            .expect("raeva.toml");
        let config = temp_env::with_vars(
            [
                ("HOME", Some(root.path())),
                ("USERPROFILE", Some(root.path())),
                ("RAEVA_HOME", Some(root.path())),
                (rv_config::MAVEN_USER_HOME_TEST_ENV, Some(root.path())),
            ],
            || rv_config::Config::load(root.path()).expect("config"),
        );
        let env = HintEnv::for_config(&config);
        let corp = "https://corp.example/maven/";
        let other = "https://other.example/maven/";
        let err = auth_failure(
            401,
            vec![
                refused(corp, 401, Some("corp"), corp),
                refused(other, 401, Some("other"), other),
            ],
        );
        let rendered = crate::error::diagnose::diagnose_resolve(&err, &env).human();
        assert!(
            rendered.contains(
                "'corp' at https://corp.example/maven/ (HTTP 401: Maven 3.10's \
                 credential scope withheld the credentials)"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains("settings.xml server 'corp' were withheld")
                && rendered.contains("maven.repository.credentialScope=id"),
            "{rendered}"
        );
        assert!(!rendered.contains("<id>corp</id>"), "{rendered}");
        assert!(rendered.contains("<id>other</id>"), "{rendered}");
        assert!(!rendered.contains("private-password"), "{rendered}");
        assert!(!rendered.contains("elsewhere"), "{rendered}");

        let rendered = render_resolve_error(&err);
        assert!(rendered.contains("<id>corp</id>"), "{rendered}");
    }

    #[test]
    fn auth_hint_never_echoes_url_credentials() {
        let url = "https://alice:hunter2@corp.example/maven/?token=topsecret";
        let rendered = render_resolve_error(&auth_failure(
            401,
            vec![refused(url, 401, Some("corp"), url)],
        ));
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(!rendered.contains("topsecret"), "{rendered}");
        assert!(rendered.contains("<id>corp</id>"), "{rendered}");
    }

    #[test]
    fn auth_hint_escapes_hostile_repository_ids() {
        let url = "https://corp.example/maven/";
        let rendered = render_resolve_error(&auth_failure(
            401,
            vec![refused(url, 401, Some("a\u{1b}[2J<b>\""), url)],
        ));
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        assert!(
            rendered.contains("<id>a\\u{1b}[2J&lt;b&gt;\"</id>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("id = \"a\\u001B[2J<b>\\\"\""),
            "{rendered}"
        );
    }

    /// A repository without an id gives no id to mirror, so the hint does
    /// not ask for one.
    #[test]
    fn a_wrong_checksum_file_of_a_repository_without_an_id() {
        let mismatch = |searched| ResolveError::Repo {
            coord: Some("test:lib:1".to_string()),
            source: Box::new(rv_repo::RepoError::ChecksumMismatch {
                subject: "https://repo.example/m2/test/lib/1/lib-1.jar".into(),
                artifact: None,
                expected: rv_maven_types::Digest::of_bytes(
                    rv_maven_types::HashAlgorithm::Sha1,
                    b"a",
                ),
                actual: rv_maven_types::Digest::of_bytes(rv_maven_types::HashAlgorithm::Sha1, b"b"),
                check: rv_repo::IntegritySource::Sidecar,
                served: None,
            }),
            searched,
        };
        let status = RepoSearchStatus::new("https://repo.example/m2/", RepoStatus::Other);
        let rendered = render_resolve_error(&mismatch(vec![status.clone()]));
        assert!(
            rendered.contains("The repository served bytes that do not match the .sha1 file")
                && rendered.contains("take the file from a repository that serves it")
                && !rendered.contains("repository id"),
            "{rendered}"
        );
        let mut named = status;
        named.repo_id = Some("corp\u{1b}[2J".to_string());
        let rendered = render_resolve_error(&mismatch(vec![named]));
        assert!(
            rendered.contains("The repository 'corp\\u{1b}[2J' served")
                && rendered.contains("mirror the repository id 'corp\\u{1b}[2J' in settings.xml"),
            "{rendered}"
        );
    }

    #[test]
    fn unset_variable_names_are_escaped_and_cut() {
        let long = format!("A\u{1b}[2J{}", "B".repeat(500));
        let note = super::unset_variables_note(&[long]).unwrap();
        assert!(!note.contains('\u{1b}') && note.len() < 400, "{note}");
        let many: Vec<String> = (0..1000).map(|i| format!("V{i}")).collect();
        let note = super::unset_variables_note(&many).unwrap();
        assert_eq!(
            note,
            "V0 and V1 and V2 and 997 more are not set, so the repository received the \
             literal text ${env.V0} and ${env.V1} and ${env.V2} and the others"
        );
    }
}
