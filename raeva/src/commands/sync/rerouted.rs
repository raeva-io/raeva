//! Pinned files the store holds as fetched through another route of their
//! repository than these settings take, as after a mirror's id or URL
//! changed. A check fetches them again, as a stored file stands in only
//! through the route that fetched it, and says so once for them all.

use rv_config::Config;
use rv_lock::{Lockfile, Platform};
use rv_maven_types::ArtifactCoord;
use rv_repo::{RepoClient, RepoError, Rerouted};
use rv_resolver::ResolveError;
use rv_store::Store;

use super::resolve::{platform_clients, platform_configs, restore_contexts};
use crate::commands::lock_inputs::ReactorModel;
use crate::error::{CliError, ExitStatus, HintEnv, Refetch};
use crate::output::Output;

/// The files `lock` pins for `platforms` that the store holds so, judged
/// with the repositories and plugin repositories the configuration and
/// `models` declare; none when the store index cannot be read.
pub(crate) async fn scan(
    config: &Config,
    store: &Store,
    client: &RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
) -> Vec<Rerouted> {
    let lock = lock
        .select_platforms(platforms)
        .unwrap_or(std::borrow::Cow::Borrowed(lock));
    let configs = platform_configs(config, platforms);
    let clients = platform_clients(&configs, client);
    let trusted = super::plugins::known_repositories(config, client.policy(), models);
    let contexts = restore_contexts(&configs, platforms, &clients, &trusted);
    (rv_repo::rerouted(store, &lock, &contexts).await).unwrap_or_default()
}

/// One line, with the count the error gives, before a sync, a check or
/// `raeva lock verify --download` fetches the files again, inside the
/// quieted check of `raeva mvn` too.
pub(crate) fn announce(output: &Output, rerouted: &[Rerouted]) {
    if rerouted.is_empty() {
        return;
    }
    let (files, them) = crate::error::report::rerouted_count(rerouted);
    let (stored, current) = crate::error::report::rerouted_routes(rerouted);
    output.notice(&format!(
        "Fetching {files} again: the store holds {them} as fetched through {stored}, and these \
         settings reach {them} as {current}"
    ));
}

/// `err`, a failed check or sync, with one message for the files `scan`
/// finds, the whole lock's, when it could not reach the repositories, or
/// offline could not read a file. A restore's failure names the files of
/// its own pass; the whole lock's stand for them.
pub(crate) async fn explain(
    mut err: CliError,
    scan: impl Future<Output = Vec<Rerouted>>,
    env: &HintEnv,
) -> CliError {
    if let Some(routes) = restored(&mut err) {
        let scanned = scan.await;
        if !scanned.is_empty() {
            *routes = scanned;
        }
        return err;
    }
    let diagnostic = err.diagnose(env);
    let refetch = match diagnostic.status {
        ExitStatus::Network => failed(&err).map_or(Refetch::Unreached(None), Refetch::of),
        ExitStatus::Resolution if diagnostic.code == "OFFLINE_NOT_CACHED" => Refetch::Offline,
        _ => return err,
    };
    let rerouted = scan.await;
    if rerouted.is_empty() {
        return err;
    }
    let held = |coord: &ArtifactCoord| (rerouted.iter()).any(|group| group.files.contains(coord));
    let whole = missed(&err).is_some_and(|missed| missed.iter().any(held));
    CliError::Rerouted {
        cause: Box::new(err),
        rerouted,
        refetch,
        whole,
    }
}

/// Whether `err` failed only on files the store holds under another route,
/// which its message says all there is to say about.
pub(crate) fn wholly_rerouted(err: &CliError) -> bool {
    match err {
        CliError::Rerouted { whole, .. } => *whole,
        CliError::WithHint { cause, .. } => wholly_rerouted(cause),
        _ => false,
    }
}

/// The routes of the files a restore's failure `err` names as held.
fn restored(err: &mut CliError) -> Option<&mut Vec<Rerouted>> {
    match err {
        CliError::Rerouted {
            cause, rerouted, ..
        } if matches!(**cause, CliError::Download { .. }) => Some(rerouted),
        CliError::WithHint { cause, .. } => restored(cause),
        _ => None,
    }
}

/// The file an offline read, or a request that did not reach its
/// repository or was answered with a status the fetch retries, of which
/// `err` reports: of a request, each file its URL's path may end in, as
/// the path of the repository is not known here.
fn missed(err: &CliError) -> Option<Vec<ArtifactCoord>> {
    let url = match failed(err)?.cause() {
        RepoError::OfflineNotCached(path) => {
            return rv_maven_types::layout::parse_artifact_path(path.split(' ').next()?)
                .map(|coord| vec![coord]);
        }
        RepoError::Http(err) => err.url()?.clone(),
        RepoError::HttpStatus { url, .. } => url::Url::parse(url).ok()?,
        _ => return None,
    };
    let path = url.path().trim_start_matches('/');
    let ends = std::iter::successors(Some(path), |path| Some(path.split_once('/')?.1));
    Some(
        ends.filter_map(rv_maven_types::layout::parse_artifact_path)
            .collect(),
    )
}

/// The repository failure `err` reports, of a resolution or of its plugins'.
fn failed(err: &CliError) -> Option<&RepoError> {
    match err {
        CliError::WithHint { cause, .. } | CliError::OfflinePlugins(cause) => failed(cause),
        CliError::Repo(err) => Some(err),
        CliError::Resolve(err) => match err.cause() {
            ResolveError::Repo { source, .. } => Some(source),
            ResolveError::Plugin { error, .. } => match error.cause() {
                ResolveError::Repo { source, .. } => Some(source),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}
