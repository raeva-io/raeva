//! Maven repository client for Raeva.
//!
//! [`RepoClient`] fetches metadata, POMs, and artifacts with their checksum
//! sidecars, through the configured mirrors, proxies, and credentials, and
//! caches metadata and POMs in `metadata.db`. [`ensure_artifacts`] downloads
//! the artifacts a lockfile pins into the store. Bytes are verified against
//! the repository's checksum sidecar (unless missing sidecars are allowed)
//! and, where the lockfile has one, its pin before they enter the store.
//! [`RepositoryPolicy`] decides what a repository a POM declares may reach.
//!
//! This crate fetches and verifies; it does not resolve dependency graphs or
//! write the lockfile. Those are `rv-resolver` and `rv-lock`. Configuration
//! comes from an [`rv_config::Config`] the caller loads, including
//! [`rv_config::NetworkConfig::max_artifact_size`]. The one environment
//! variable read here is the one a bearer proxy names in its `token_env`
//! setting (see [`configured_proxies`]). rv-config reads `HTTPS_PROXY`,
//! `HTTP_PROXY` and `NO_PROXY` into [`rv_config::Config::proxies`], so they
//! take the same guarded path as configured proxies.

mod artifact;
mod auth;
mod client;
mod error;
mod fetch;
mod metadata;
mod mirror;
mod move_on;
mod ordered;
mod policy;
mod proxy;
mod repository;
mod repository_fallback;
mod restore;
mod routing;
mod transport;
mod unlike;

pub use artifact::ArtifactRequest;
pub use auth::{CredentialFile, SentCredential};
pub use client::{
    FetchArtifact, Fetched, Freshness, PomArrival, RepoClient, SnapshotResolution, announcing_poms,
};
pub use error::{ErrorClass, IntegritySource, Missing, RedirectRejectionKind, RepoError, Served};
#[cfg(any(test, feature = "testing"))]
pub use fetch::{CENTRAL_TEST_ENV, CONNECT_TIMEOUT_TEST_ENV};
pub use fetch::{
    FetchProgress, Heard, MAX_METADATA_SIZE, Unanswered, WAIT_TOLD, WrittenOff, guessing,
    requests_sent,
};
pub use metadata::{Metadata, MetadataReader, Snapshot, SnapshotCandidate, SnapshotVersion};
pub use mirror::{HTTP_BLOCKER_ID, listing_mirror};
pub use move_on::{MoveOn, Repeats, moved_on, unrepeated, unrepeated_moves};
pub use ordered::in_order;
pub use policy::{
    Admission, Declaration, Provenance, RepositoryPolicy, expression_id_refusal, layout_refusal,
    matched_mirror, mirror_serves, secret_id_refusal, secret_part_refusal, secret_url_refusal,
    shown_id,
};
pub use proxy::{TunnelAnswer, configured_proxies, proxy_credentials_refusal};
pub use repository::{Repository, fresh_secs, normalize_repo_url};
pub use repository_fallback::{RepositoryFallback, reason as failure_reason};
pub use restore::{
    DownloadResult, LockRepositorySelector, Rerouted, RestoreContext, admitted_routes,
    cache_pinned_pom, count_missing, ensure_artifacts, ensure_support_pom, index_restored,
    repository_for_package, rerouted, restore_complete, restore_needs_discovery, restore_pinned,
    seed_support_poms, select_lock_repository,
};
pub use routing::{
    RouteInfo, cache_scope_repository, cache_scope_update_policy, map_scope_urls,
    maven_mirrored_repository, mirrored_repository, mirrored_route, same_route,
    shareable_cache_scope,
};
pub use unlike::Unlike;
