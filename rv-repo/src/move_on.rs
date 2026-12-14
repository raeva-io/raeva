//! Why a repository search went on to the next repository, and whether a
//! later search with the same settings and metadata cache goes on the same
//! way. A check of raeva.lock that `raeva mvn` may take in place of its own
//! is recorded only when every move it made repeats.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::RepoError;

/// Why a search left a repository without its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveOn {
    /// A 404.
    Absent,
    /// A 401 or 403. One the metadata cache does not keep is also noted
    /// with [`unrepeated`].
    Refused,
    /// Offline, the metadata cache holds no copy.
    NotCached,
    /// A repository filter excludes the path.
    Filtered,
    /// The settings send the request nowhere: a blocked mirror, releases or
    /// snapshots disabled, a URL or origin they do not allow, a credential
    /// they cannot give.
    Excluded,
    /// Any other answer: a status other than 401, 403 and 404, an answer too
    /// large or unreadable, a refused redirect or address, a transport or
    /// I/O failure. The repository may answer otherwise next time.
    Failed,
}

/// What makes a later search go on the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeats {
    /// The metadata cache keeps the answer, or its absence.
    Cache,
    /// The settings alone decide it.
    Settings,
}

impl MoveOn {
    /// Why a search that failed with `error` left the repository.
    pub fn of(error: &RepoError) -> Self {
        match error.cause() {
            RepoError::NotFound(_) if error.is_filtered() => Self::Filtered,
            RepoError::NotFound(_) => Self::Absent,
            RepoError::Unauthorized { status, .. } if matches!(status.as_u16(), 401 | 403) => {
                Self::Refused
            }
            RepoError::OfflineNotCached(_) | RepoError::UnprovenMissingPom(_) => Self::NotCached,
            RepoError::BlockedMirror(_)
            | RepoError::ReleasesDisabled { .. }
            | RepoError::SnapshotsDisabled { .. }
            | RepoError::UntrustedRepoUrl(_)
            | RepoError::AmbiguousRepoOrigin(_)
            | RepoError::InvalidFileUrl(_)
            | RepoError::Url(_)
            | RepoError::NoTransport
            | RepoError::AuthSetup(_)
            | RepoError::Config(_) => Self::Excluded,
            _ => Self::Failed,
        }
    }

    /// What makes a later search go on the same way, `None` when nothing
    /// does.
    pub fn repeats(self) -> Option<Repeats> {
        match self {
            Self::Absent | Self::Refused | Self::NotCached => Some(Repeats::Cache),
            Self::Filtered | Self::Excluded => Some(Repeats::Settings),
            Self::Failed => None,
        }
    }
}

/// The moves this process made that do not repeat.
static UNREPEATED: AtomicU64 = AtomicU64::new(0);

/// Note that a search left a repository after `error`.
pub fn moved_on(error: &RepoError) {
    if MoveOn::of(error).repeats().is_none() {
        UNREPEATED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Note an answer a later search asks for again and may get otherwise,
/// which [`MoveOn::of`] cannot tell from the error: a 401 or 403 the
/// metadata cache does not keep, as one after a redirect, snapshot metadata
/// read on without.
pub fn unrepeated() {
    UNREPEATED.fetch_add(1, Ordering::SeqCst);
}

/// How many moves this process made so far that do not repeat
/// ([`moved_on`], [`unrepeated`]).
pub fn unrepeated_moves() -> u64 {
    UNREPEATED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::{MoveOn, Repeats};
    use crate::{RedirectRejectionKind, RepoError};

    fn status(code: u16) -> RepoError {
        RepoError::HttpStatus {
            status: reqwest::StatusCode::from_u16(code).unwrap(),
            url: "https://repo.example/a.pom".into(),
            redirected_to: None,
            retry_after: None,
        }
    }

    fn refused(code: u16) -> RepoError {
        RepoError::Unauthorized {
            status: reqwest::StatusCode::from_u16(code).unwrap(),
            url: "https://repo.example/a.pom".into(),
            redirected_to: None,
            sent: None,
            kept: false,
        }
    }

    /// Only a 404, a 401 or 403, an offline miss and what the settings
    /// decide repeat; every other answer a search goes on from does not.
    #[test]
    fn a_move_repeats_only_on_a_kept_answer_or_the_settings() {
        let cases = [
            (
                RepoError::NotFound("a.pom".to_string().into()),
                Some(Repeats::Cache),
            ),
            (refused(401), Some(Repeats::Cache)),
            (refused(403), Some(Repeats::Cache)),
            (refused(407), None),
            (
                RepoError::OfflineNotCached("a.pom".into()),
                Some(Repeats::Cache),
            ),
            (
                RepoError::BlockedMirror("maven-default-http-blocker".into()),
                Some(Repeats::Settings),
            ),
            (
                RepoError::ReleasesDisabled {
                    version: "1".into(),
                    reason: "repo".into(),
                },
                Some(Repeats::Settings),
            ),
            (status(400), None),
            (status(410), None),
            (status(500), None),
            (
                RepoError::TooLarge {
                    subject: "POM".into(),
                    limit: 1,
                    declared: Some(2),
                    setting: None,
                },
                None,
            ),
            (
                RepoError::RedirectRejected {
                    kind: RedirectRejectionKind::InsecureOrigin,
                    details: "hop".into(),
                    target: None,
                },
                None,
            ),
            (
                RepoError::NonGlobalAddress {
                    url: "https://repo.example/".into(),
                    addr: std::net::Ipv4Addr::new(10, 0, 0, 1).into(),
                },
                None,
            ),
            (RepoError::Io(std::io::Error::other("reset")), None),
            (RepoError::InvalidMetadata("not XML".into()), None),
            (
                RepoError::Retried {
                    attempts: 3,
                    error: Box::new(status(410)),
                },
                None,
            ),
        ];
        for (error, repeats) in cases {
            assert_eq!(MoveOn::of(&error).repeats(), repeats, "{error:?}");
        }
        let filtered = crate::Missing::filtered("a.pom".into());
        assert_eq!(MoveOn::of(&RepoError::NotFound(filtered)), MoveOn::Filtered);
    }
}
