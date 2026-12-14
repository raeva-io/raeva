use crate::{RepoError, Repository};

/// Failures encountered during one ordered repository search that should
/// warn if another repository serves the file.
#[derive(Default)]
pub struct RepositoryFallback(Vec<(Repository, Failure)>);

enum Failure {
    Authentication { status: u16, unset: String },
    Unavailable(String),
}

impl RepositoryFallback {
    /// Remember an auth refusal, or any failure the search passed over that
    /// may not repeat ([`crate::MoveOn::Failed`]), from the effective,
    /// post-mirror repository. Returns whether the failure is reported when
    /// another repository serves it: a refusal raeva kept from an earlier
    /// run was, by the run that met it, so it is not remembered again.
    pub fn failed(&mut self, repo: &Repository, error: &RepoError) -> bool {
        crate::moved_on(error);
        if error.is_kept_refusal() {
            return true;
        }
        let failure = if let Some(status @ (401 | 403)) = error.status_code() {
            let unset = match error.cause() {
                RepoError::Unauthorized {
                    sent: Some(sent), ..
                } => sent.unset_variables.join(","),
                _ => String::new(),
            };
            Failure::Authentication { status, unset }
        } else if crate::MoveOn::of(error) == crate::MoveOn::Failed
            && error.moves_to_next_repository()
        {
            Failure::Unavailable(reason(error))
        } else {
            return false;
        };
        self.0.push((repo.clone(), failure));
        true
    }

    /// Report a file served by the effective, post-mirror repository.
    pub fn served(&self, repo: &Repository, request: &crate::ArtifactRequest, file: String) {
        let coordinate = format!(
            "{}:{}:{}",
            request.group_id, request.artifact_id, request.version
        );
        self.served_for(repo, &coordinate, file);
    }

    /// [`Self::served`] for a file named by `coordinate` rather than one
    /// version's, such as a version listing.
    pub fn served_for(&self, repo: &Repository, coordinate: &str, file: String) {
        let serving_endpoint = endpoint(repo);
        for (skipped, failure) in &self.0 {
            // Compared unredacted: two mirrors may differ only in a path
            // secret that redaction hides.
            if same_endpoint(skipped, repo) {
                continue;
            }
            let skipped_endpoint = endpoint(skipped);
            let skipped = repository_name(skipped);
            let serving = repository_name(repo);
            match failure {
                Failure::Authentication { status, unset } => tracing::warn!(
                    sec_code = "AUTH_FALLBACK",
                    refusing_endpoint = skipped_endpoint.as_str(),
                    serving_endpoint = serving_endpoint.as_str(),
                    refusing = skipped.as_str(),
                    serving,
                    status,
                    unset_variables = (!unset.is_empty()).then_some(unset.as_str()),
                    file = file.as_str(),
                    coordinate,
                    "a later repository served a file after an authentication refusal"
                ),
                Failure::Unavailable(reason) => tracing::warn!(
                    sec_code = "REPOSITORY_FALLBACK",
                    skipped_endpoint,
                    serving_endpoint = serving_endpoint.as_str(),
                    skipped,
                    serving,
                    reason = reason.as_str(),
                    file = file.as_str(),
                    coordinate,
                    "a later repository served a file after a repository failed"
                ),
            }
        }
    }
}

/// The parsed base URL without credentials, so spellings of one endpoint
/// such as an uppercase host or the default port compare equal.
fn endpoint(repo: &Repository) -> String {
    repo.base_url().map_or_else(
        |_| rv_config::redact_repository_url(&repo.url),
        |url| rv_config::redacted_url(&url).to_string(),
    )
}

fn same_endpoint(a: &Repository, b: &Repository) -> bool {
    let bare = |repo: &Repository| {
        repo.base_url().ok().map(|mut url| {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url
        })
    };
    match (bare(a), bare(b)) {
        (Some(a), Some(b)) => a == b,
        _ => endpoint(a) == endpoint(b),
    }
}

pub(crate) fn repository_name(repo: &Repository) -> String {
    repo.id
        .clone()
        .unwrap_or_else(|| rv_config::redact_repository_url(&repo.url))
}

/// The reason a `REPOSITORY_FALLBACK` warning gives for `error`.
pub fn reason(error: &RepoError) -> String {
    if let Some(tls) = error.tls_cause() {
        return format!("TLS handshake failed: {tls}");
    }
    match error.cause() {
        RepoError::Http(http) if http.is_dns() => "host name did not resolve".to_string(),
        RepoError::Http(http) => rv_http::transient::transport_detail(http)
            .unwrap_or_else(|| "repository unreachable".to_string()),
        RepoError::TooLarge { .. } => "answer too large".to_string(),
        RepoError::RedirectRejected { kind, target, .. } => match target {
            Some(target) => format!("{}, to {target}", kind.summary()),
            None => kind.summary().to_string(),
        },
        RepoError::NonGlobalAddress { .. } => "address not public".to_string(),
        RepoError::InvalidMetadata(_) => "invalid metadata".to_string(),
        // Not its text, which may hold a path with a secret in it.
        RepoError::Io(io) => format!("I/O error: {}", io.kind()),
        _ => match error.status_code() {
            Some(status) => format!("HTTP {status}"),
            None => "repository failed".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrors_that_differ_in_a_masked_token_stay_apart() {
        for token in ["tokA-71", "tokB-72"] {
            rv_config::register_secret(token);
        }
        let a = Repository::new(
            Some("a".into()),
            "https://m.example/tokA-71/m2/",
            true,
            false,
        );
        let b = Repository::new(
            Some("b".into()),
            "https://m.example/tokB-72/m2/",
            true,
            false,
        );
        let a_again = Repository::new(None, "https://user@M.example:443/tokA-71/m2/", true, false);
        assert_eq!(
            rv_config::redact_secrets(&endpoint(&a)),
            rv_config::redact_secrets(&endpoint(&b))
        );
        assert!(!same_endpoint(&a, &b));
        assert!(same_endpoint(&a, &a_again));
    }

    #[test]
    /// Every status the search passes over is remembered, which leaves out
    /// those retried; a 404 is `RepoError::NotFound`, never this.
    fn every_status_but_a_retried_one_is_remembered() {
        let repo = Repository::new(Some("corp".into()), "https://corp.example/", true, false);
        for status in 400..=599 {
            let mut fallback = RepositoryFallback::default();
            let remembered = fallback.failed(
                &repo,
                &RepoError::HttpStatus {
                    status: reqwest::StatusCode::from_u16(status).unwrap(),
                    url: repo.url.clone(),
                    redirected_to: None,
                    retry_after: None,
                },
            );
            assert_eq!(
                remembered,
                !matches!(status, 429 | 502..=504),
                "HTTP {status}"
            );
        }
    }

    #[test]
    fn a_non_retried_server_failure_warns_when_another_repository_serves() {
        let skipped = Repository::new(Some("corp".into()), "https://corp.example/", true, false);
        let serving = Repository::new(
            Some("central".into()),
            "https://public.example/",
            true,
            false,
        );
        let log = rv_test_support::capture_warnings(|| {
            let mut fallback = RepositoryFallback::default();
            fallback.failed(
                &skipped,
                &RepoError::HttpStatus {
                    status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                    url: skipped.url.clone(),
                    redirected_to: None,
                    retry_after: None,
                },
            );
            fallback.served(
                &serving,
                &crate::ArtifactRequest::new("g", "a", "1"),
                "a.pom".into(),
            );
        });
        assert!(log.contains("REPOSITORY_FALLBACK"), "{log}");
        for expected in ["corp", "central", "g:a:1", "HTTP 500"] {
            assert!(log.contains(expected), "{log}");
        }
        assert!(!log.contains("AUTH_FALLBACK"), "{log}");
    }

    /// A repository whose certificate is not trusted, such as one behind a
    /// TLS-inspecting proxy whose root is not installed, is skipped like an
    /// unreachable one.
    #[tokio::test]
    async fn a_failed_tls_handshake_warns_when_another_repository_serves() {
        let (address, server) =
            rv_test_support::tls::reject_one_handshake(rv_test_support::tls::BAD_CERTIFICATE);
        let client = rv_http::client_builder().build().expect("client");
        let err = client
            .get(format!("https://{address}/"))
            .send()
            .await
            .expect_err("handshake must fail");
        server.join().expect("server");
        let skipped = Repository::new(
            Some("corp".into()),
            format!("https://{address}/"),
            true,
            false,
        );
        let serving = Repository::new(
            Some("central".into()),
            "https://public.example/",
            true,
            false,
        );
        let log = rv_test_support::capture_warnings(|| {
            let mut fallback = RepositoryFallback::default();
            assert!(fallback.failed(&skipped, &RepoError::Http(err)));
            fallback.served(
                &serving,
                &crate::ArtifactRequest::new("g", "a", "1"),
                "a.pom".into(),
            );
        });
        for expected in [
            "REPOSITORY_FALLBACK",
            "corp",
            "central",
            "TLS handshake failed",
        ] {
            assert!(log.contains(expected), "{log}");
        }
    }

    #[test]
    fn the_same_endpoint_is_not_a_fallback_even_under_another_id_or_policy() {
        let refusing = Repository::new(Some("corp".into()), "https://corp.example/", true, false);
        let serving = Repository::new(
            Some("alias".into()),
            "https://CORP.example:443/",
            false,
            true,
        );
        let log = rv_test_support::capture_warnings(|| {
            let mut fallback = RepositoryFallback::default();
            fallback.failed(
                &refusing,
                &RepoError::Unauthorized {
                    status: reqwest::StatusCode::UNAUTHORIZED,
                    url: refusing.url.clone(),
                    redirected_to: None,
                    sent: None,
                    kept: false,
                },
            );
            fallback.served(
                &serving,
                &crate::ArtifactRequest::new("g", "a", "1"),
                "a.pom".into(),
            );
        });
        assert!(!log.contains("AUTH_FALLBACK"), "{log}");
    }

    #[test]
    fn unnamed_endpoints_use_the_existing_url_redactor() {
        let refusing = Repository::new(
            None,
            "https://user:secret@corp.example/?token=secret",
            true,
            false,
        );
        let serving = Repository::new(None, "https://public.example/", true, false);
        let log = rv_test_support::capture_warnings(|| {
            let mut fallback = RepositoryFallback::default();
            fallback.failed(
                &refusing,
                &RepoError::Unauthorized {
                    status: reqwest::StatusCode::FORBIDDEN,
                    url: refusing.url.clone(),
                    redirected_to: None,
                    sent: None,
                    kept: false,
                },
            );
            fallback.served(
                &serving,
                &crate::ArtifactRequest::new("g", "a", "1"),
                "a.pom".into(),
            );
        });
        assert!(log.contains("AUTH_FALLBACK"), "{log}");
        assert!(log.contains(&rv_config::redact_url(&refusing.url)), "{log}");
        assert!(!log.contains("secret"), "{log}");
    }

    /// A refusal raeva kept from an earlier run counts as reported, and a
    /// later repository serving the file warns of nothing.
    #[test]
    fn a_kept_refusal_warns_of_nothing() {
        let refusing = Repository::new(Some("corp".into()), "https://corp.example/", true, false);
        let serving = Repository::new(
            Some("central".into()),
            "https://public.example/",
            true,
            false,
        );
        let log = rv_test_support::capture_warnings(|| {
            let mut fallback = RepositoryFallback::default();
            let reported = fallback.failed(
                &refusing,
                &RepoError::Unauthorized {
                    status: reqwest::StatusCode::UNAUTHORIZED,
                    url: refusing.url.clone(),
                    redirected_to: None,
                    sent: None,
                    kept: true,
                },
            );
            assert!(reported);
            fallback.served(
                &serving,
                &crate::ArtifactRequest::new("g", "a", "1"),
                "a.pom".into(),
            );
        });
        assert!(!log.contains("AUTH_FALLBACK"), "{log}");
    }
}
