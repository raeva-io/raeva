//! Where one request goes: the mirror that serves a repository and the
//! credentials sent to it, decided once per request.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use rv_config::MirrorConfig;

use crate::auth::{Auth, AuthStore};
use crate::error::{RepoError, Result};
use crate::mirror::MirrorSelector;
use crate::repository::{Repository, normalize_repo_url};

/// The destination of one request. Nothing downstream re-runs mirror
/// selection: running it again on an endpoint that is already a mirror URL
/// matches that mirror as a self-reference.
pub(crate) struct Route<'a> {
    pub(crate) origin: String,
    pub(crate) origin_id: Option<String>,
    pub(crate) endpoint: Repository,
    pub(crate) mirror: Option<MirrorConfig>,
    /// `origin \x1f endpoint \x1f id=<endpoint id>`. Keys the metadata and
    /// POM cache, so a wildcard mirror cannot serve one origin's rows to
    /// another, a changed mirror does not reuse rows fetched through the old
    /// one, and one URL under two ids, each with its own credential, keeps
    /// its answers apart.
    pub(crate) scope: String,
    auth_store: &'a AuthStore,
    /// The credential, with the credential generation it was picked under.
    auth: OnceLock<(Option<Auth>, u64)>,
    /// Whether Maven 3.9 fails the build on a request to the repository
    /// ([`crate::policy::backslash_in_port`]).
    fails_build: bool,
}

impl Route<'_> {
    /// The repository and mirror a pin mismatch names, with what the body
    /// is in place of the file when a server answered it: a local file is
    /// no answer of an access rule.
    pub(crate) fn served(&self, unlike: Option<crate::Unlike>) -> Box<crate::Served> {
        Box::new(crate::Served {
            repo_id: self.origin_id.clone(),
            repo_url: rv_config::redact_repository_url(&self.origin),
            mirror: (self.mirror.as_ref()).map(|_| rv_config::redact_url(&self.endpoint.url)),
            unlike: unlike.filter(|_| !self.endpoint.is_local()),
        })
    }

    /// The refusal of a body no checksum vouches for, at `path`, when the
    /// repository answered with something plainly not the file asked for.
    /// The flag that accepts a missing checksum file accepts only the file.
    pub(crate) fn refuse(&self, path: &str, unlike: Option<crate::Unlike>) -> Option<RepoError> {
        let page = self.served(unlike);
        page.unlike.is_some().then(|| RepoError::MissingChecksum {
            path: path.to_string(),
            page: Some(page),
        })
    }

    /// The route as the store records the files it serves, keyed as
    /// [`Self::scope`] is.
    pub(crate) fn served_route(&self) -> rv_store::ServedRoute {
        rv_store::ServedRoute {
            repo_url: self.origin.clone(),
            endpoint_url: self.endpoint.url.clone(),
            endpoint_id: self.endpoint.id.clone().unwrap_or_default(),
        }
    }

    /// The credential for `endpoint`, looked up on first use. A request that
    /// a cache answers never reads the credential sources. Every request
    /// reads it first, so a blocked mirror refuses them here.
    pub(crate) fn auth(&self) -> Result<Option<&Auth>> {
        if self.fails_build {
            return Err(RepoError::Config(format!(
                "the URL of repository '{}' has '\\' after its port, which Maven 3.9 reads as \
                 part of the port and fails the build on once it searches the repository",
                rv_maven_types::bounded(self.origin_id.as_deref().unwrap_or_default())
            )));
        }
        if let Some(mirror) = self.mirror.as_ref().filter(|mirror| mirror.blocked) {
            let name = mirror.id.clone();
            return Err(RepoError::BlockedMirror(
                name.unwrap_or_else(|| rv_config::redact_url(&mirror.url).to_string()),
            ));
        }
        if let Some((auth, _)) = self.auth.get() {
            return Ok(auth.as_ref());
        }
        let generation = self.auth_store.generation();
        let auth = self.auth_store.for_repository(&self.endpoint)?;
        Ok(self.auth.get_or_init(|| (auth, generation)).0.as_ref())
    }

    /// The credential a request on this route sends: the one it picked,
    /// once it has, though a project POM naming an origin since may give
    /// another route to it more. One URL under one id may send one as
    /// configured and none as a POM declares it, and a refusal or a
    /// download under one is no answer for the other.
    pub(crate) fn sends(&self) -> crate::auth::Sends {
        match self.auth.get() {
            Some((auth, _)) => crate::auth::Sends::of(auth.as_ref()),
            None => self.auth_store.sends(&self.endpoint),
        }
    }

    /// The credential generation a request that took `generation` before
    /// asking [`Self::auth`] went out under: the earlier of the two.
    pub(crate) fn picked_under(&self, generation: u64) -> u64 {
        (self.auth.get()).map_or(generation, |(_, at)| (*at).min(generation))
    }

    pub(crate) fn info(&self) -> RouteInfo {
        RouteInfo {
            endpoint: self.endpoint.clone(),
            mirror: self.mirror.clone(),
        }
    }
}

/// Where requests for a repository go, for callers that report it, such as
/// `raeva doctor` and resolution error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInfo {
    /// The repository that receives the requests: the mirror, or the
    /// repository itself. A mirror without its own id takes the repository's
    /// id only when it stays on the same origin.
    pub endpoint: Repository,
    /// The configured mirror that replaced the repository, if one did.
    pub mirror: Option<MirrorConfig>,
}

/// Mirror selection and credentials for every request of one client.
#[derive(Clone, Debug)]
pub(crate) struct Router {
    mirrors: MirrorSelector,
    auth: AuthStore,
    maven_39: bool,
    /// What [`Self::route`] decided for each repository, by what it reads
    /// of one: its id, URL, URL as declared and layout.
    decided: Arc<RwLock<HashMap<RouteKey, Decision>>>,
}

type RouteKey = (Option<String>, String, String, String);

/// The parts of a [`Route`] that only the [`RouteKey`] of its repository
/// decides.
#[derive(Clone, Debug)]
struct Decision {
    endpoint_id: Option<String>,
    endpoint_url: String,
    endpoint_declared_url: String,
    mirror: Option<MirrorConfig>,
    /// Whether a mirror of the configuration took the repository.
    redirected: bool,
    host_changed: bool,
    scope: String,
    fails_build: bool,
}

impl Router {
    pub(crate) fn from_config(config: &rv_config::Config) -> Result<Self> {
        Ok(Self {
            mirrors: MirrorSelector::from_config(config),
            auth: AuthStore::from_config(config)?,
            maven_39: config.lock.maven.mode() == rv_maven_types::MavenMode::Maven39,
            decided: Arc::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn new(mirrors: MirrorSelector, auth: AuthStore) -> Self {
        Self {
            mirrors,
            auth,
            maven_39: false,
            decided: Arc::default(),
        }
    }

    /// This router with the Maven 3.10 credential scope of `config`.
    pub(crate) fn with_credential_scope_of(mut self, config: &rv_config::Config) -> Self {
        self.auth = self.auth.with_credential_scope_of(config);
        self
    }

    pub(crate) fn auth_store(&self) -> &AuthStore {
        &self.auth
    }

    /// Decide where requests for `repo` go. Mirror selection runs here and
    /// nowhere else.
    pub(crate) fn route(&self, repo: &Repository) -> Route<'_> {
        let key = (
            repo.id.clone(),
            repo.url.clone(),
            repo.declared_url().to_string(),
            repo.layout().to_string(),
        );
        let decided = (self.decided.read())
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        let decision = match decided {
            Some(decision) => {
                if decision.redirected
                    && let Some(mirror) = &decision.mirror
                {
                    crate::mirror::log_redirect(
                        repo,
                        mirror,
                        &decision.endpoint_id,
                        decision.host_changed,
                    );
                }
                decision
            }
            None => {
                let decision = self.decide(repo);
                // A selection that may warn is made again for each request.
                if self.mirrors.selects_quietly() {
                    (self.decided.write())
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, decision.clone());
                }
                decision
            }
        };
        let mut endpoint = repo.clone();
        endpoint.set_endpoint(
            decision.endpoint_id,
            decision.endpoint_url,
            decision.endpoint_declared_url,
        );
        endpoint.set_descriptor(repo.descriptor() && decision.mirror.is_none());
        Route {
            origin: repo.url.clone(),
            origin_id: repo.id.clone(),
            endpoint,
            mirror: decision.mirror,
            scope: decision.scope,
            fails_build: decision.fails_build,
            auth_store: &self.auth,
            auth: OnceLock::new(),
        }
    }

    fn decide(&self, repo: &Repository) -> Decision {
        let (endpoint, mirror, host_changed, redirected) = self.mirrors.select(repo);
        let scope = cache_scope_key(rv_config::stored_repository(&repo.url), &endpoint);
        let fails_build = self.maven_39
            && mirror.is_none()
            && crate::policy::backslash_in_port(repo.declared_url());
        Decision {
            redirected,
            endpoint_declared_url: endpoint.declared_url().to_string(),
            endpoint_id: endpoint.id,
            endpoint_url: endpoint.url,
            mirror,
            host_changed,
            scope,
            fails_build,
        }
    }
}

/// Maven Central's two names: raeva's default and Maven 3.9's super POM's.
const CENTRAL: [&str; 2] = [
    "https://repo1.maven.org/maven2/",
    "https://repo.maven.apache.org/maven2/",
];

impl Router {
    /// The route of `route`'s repository under Central's other name, when
    /// Maven would take a file one fetched for the other. Its local
    /// repository records a download by the id of the repository that
    /// served it, the mirror's when one did, so a file fetched through
    /// either name serves the other under one id. Only one endpoint, or no
    /// credential either way, may be involved, so no credential's answer
    /// reaches another.
    pub(crate) fn central_twin(&self, route: &Route<'_>) -> Option<Route<'_>> {
        let other = match CENTRAL.iter().position(|url| *url == route.origin)? {
            0 => CENTRAL[1],
            _ => CENTRAL[0],
        };
        let twin = self.route(&Repository::new(
            route.origin_id.clone(),
            other,
            true,
            false,
        ));
        let same_endpoint = twin.endpoint.url == route.endpoint.url;
        let without_credential = || {
            [&twin, route]
                .iter()
                .all(|route| !(self.auth).has_credential(&route.endpoint))
        };
        (twin.endpoint.id.is_some()
            && twin.endpoint.id == route.endpoint.id
            && (same_endpoint || without_credential()))
        .then_some(twin)
    }
}

/// The repository that serves `repo` under `config`'s mirrors: the mirror,
/// with the id a request through it uses, or `repo` itself. Runs the same
/// selection as a request, without logging it, for callers that only label
/// files, such as `raeva export-m2` writing the repository ids Maven checks.
pub fn mirrored_repository(config: &rv_config::Config, repo: &Repository) -> Repository {
    crate::mirror::resolve_mirror(config.mirrors(), repo).0
}

/// The repository Maven routes `repo` through under its own settings:
/// the settings.xml mirrors, without config.toml's, which Maven does not
/// read.
pub fn maven_mirrored_repository(config: &rv_config::Config, repo: &Repository) -> Repository {
    crate::mirror::resolve_mirror(config.settings_mirrors(), repo).0
}

/// [`crate::RepoClient::served_route`] under `config`'s mirrors, for callers
/// without a client, with the endpoint URL normalized.
pub fn mirrored_route(config: &rv_config::Config, repo: &Repository) -> rv_store::ServedRoute {
    let endpoint = mirrored_repository(config, repo);
    rv_store::ServedRoute {
        repo_url: repo.url.clone(),
        endpoint_url: normalize_repo_url(&endpoint.url),
        endpoint_id: endpoint.id.unwrap_or_default(),
    }
}

/// Whether the stored route `stored` is `current`, a route a request takes
/// now: one id, and the repository and endpoint URLs each one repository
/// as `origins` records it ([`rv_lock::LockOrigins::same_repository`]). Restore,
/// export and the frozen check take a stored copy by this one rule.
pub fn same_route(
    origins: &rv_lock::LockOrigins,
    stored: &rv_store::ServedRoute,
    current: &rv_store::ServedRoute,
) -> bool {
    stored.endpoint_id == current.endpoint_id
        && origins.same_repository(
            rv_config::stored_repository(&stored.repo_url),
            rv_config::stored_repository(&current.repo_url),
        )
        && origins.same_repository(&stored.endpoint_url, &current.endpoint_url)
}

/// Build the metadata and POM cache scope for an `(origin, endpoint)` pair.
/// `\u{1f}` (unit separator) cannot appear in a URL, so the parts join
/// without an ambiguous boundary.
pub(crate) fn cache_scope_key(origin_url: &str, endpoint: &Repository) -> String {
    let id = endpoint.id.as_deref().unwrap_or_default();
    format!("{origin_url}\u{1f}{}\u{1f}id={id}", endpoint.url)
}

/// The repository URL a metadata cache scope starts with.
pub fn cache_scope_repository(scope: &str) -> &str {
    scope.split('\u{1f}').next().unwrap_or_default()
}

/// The update policy a metadata cache scope records; `None` for a scope
/// that records none.
pub fn cache_scope_update_policy(scope: &str) -> Option<rv_config::UpdatePolicy> {
    (scope.split('\u{1f}'))
        .find_map(|part| part.strip_prefix("update="))
        .and_then(rv_config::UpdatePolicy::parse)
}

/// Whether a metadata cache scope names its repositories without a
/// secret, so its rows may be copied to another home: no URL in it holds
/// one ([`rv_config::url_holds_secret`]), and it is no answer to a
/// credential, whose digest is taken under this home's key and means
/// nothing in another.
pub fn shareable_cache_scope(scope: &str) -> bool {
    !scope.chars().any(|c| c.is_control() && c != '\u{1f}')
        && scope.split('\u{1f}').all(|part| {
            if let Some(auth) = part.strip_prefix("auth=") {
                return auth == "none";
            }
            // `endpoint=<url>` names its URL after the `=`; a URL with a
            // query has its `=` after the `://`.
            let url = match part.split_once('=') {
                Some((name, value)) if !name.contains("://") => value,
                _ => part,
            };
            !url.contains("://") || !rv_config::url_holds_secret(url)
        })
}

/// `scope` with each part, or the value of a `name=value` part, replaced by
/// what `map` gives for it, as a seed names a mirror whose URL holds a
/// secret; `None` when `map` gives none for one. The repository id stays as
/// it is, though it may read as a URL.
pub fn map_scope_urls(scope: &str, map: impl Fn(&str) -> Option<String>) -> Option<String> {
    let parts: Option<Vec<String>> = (scope.split('\u{1f}'))
        .map(|part| match part.split_once('=') {
            Some(("id", _)) => Some(part.to_string()),
            Some((name, value)) if !name.contains("://") => {
                map(value).map(|value| format!("{name}={value}"))
            }
            _ => map(part),
        })
        .collect();
    Some(parts?.join("\u{1f}"))
}

#[cfg(test)]
mod tests {
    /// An id that reads as a URL is no URL to map.
    #[test]
    fn a_scope_keeps_its_id() {
        let scope = "https://repo.example/\u{1f}https://m.example/tok/\u{1f}id=https://id.example/";
        let mapped = super::map_scope_urls(scope, |url| {
            (url != "https://id.example/").then(|| url.replace("m.example/tok", "named"))
        });
        assert_eq!(
            mapped.as_deref(),
            Some("https://repo.example/\u{1f}https://named/\u{1f}id=https://id.example/")
        );
    }

    #[test]
    fn a_scope_with_a_credential_is_not_shareable() {
        use super::shareable_cache_scope as shareable;
        let scope = "https://repo.example/m2/\u{1f}https://mirror.example/\u{1f}id=central";
        assert!(shareable(scope));
        assert!(shareable(&format!(
            "{scope}\u{1f}endpoint=https://mirror.example/\u{1f}auth=none"
        )));
        assert!(!shareable(&format!(
            "{scope}\u{1f}endpoint=https://mirror.example/\u{1f}auth=0123abcd"
        )));
        assert!(!shareable(
            "https://user:secret@repo.example/\u{1f}https://repo.example/\u{1f}id="
        ));
        assert!(!shareable(
            "https://repo.example/\u{1f}endpoint=https://mirror.example/?token=x"
        ));
        assert!(!shareable("https://repo.example/\n\u{1f}id="));
        rv_config::register_stored_name("https://s9.example/tok-s9/", "s9");
        assert!(!shareable(
            "https://repo.example/\u{1f}https://s9.example/tok-s9/\u{1f}id=s"
        ));
    }

    use secrecy::{ExposeSecret, SecretString};

    use super::Router;
    use crate::auth::{Auth, AuthStore, Scheme};
    use crate::mirror::MirrorSelector;
    use crate::repository::Repository;

    fn bearer(id: Option<&str>, token: &str) -> rv_config::AuthConfig {
        let mut auth = rv_config::AuthConfig::new(id);
        auth.token = Some(SecretString::from(token.to_string()));
        auth
    }

    fn router(auth: &[rv_config::AuthConfig]) -> Router {
        Router::new(
            MirrorSelector::default(),
            AuthStore::from_auth_configs(auth).expect("auth"),
        )
    }

    fn token(auth: Option<&Auth>) -> Option<String> {
        auth.map(|auth| match &auth.scheme {
            Scheme::Bearer { token } => token.expose_secret().to_string(),
            Scheme::Basic { .. } => panic!("expected a bearer token"),
        })
    }

    /// A repository a dependency's POM declares is a descriptor repository
    /// only while no mirror replaces it, as in Maven, which sends a
    /// mirror its credential whoever declared what it mirrors.
    #[test]
    fn a_mirror_is_no_descriptor_repository() {
        let mut mirror = rv_config::MirrorConfig::new(Some("mirror"), "https://mirror.example/");
        mirror.mirror_of = vec!["mirrored".to_string()];
        let router = Router::new(
            MirrorSelector::from_mirrors(vec![mirror]),
            AuthStore::default(),
        );
        for (id, descriptor) in [("mirrored", false), ("plain", true)] {
            let mut repo =
                Repository::new(Some(id.to_string()), "https://repo.example/", true, false);
            repo.set_descriptor(true);
            assert_eq!(
                router.route(&repo).endpoint.descriptor(),
                descriptor,
                "{id}"
            );
        }
    }

    #[test]
    fn same_url_mirror_uses_the_mirrors_credential() {
        let mut mirror =
            rv_config::MirrorConfig::new(Some("mirror"), "https://repo.example/maven/");
        mirror.mirror_of = vec!["*".to_string()];
        let router = Router::new(
            MirrorSelector::from_mirrors(vec![mirror]),
            AuthStore::from_auth_configs(&[bearer(Some("mirror"), "mirror-token")]).unwrap(),
        );
        let repo = Repository::new(
            Some("original".to_string()),
            "https://repo.example/maven/",
            true,
            false,
        );
        let route = router.route(&repo);
        assert_eq!(
            token(route.auth().unwrap()).as_deref(),
            Some("mirror-token")
        );
        assert_eq!(route.endpoint.id.as_deref(), Some("mirror"));
        assert!(!route.endpoint.snapshots_enabled);
        assert!(route.mirror.is_some());
    }

    /// A repository declared with a mirror's own URL matches the mirror as
    /// a self-reference. An entry without an id that does not list it stays
    /// off that origin, though the mirror's own id-scoped credential applies.
    #[test]
    fn a_foreign_mirror_url_gets_only_its_own_credential() {
        let mut default = bearer(None, "corp-token");
        default.urls = vec!["https://nexus.corp/".to_string()];
        let cdn = bearer(Some("cdn"), "cdn-token");
        for (auth, id, url, expected) in [
            (
                vec![default.clone()],
                "cdn",
                "https://cdn.example/maven/",
                None,
            ),
            (
                vec![cdn, default.clone()],
                "cdn",
                "https://cdn.example/maven/",
                Some("cdn-token"),
            ),
            (
                vec![default],
                "internal",
                "https://nexus.corp/mirror/",
                Some("corp-token"),
            ),
        ] {
            let router = router(&auth);
            let route = router.route(&Repository::new(Some(id.to_string()), url, true, true));
            // A route looks up its credential once.
            for _ in 0..2 {
                let found = token(route.auth().expect("lookup"));
                assert_eq!(found.as_deref(), expected, "{id} {url}");
            }
            assert_eq!(router.auth_store().lookups(), 1);
        }
    }
}
