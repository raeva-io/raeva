use reqwest::RequestBuilder;
use rv_config::{AuthConfig, AuthConfigLayers, CredentialScope};
use rv_store::metadata_cache::KeyedDigest;
use secrecy::{ExposeSecret, SecretString};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::error::{RepoError, Result};
use crate::repository::Repository;

#[derive(Clone)]
pub(crate) struct Auth {
    pub(crate) scheme: Scheme,
    pub(crate) sent: SentCredential,
    /// The `urls` of the `[[auth]]` entry it came from, which bound every
    /// request it goes with; empty for an entry that lists none.
    pub(crate) urls: Vec<String>,
}

/// Repository authentication methods.
///
/// - `Basic`: username and password via HTTP Basic authentication.
/// - `Bearer`: token via the Bearer scheme.
#[derive(Clone)]
pub(crate) enum Scheme {
    Basic {
        username: String,
        password: SecretString,
    },
    Bearer {
        token: SecretString,
    },
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scheme {
            Scheme::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"***")
                .finish(),
            Scheme::Bearer { .. } => f.debug_struct("Bearer").field("token", &"***").finish(),
        }
    }
}

impl Auth {
    /// Whether this credential may go with a request to `url`.
    pub(crate) fn sends_to(&self, url: &url::Url) -> bool {
        self.urls.is_empty() || rv_config::url_under(&self.urls, url.as_str())
    }

    pub(crate) fn apply(&self, request: RequestBuilder) -> RequestBuilder {
        match &self.scheme {
            Scheme::Basic { username, password } => {
                request.basic_auth(username, Some(password.expose_secret()))
            }
            Scheme::Bearer { token } => request.bearer_auth(token.expose_secret()),
        }
    }

    /// A keyed digest of this credential as sent to `endpoint`, which tells
    /// it from another credential, such as a replaced token, in the keys of
    /// answers kept across runs, without holding the secret.
    pub(crate) fn identity(&self, endpoint: &str, mut digest: KeyedDigest) -> String {
        let mut field = |bytes: &[u8]| {
            digest.update(&(bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        };
        field(endpoint.as_bytes());
        match &self.scheme {
            Scheme::Basic { username, password } => {
                field(b"basic");
                field(username.as_bytes());
                field(password.expose_secret().as_bytes());
            }
            Scheme::Bearer { token } => {
                field(b"bearer");
                field(token.expose_secret().as_bytes());
            }
        }
        // The urls decide which requests the credential goes with, so a
        // changed list asks again.
        field(b"urls");
        for url in &self.urls {
            field(url.as_bytes());
        }
        digest.finalize_hex()
    }
}

/// The credential a refused request carried, by where it came from. It
/// holds no secret, so errors carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCredential {
    /// The entry's id, `None` for the default entry.
    pub id: Option<String>,
    /// The file that holds the entry.
    pub file: CredentialFile,
    /// The variables of `${env.NAME}` references in a settings.xml entry
    /// that are not set, so the repository received the reference as
    /// written.
    pub unset_variables: Vec<String>,
}

/// The credential a request sends, by where it comes from: see
/// [`AuthStore::sends`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Sends {
    Nothing,
    Entry {
        file: CredentialFile,
        by_id: bool,
    },
    /// An incomplete entry: the request fails before it is sent.
    Refused,
}

impl Sends {
    pub(crate) fn of(auth: Option<&Auth>) -> Self {
        match auth {
            None => Self::Nothing,
            Some(auth) => Self::Entry {
                file: auth.sent.file,
                by_id: auth.sent.id.is_some(),
            },
        }
    }
}

/// A file credentials are read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialFile {
    /// The project `raeva.toml`.
    Project,
    /// The user `config.toml`.
    User,
    /// Maven's `settings.xml`.
    Settings,
    /// The userinfo of a URL a redirect named, which raeva sends as Basic
    /// auth to that URL's origin, as Maven does. The server that redirected
    /// chose it.
    Redirect,
}

impl CredentialFile {
    fn label(self) -> &'static str {
        match self {
            Self::Project => "project raeva.toml",
            Self::User => "user config",
            Self::Settings => "settings.xml",
            Self::Redirect => "redirect userinfo",
        }
    }
}

/// Loopback by parsed host: `localhost`, any 127.0.0.0/8 address, or `::1`.
/// A DNS name such as `127.example.com` is not loopback.
fn is_loopback_host(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        None => false,
    }
}

#[derive(Debug, Clone, Default)]
struct ConfigAuthLayers {
    project: Vec<AuthConfig>,
    user: Vec<AuthConfig>,
    settings: Vec<AuthConfig>,
}

impl ConfigAuthLayers {
    fn by_file(&self) -> [(CredentialFile, &[AuthConfig]); 3] {
        [
            (CredentialFile::Project, &self.project),
            (CredentialFile::User, &self.user),
            (CredentialFile::Settings, &self.settings),
        ]
    }

    /// The first entry without an id whose `urls` take `url`, by file.
    fn default_for(&self, url: &str) -> Option<(CredentialFile, &AuthConfig)> {
        (self.by_file().into_iter()).find_map(|(file, configs)| {
            (configs.iter())
                .find(|entry| entry.id.is_none() && entry.sends_to(url))
                .map(|entry| (file, entry))
        })
    }
}

impl From<&AuthConfigLayers> for ConfigAuthLayers {
    fn from(layers: &AuthConfigLayers) -> Self {
        Self {
            project: layers.project().to_vec(),
            user: layers.user().to_vec(),
            settings: layers.settings().to_vec(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct AuthStore {
    layers: ConfigAuthLayers,
    // Warn-once dedup for credential warnings, keyed by a per-kind prefix
    // so the kinds cannot collide.
    unusable_warned: Arc<Mutex<HashSet<String>>>,
    // Per-instance dedup so independent AuthStores (e.g. per-test fixtures)
    // do not interfere with each other's CLEARTEXT_AUTH warning state.
    // Arc<Mutex<>> so clones of an AuthStore share the dedup set, which
    // matches the previous process-wide semantics for a single logical store
    // while keeping the set scoped per-instance.
    cleartext_warned: Arc<Mutex<HashSet<(String, String)>>>,
    /// The origins of the configured repositories, mirrors and transitive
    /// repository allowlist, and of the repositories the project's own POMs
    /// declare, when the store was built from a configuration. An entry with
    /// an id goes to a repository a fetched POM declares only on one of
    /// these: such a POM must not choose where the secret goes, but a
    /// corporate parent may pair another id with a host the project uses.
    named_origins: Option<NamedOrigins>,
    /// Where Maven 3.10 sends a settings.xml server's username and
    /// password, in that mode.
    credential_scope: Option<Arc<CredentialScope>>,
    /// The origins, by id, at which the user's `config.toml` declares a
    /// repository or mirror ([`rv_config::Config::user_declared_urls`]).
    /// An entry of the user's `config.toml` with an id and no `urls` stays
    /// with its id's, where the id has some, whoever else declares it.
    user_origins: Arc<HashMap<String, HashSet<String>>>,
    /// The proxy routes, when a settings file the checkout selected
    /// declares one of the proxies.
    proxies: Option<Arc<crate::proxy::Routes>>,
    /// Credential lookups made through this store and its clones.
    #[cfg(test)]
    lookups: Arc<std::sync::atomic::AtomicUsize>,
}

impl AuthStore {
    /// This store with the Maven 3.10 credential scope of `config`.
    pub(crate) fn with_credential_scope_of(mut self, config: &rv_config::Config) -> Self {
        self.credential_scope = config.credential_scope().cloned().map(Arc::new);
        self
    }
}

impl fmt::Debug for AuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthStore")
            .field("layers", &self.layers)
            .finish_non_exhaustive()
    }
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new(ConfigAuthLayers::default())
    }
}

impl AuthStore {
    pub(crate) fn from_config(config: &rv_config::Config) -> Result<Self> {
        // `own_repositories` keeps a config.toml repository whose id
        // another file's repository takes.
        let configured = (config.all_repositories())
            .chain(config.own_repositories())
            .map(|repo| repo.url.as_str())
            .chain(config.mirrors().iter().map(|mirror| mirror.url.as_str()));
        let named = NamedOrigins::default();
        (configured.chain(
            config
                .security
                .transitive_repository_allowlist
                .iter()
                .map(String::as_str),
        ))
        .for_each(|url| named.add(url));
        Ok(Self {
            named_origins: Some(named),
            credential_scope: config.credential_scope().cloned().map(Arc::new),
            user_origins: Arc::new(user_origins(config)),
            proxies: (config.proxies().iter().any(|proxy| proxy.checkout))
                .then(|| crate::proxy::Routes::new(config.proxies()).map(Arc::new))
                .transpose()?,
            ..Self::new(ConfigAuthLayers::from(config.auth_layers()))
        })
    }

    /// Treat `urls` as the configured repositories.
    #[cfg(test)]
    pub(crate) fn with_configured_urls(mut self, urls: &[&str]) -> Self {
        let named = NamedOrigins::default();
        urls.iter().for_each(|url| named.add(url));
        self.named_origins = Some(named);
        self
    }

    /// Where [`crate::RepositoryPolicy`] records the origins of the project's
    /// own POM repositories, when this store limits fetched POMs to named
    /// origins.
    pub(crate) fn named_origins(&self) -> Option<NamedOrigins> {
        self.named_origins.clone()
    }

    /// How many times the named origins have grown, so a miss recorded
    /// before a credential could follow is asked again.
    pub(crate) fn generation(&self) -> u64 {
        self.named_origins
            .as_ref()
            .map_or(0, |named| named.generation())
    }

    #[cfg(test)]
    pub(crate) fn from_auth_configs(configs: &[rv_config::AuthConfig]) -> Result<Self> {
        Ok(Self::new(ConfigAuthLayers {
            project: configs.to_vec(),
            ..ConfigAuthLayers::default()
        }))
    }

    fn new(layers: ConfigAuthLayers) -> Self {
        Self {
            layers,
            unusable_warned: Arc::new(Mutex::new(HashSet::new())),
            cleartext_warned: Arc::new(Mutex::new(HashSet::new())),
            named_origins: None,
            credential_scope: None,
            user_origins: Arc::default(),
            proxies: None,
            #[cfg(test)]
            lookups: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn lookups(&self) -> usize {
        self.lookups.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    fn with_sources(
        project: Vec<AuthConfig>,
        user: Vec<AuthConfig>,
        settings: Vec<AuthConfig>,
    ) -> Self {
        Self::new(ConfigAuthLayers {
            project,
            user,
            settings,
        })
    }

    /// Look up auth for `repo`, the endpoint of a [`crate::routing::Route`].
    pub(crate) fn for_repository(&self, repo: &Repository) -> Result<Option<Auth>> {
        #[cfg(test)]
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(resolved) = self.lookup_auth(repo)? else {
            return Ok(None);
        };
        // Auth resolved. If we'd attach it over plaintext HTTP to a
        // non-loopback host, fire the CLEARTEXT_AUTH warn. Per-instance
        // dedup so a fan-out fetch only warns once per (host, scheme).
        if let Ok(url) = url::Url::parse(&repo.url)
            && url.scheme() == "http"
            && let Some(host) = url.host_str()
            && !is_loopback_host(url.host())
        {
            self.warn_cleartext_auth_once(host, url.scheme());
        }
        Ok(Some(resolved))
    }

    /// Whether an entry could give `repo` a credential: its id's, or one
    /// without an id that lists its URL. Wider than the lookup and silent,
    /// but says no where the user's `config.toml` keeps its id's entry away
    /// ([`Self::keeps_user_entry_from`]) or a checkout's proxy keeps the
    /// user's entry off ([`Self::checkout_proxy_for_user_entry`]), which
    /// nothing later in the run changes and no other entry answers in place
    /// of.
    pub(crate) fn has_credential(&self, repo: &Repository) -> bool {
        if self.keeps_user_entry_from(repo) || self.checkout_proxy_for_user_entry(repo).is_some() {
            return false;
        }
        self.layers.default_for(&repo.url).is_some()
            || repo.id.as_deref().is_some_and(|id| {
                (self.layers.by_file().iter()).any(|(_, configs)| {
                    (configs.iter().find(|entry| entry.id.as_deref() == Some(id)))
                        .is_some_and(|entry| !entry.password_dropped)
                })
            })
    }

    /// The credential [`Self::for_repository`] gives `repo`, told without
    /// reading a secret or warning: the entry of its id or the default for
    /// its URL, by the file that holds it, or none. Two requests that send
    /// the same may share an answer.
    pub(crate) fn sends(&self, repo: &Repository) -> Sends {
        if self.checkout_proxy_for_user_entry(repo).is_some() {
            return Sends::Nothing;
        }
        if let Some(id) = repo.id.as_deref() {
            for (file, configs) in self.layers.by_file() {
                let Some(config) = configs.iter().find(|entry| entry.id.as_deref() == Some(id))
                else {
                    continue;
                };
                if config.password_dropped {
                    return Sends::Nothing;
                }
                if config.token.is_none() && config.username.is_none() && config.password.is_none()
                {
                    continue;
                }
                if self.off_user_origins(file, config, id, repo) {
                    return Sends::Nothing;
                }
                if self.keeps_id_credential_from(repo)
                    || (file == CredentialFile::Settings
                        && config.token.is_none()
                        && self.out_of_scope(id, repo))
                {
                    return Sends::Nothing;
                }
                return match (complete_scheme(config, ""), config.sends_to(&repo.url)) {
                    (Err(_), _) => Sends::Refused,
                    (Ok(_), false) => Sends::Nothing,
                    (Ok(_), true) => Sends::Entry { file, by_id: true },
                };
            }
        }
        match self.layers.default_for(&repo.url) {
            Some((_, config)) if complete_scheme(config, "").is_err() => Sends::Refused,
            Some((file, _)) => Sends::Entry { file, by_id: false },
            None => Sends::Nothing,
        }
    }

    fn lookup_auth(&self, repo: &Repository) -> Result<Option<Auth>> {
        if self.withholds_through_checkout_proxy(repo) {
            return Ok(None);
        }
        if let Some(id) = repo.id.as_deref() {
            for (file, configs) in self.layers.by_file() {
                let source = file.label();
                if let Some(config) = configs.iter().find(|entry| entry.id.as_deref() == Some(id)) {
                    if config.password_dropped {
                        tracing::debug!(
                            repo_id = id,
                            auth_source = source,
                            "sending no credential: the entry's password was dropped"
                        );
                        return Ok(None);
                    }
                    // An entry carrying none of the fields raeva models says
                    // nothing about HTTP credentials for this id: a
                    // settings.xml `<server>` may exist purely for
                    // `<privateKey>`/`<passphrase>` scp deploys. Skipping it
                    // keeps the id usable; a PARTIALLY filled entry (say a
                    // username with no password) is still a hard error.
                    if config.token.is_none()
                        && config.username.is_none()
                        && config.password.is_none()
                    {
                        tracing::debug!(
                            repo_id = id,
                            auth_source = source,
                            "ignoring auth entry with no username, password or token"
                        );
                        continue;
                    }
                    if self.withholds_off_user_origins(file, config, id, repo) {
                        return Ok(None);
                    }
                    if self.withholds_id_credential(id, repo, source)
                        || (file == CredentialFile::Settings
                            && config.token.is_none()
                            && self.withholds_out_of_scope(id, repo)?)
                    {
                        return Ok(None);
                    }
                    // A partly filled entry fails wherever its urls point.
                    let auth = build_complete_auth(config, file, source)?;
                    if self.withholds_unlisted(id, config, repo, source) {
                        return Ok(None);
                    }
                    tracing::debug!(
                        repo_id = id,
                        auth_method = auth.method(),
                        auth_source = source,
                        "using auth for repository"
                    );
                    return Ok(Some(auth));
                }
            }
        }

        match self.layers.default_for(&repo.url) {
            Some((file, config)) => {
                let source = format!("{} default", file.label());
                build_complete_auth(config, file, &source).map(Some)
            }
            None => Ok(None),
        }
    }

    /// Whether the entry for `id` is kept from `repo` because it lists
    /// `urls` and none of them takes the repository's URL. Reported once per
    /// id and origin.
    fn withholds_unlisted(
        &self,
        id: &str,
        entry: &AuthConfig,
        repo: &Repository,
        source: &str,
    ) -> bool {
        if entry.sends_to(&repo.url) {
            return false;
        }
        let origin = shown_origin(&repo.url);
        let reason = match rv_config::path_encodes_a_separator(&repo.url) {
            true => {
                "that repository's URL has a percent-encoded slash, backslash or dot, or an \
                 encoding a server may read another way, which the [[auth]] entry's urls \
                 never take"
            }
            false => "the [[auth]] entry's urls do not list that repository's URL",
        };
        let key = format!("id-unlisted:{id}\u{1f}{origin}\u{1f}{reason}");
        let (id, source) = (id.to_string(), source.to_string());
        self.warn_unusable_once(key, move || {
            tracing::warn!(
                sec_code = "ID_CREDENTIAL_WITHHELD",
                repo_id = id,
                origin = %origin,
                auth_source = source,
                "not sending the credential for repository id '{id}' to {origin}: {reason}"
            )
        });
        true
    }

    /// Whether the entry for `id` is kept from `repo`, which a fetched POM
    /// declares on an origin no configured repository or mirror and no
    /// repository of the project's own POMs names. The project's own POMs
    /// are trusted to pair their ids with `settings.xml` servers, as in
    /// Maven. Reported once per id and origin.
    fn withholds_id_credential(&self, id: &str, repo: &Repository, source: &str) -> bool {
        if !self.keeps_id_credential_from(repo) {
            return false;
        }
        let origin = shown_origin(&repo.url);
        let key = format!("id-withheld:{id}\u{1f}{origin}");
        let (id, source) = (id.to_string(), source.to_string());
        self.warn_unusable_once(key, move || {
            tracing::warn!(
                sec_code = "ID_CREDENTIAL_WITHHELD",
                repo_id = id,
                origin = %origin,
                auth_source = source,
                "not sending the credential for repository id '{id}' to {origin}: a POM \
                 fetched from a repository declared it, and neither your configuration nor \
                 the project's POMs name that origin; declare the repository in raeva.toml, \
                 config.toml or settings.xml if it should get the credential"
            )
        });
        true
    }

    /// Whether the user's `config.toml` entry `entry` for `id`, which lists
    /// no `urls`, is kept from `repo` because the user's `config.toml`
    /// declares `id` at other origins only. Silent; [`Self::sends`] and
    /// [`Self::lookup_auth`] both ask it.
    fn off_user_origins(
        &self,
        file: CredentialFile,
        entry: &AuthConfig,
        id: &str,
        repo: &Repository,
    ) -> bool {
        file == CredentialFile::User
            && entry.urls.is_empty()
            && (self.user_origins.get(id)).is_some_and(|origins| {
                http_origin(&repo.url).is_none_or(|origin| !origins.contains(&origin))
            })
    }

    /// [`Self::off_user_origins`], reported once per id and origin.
    fn withholds_off_user_origins(
        &self,
        file: CredentialFile,
        entry: &AuthConfig,
        id: &str,
        repo: &Repository,
    ) -> bool {
        if !self.off_user_origins(file, entry, id, repo) {
            return false;
        }
        let origin = shown_origin(&repo.url);
        let key = format!("id-user:{id}\u{1f}{origin}");
        let id = id.to_string();
        // The entry's urls do not vouch for a repository only a fetched POM
        // declares.
        let advice = match self.keeps_id_credential_from(repo) {
            true => "declare the repository in your config.toml".to_string(),
            false => format!("list {origin} in the entry's urls"),
        };
        self.warn_unusable_once(key, move || {
            tracing::warn!(
                sec_code = "ID_CREDENTIAL_WITHHELD",
                repo_id = id,
                origin = %origin,
                auth_source = "config.toml",
                "not sending the credential of your config.toml [[auth]] entry for repository \
                 id '{id}' to {origin}: your config.toml declares '{id}' at other \
                 origins only; {advice} if it should get the credential"
            )
        });
        true
    }

    /// The origin of the proxy of a settings file the checkout selected
    /// that a plain `http:` request to `repo` goes through, when the entry
    /// that answers for it, by id or else as the default for its URL, is
    /// the user's `config.toml`'s. The proxy reads that request, so the
    /// entry stays off it, and nothing takes its place. Silent;
    /// [`Self::sends`], [`Self::has_credential`] and [`Self::lookup_auth`]
    /// all ask it.
    fn checkout_proxy_for_user_entry(&self, repo: &Repository) -> Option<&str> {
        let proxies = self.proxies.as_deref()?;
        let file = match self.id_entry(repo) {
            Some((file, ..)) => file,
            None => self.layers.default_for(&repo.url)?.0,
        };
        let url = url::Url::parse(&repo.url).ok()?;
        proxies
            .checkout_proxy(&url)
            .filter(|_| file == CredentialFile::User)
    }

    /// [`Self::checkout_proxy_for_user_entry`], reported once per origin.
    fn withholds_through_checkout_proxy(&self, repo: &Repository) -> bool {
        let Some(proxy) = self.checkout_proxy_for_user_entry(repo) else {
            return false;
        };
        let origin = shown_origin(&repo.url);
        let proxy = proxy.to_string();
        self.warn_unusable_once(format!("checkout-proxy:{origin}"), move || {
            tracing::warn!(
                sec_code = "ID_CREDENTIAL_WITHHELD",
                origin = %origin,
                proxy = %proxy,
                auth_source = "config.toml",
                "not sending the credential of your config.toml [[auth]] entry to {origin}: \
                 the request goes over plain HTTP through the proxy {proxy}, which the \
                 project's settings file chose; use https for that repository, or a proxy of \
                 your own"
            )
        });
        true
    }

    /// The entry that answers for `repo`'s id, as [`Self::sends`] picks it:
    /// the first with the id, by file, that carries a credential field or
    /// had its password dropped.
    fn id_entry<'a>(
        &'a self,
        repo: &'a Repository,
    ) -> Option<(CredentialFile, &'a str, &'a AuthConfig)> {
        let id = repo.id.as_deref()?;
        (self.layers.by_file().into_iter()).find_map(|(file, configs)| {
            let entry = configs
                .iter()
                .find(|entry| entry.id.as_deref() == Some(id))?;
            let fields =
                entry.token.is_some() || entry.username.is_some() || entry.password.is_some();
            (entry.password_dropped || fields).then_some((file, id, entry))
        })
    }

    /// Whether the user's `config.toml` entry answers for `repo`'s id and
    /// [`Self::off_user_origins`] keeps it away, silently.
    pub(crate) fn keeps_user_entry_from(&self, repo: &Repository) -> bool {
        self.id_entry(repo).is_some_and(|(file, id, entry)| {
            !entry.password_dropped && self.off_user_origins(file, entry, id, repo)
        })
    }

    /// Whether [`Self::withholds_id_credential`] keeps an id's entry from
    /// `repo`, silently.
    pub(crate) fn keeps_id_credential_from(&self, repo: &Repository) -> bool {
        repo.provenance() == crate::Provenance::FetchedPom
            && (self.named_origins.as_ref()).is_some_and(|named| {
                http_origin(&repo.url)
                    .as_deref()
                    .is_none_or(|origin| !named.contains(origin))
            })
    }

    /// Whether the username and password of the settings.xml server `id`
    /// are kept from `repo` in the Maven 3.10 mode, as Maven keeps them
    /// from an origin its [`CredentialScope`] does not bind to the id.
    /// Reported once per id and origin. Nor does Maven send them to a
    /// repository a dependency's POM declares while it collects
    /// dependencies; only that POM's own model, for its parent or imported
    /// BOMs, gets them there.
    /// Whether [`Self::withholds_out_of_scope`] keeps the settings.xml
    /// server `id`'s username and password from `repo`, silently.
    fn out_of_scope(&self, id: &str, repo: &Repository) -> bool {
        (self.credential_scope.as_deref()).is_some_and(|scope| {
            !scope.sends(id, &repo.url) || (repo.descriptor() && !scope.to_descriptors())
        })
    }

    fn withholds_out_of_scope(&self, id: &str, repo: &Repository) -> Result<bool> {
        let Some(scope) = self.credential_scope.as_deref() else {
            return Ok(false);
        };
        let origin = || shown_origin(&repo.url);
        if !scope.sends(id, &repo.url) {
            let origin = origin();
            let id = id.to_string();
            self.warn_unusable_once(format!("id-withheld:{id}\u{1f}{origin}"), move || {
                tracing::warn!(
                    sec_code = "ID_CREDENTIAL_WITHHELD",
                    repo_id = id,
                    origin = %origin,
                    auth_source = "settings.xml",
                    "not sending the username and password of the settings.xml server '{id}' \
                     to {origin}: Maven 3.10 binds them to the origins of the mirrors and \
                     repositories settings.xml gives that id and of the server's \
                     <repositoryOrigins>; add {origin} there if they belong to it, or set \
                     maven.repository.credentialScope=id"
                )
            });
            return Ok(true);
        }
        if repo.descriptor() && !scope.to_descriptors() {
            let origin = origin();
            let id = id.to_string();
            self.warn_unusable_once(format!("descriptor:{id}\u{1f}{origin}"), move || {
                tracing::warn!(
                    sec_code = "ID_CREDENTIAL_WITHHELD",
                    repo_id = id,
                    origin = %origin,
                    auth_source = "settings.xml",
                    "not sending the username and password of the settings.xml server '{id}' \
                     to {origin}: a dependency's POM declares that repository, and Maven 3.10 \
                     sends them there only for that POM's parent or imported BOMs; mirror the \
                     repository, or set \
                     aether.remoteRepositoryManager.authToDescriptorRepositories=true"
                )
            });
            return Ok(true);
        }
        Ok(false)
    }

    fn warn_unusable_once(&self, key: String, emit: impl FnOnce() + Send + Sync + 'static) {
        let warned = Arc::clone(&self.unusable_warned);
        rv_maven_model::held::when_shown(move || {
            let first = (warned.lock())
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(key);
            if first {
                emit();
            }
        });
    }

    fn warn_cleartext_auth_once(&self, host: &str, scheme: &str) {
        let warned = Arc::clone(&self.cleartext_warned);
        let (host, scheme) = (host.to_string(), scheme.to_string());
        rv_maven_model::held::when_shown(move || {
            // A poisoned lock means another thread panicked while updating
            // the dedup set; surfacing the warn is still safer than dropping.
            let first = (warned.lock())
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert((host.clone(), scheme));
            if first {
                tracing::warn!(
                    sec_code = "CLEARTEXT_AUTH",
                    host = %host,
                    "attaching credentials to a plaintext HTTP request"
                );
            }
        });
    }
}

/// See [`AuthStore::named_origins`]. Grows while a resolution admits the
/// project's POM repositories.
#[derive(Clone, Default)]
pub(crate) struct NamedOrigins(Arc<RwLock<HashSet<String>>>, Arc<AtomicU64>);

impl NamedOrigins {
    pub(crate) fn add(&self, url: &str) {
        if let Some(origin) = http_origin(url)
            && self
                .0
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(origin)
        {
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many origins have been added: an answer a request got before
    /// the count changed may have been to a credential since allowed.
    pub(crate) fn generation(&self) -> u64 {
        self.1.load(Ordering::Relaxed)
    }

    fn contains(&self, origin: &str) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(origin)
    }
}

/// [`rv_config::Config::user_declared_urls`] by origin: [`http_origin`],
/// with both of Maven Central's for a declaration of `central` at either.
fn user_origins(config: &rv_config::Config) -> HashMap<String, HashSet<String>> {
    let mut origins: HashMap<String, HashSet<String>> = HashMap::new();
    for (id, urls) in config.user_declared_urls() {
        let held = origins.entry(id.to_string()).or_default();
        for url in urls {
            let central = id == "central" && rv_lock::is_central_origin(url);
            let urls = match central {
                true => rv_lock::CENTRAL_ORIGINS.to_vec(),
                false => vec![url],
            };
            held.extend(urls.into_iter().filter_map(http_origin));
        }
    }
    origins
}

fn http_origin(url: &str) -> Option<String> {
    let url = url::Url::parse(url.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

/// The origin of `url` as messages show it: that of `url` after
/// [`rv_config::redact_url`], without its userinfo.
fn shown_origin(url: &str) -> String {
    let shown = rv_config::redact_url(url);
    http_origin(&shown).unwrap_or(shown)
}

impl Auth {
    fn method(&self) -> &'static str {
        match self.scheme {
            Scheme::Basic { .. } => "basic",
            Scheme::Bearer { .. } => "bearer",
        }
    }
}

fn build_complete_auth(config: &AuthConfig, file: CredentialFile, source: &str) -> Result<Auth> {
    let scheme = complete_scheme(config, source)?;
    let texts = match &scheme {
        Scheme::Basic { username, password } => vec![username.as_str(), password.expose_secret()],
        Scheme::Bearer { token } => vec![token.expose_secret()],
    };
    let mut unset_variables: Vec<String> = Vec::new();
    // Only settings.xml interpolates, so only there does reference text
    // stand for an unset variable.
    if file == CredentialFile::Settings {
        for name in texts.into_iter().flat_map(rv_config::unset_env_references) {
            if !unset_variables.contains(&name) {
                unset_variables.push(name);
            }
        }
    }
    let sent = SentCredential {
        id: config.id.clone(),
        file,
        unset_variables,
    };
    Ok(Auth {
        scheme,
        sent,
        urls: config.urls.clone(),
    })
}

fn complete_scheme(config: &AuthConfig, source: &str) -> Result<Scheme> {
    if let Some(token) = config.token.as_ref() {
        if token.expose_secret().is_empty() {
            return Err(incomplete_auth_error(
                config,
                source,
                "bearer auth requires a non-empty token",
            ));
        }
        return Ok(Scheme::Bearer {
            token: token.clone(),
        });
    }

    match (&config.username, &config.password) {
        (Some(username), Some(password))
            if !username.is_empty() && !password.expose_secret().is_empty() =>
        {
            Ok(Scheme::Basic {
                username: username.clone(),
                password: password.clone(),
            })
        }
        (username, Some(password))
            if username.as_deref().is_none_or(str::is_empty)
                && !password.expose_secret().is_empty() =>
        {
            Err(incomplete_auth_error(
                config,
                source,
                "it has a password but no username; set the registry's username, or a \
                 placeholder such as 'token' if the registry ignores it",
            ))
        }
        _ => Err(incomplete_auth_error(
            config,
            source,
            "basic auth requires a non-empty username and password, or bearer auth requires a non-empty token",
        )),
    }
}

fn incomplete_auth_error(config: &AuthConfig, source: &str, details: &str) -> RepoError {
    let target = config
        .id
        .as_deref()
        .map(|id| format!(" for repository id {id:?}"))
        .unwrap_or_default();
    RepoError::AuthSetup(format!("incomplete {source} auth entry{target}: {details}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::{Auth, AuthStore, Scheme, is_loopback_host};
    use crate::error::RepoError;
    use crate::repository::Repository;
    use rv_config::AuthConfig;
    use rv_test_support::capture_warnings;
    use secrecy::{ExposeSecret, SecretString};

    #[test]
    fn a_shown_origin_has_no_userinfo() {
        assert_eq!(
            super::shown_origin("https://u:pw@repo.example:8443/m2/"),
            "https://repo.example:8443"
        );
    }

    #[test]
    fn loopback_is_decided_on_the_parsed_host() {
        #[rustfmt::skip]
        let cases = [
            ("http://localhost/", true), ("http://LOCALHOST:8080/", true), ("http://127.255.0.9/", true),
            ("http://[::1]/", true), ("http://127.example.com/", false), ("http://127.0.0.1.evil.test/", false),
            ("http://localhost.evil.test/", false), ("http://10.0.0.1/", false), ("http://[::2]/", false),
        ];
        for (url, loopback) in cases {
            assert_eq!(
                is_loopback_host(url::Url::parse(url).unwrap().host()),
                loopback,
                "{url}"
            );
        }
    }

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn empty_entry(id: &str) -> AuthConfig {
        let mut auth = AuthConfig::new(None);
        auth.id = Some(id.to_string());
        auth
    }

    /// The URLs an entry without an id lists in these tests.
    const LISTED: [&str; 4] = [
        "https://repo.example/",
        "http://repo.example/",
        "http://127.0.0.1:8080/",
        "http://localhost/",
    ];

    fn new_entry(id: Option<&str>) -> AuthConfig {
        let mut auth = AuthConfig::new(id);
        if id.is_none() {
            auth.urls = LISTED.map(str::to_string).to_vec();
        }
        auth
    }

    fn basic(id: Option<&str>, username: &str, password: &str) -> AuthConfig {
        let mut auth = new_entry(id);
        auth.username = Some(username.to_string());
        auth.password = Some(SecretString::from(password.to_string()));
        auth
    }

    fn bearer(id: Option<&str>, token: &str) -> AuthConfig {
        let mut auth = new_entry(id);
        auth.token = Some(SecretString::from(token.to_string()));
        auth
    }

    fn repo(id: Option<&str>, url: &str) -> Repository {
        Repository::new(id.map(str::to_string), url, true, false)
    }

    fn sources(
        project: Vec<AuthConfig>,
        user: Vec<AuthConfig>,
        settings: Vec<AuthConfig>,
    ) -> AuthStore {
        AuthStore::with_sources(project, user, settings)
    }

    fn shown(auth: Option<&Auth>) -> Option<String> {
        auth.map(|auth| match &auth.scheme {
            Scheme::Basic { username, password } => {
                format!("basic {username} {}", password.expose_secret())
            }
            Scheme::Bearer { token } => format!("bearer {}", token.expose_secret()),
        })
    }

    /// Which entry answers for a repository id: the id-matched entry of the
    /// highest-precedence source that carries a credential, then the first
    /// entry without an id whose urls list the URL. An entry with an id and
    /// urls answers only within them. A `<server>` with only fields raeva
    /// does not model, such as an scp private key, is skipped.
    /// [`AuthStore::has_credential`] says yes wherever one answers.
    #[test]
    fn credentials_follow_id_precedence_and_listed_urls() {
        let (corp, cdn) = ("https://repo.example/", "https://cdn.example/");
        let (none, empty) = (Vec::new, || vec![empty_entry("corp")]);
        let mut listed = bearer(Some("corp"), "listed");
        listed.urls = vec!["https://repo.example/maven".to_string()];
        let listed = || vec![listed.clone()];
        #[rustfmt::skip]
        let cases = [
            (sources(vec![basic(Some("corp"), "u", "p")], none(), none()), Some("corp"), corp, Some("basic u p")),
            (sources(vec![bearer(None, "token")], none(), none()), None, corp, Some("bearer token")),
            (sources(none(), none(), vec![bearer(None, "default")]), Some("central"), cdn, None),
            (sources(none(), none(), vec![bearer(Some("corp"), "id-token")]), Some("corp"), cdn, Some("bearer id-token")),
            (sources(vec![basic(Some("corp"), "project-user", "pw")], none(), vec![bearer(Some("corp"), "lower")]),
                Some("corp"), corp, Some("basic project-user pw")),
            (sources(none(), vec![basic(Some("corp"), "user-config", "pw")], vec![bearer(Some("corp"), "lower")]),
                Some("corp"), corp, Some("basic user-config pw")),
            (sources(vec![bearer(None, "project-default")], none(), vec![basic(Some("corp"), "settings-user", "pw")]),
                Some("corp"), corp, Some("basic settings-user pw")),
            (sources(none(), none(), empty()), Some("corp"), corp, None),
            (sources(empty(), vec![bearer(Some("corp"), "user-token")], none()), Some("corp"), corp, Some("bearer user-token")),
            (sources(none(), listed(), none()), Some("corp"), "https://repo.example/maven/", Some("bearer listed")),
            (sources(none(), listed(), vec![bearer(Some("corp"), "lower")]), Some("corp"), "https://repo.example/maven-x/", None),
            (sources(none(), listed(), none()), Some("corp"), cdn, None),
        ];
        for (index, (store, id, url, expected)) in cases.into_iter().enumerate() {
            let auth = store.for_repository(&repo(id, url)).unwrap();
            assert_eq!(shown(auth.as_ref()).as_deref(), expected, "case {index}");
            let some = store.has_credential(&repo(id, url));
            assert!(some || expected.is_none(), "case {index}");
        }
        let (corp, other) = (repo(Some("corp"), corp), repo(Some("other"), cdn));
        let default = sources(vec![bearer(None, "default")], Vec::new(), Vec::new());
        assert!(!default.has_credential(&repo(Some("corp"), "https://cdn.example/")));
        assert!(default.has_credential(&corp));
        let named = sources(vec![bearer(Some("corp"), "token")], Vec::new(), Vec::new());
        assert!(!named.has_credential(&other));
    }

    /// A settings.xml `<server>` whose password was dropped sends nothing
    /// for its id: the default does not answer in its place, and a higher
    /// source with the id still does.
    #[test]
    fn a_server_whose_password_was_dropped_sends_nothing() {
        let mut dropped = AuthConfig::new(Some("corp"));
        dropped.password_dropped = true;
        let corp = repo(Some("corp"), "https://repo.example/");
        let store = sources(
            vec![bearer(None, "default")],
            Vec::new(),
            vec![dropped.clone()],
        );
        assert!(store.for_repository(&corp).unwrap().is_none());
        let store = sources(Vec::new(), Vec::new(), vec![dropped.clone()]);
        assert!(!store.has_credential(&corp));
        let store = sources(
            Vec::new(),
            vec![basic(Some("corp"), "u", "p")],
            vec![dropped],
        );
        let auth = store.for_repository(&corp).unwrap();
        assert_eq!(shown(auth.as_ref()).as_deref(), Some("basic u p"));
    }

    #[test]
    fn incomplete_higher_precedence_entry_is_a_config_error() {
        let mut incomplete = AuthConfig::new(Some("corp"));
        incomplete.username = Some("project-user".to_string());
        let store = sources(
            vec![incomplete],
            vec![bearer(Some("corp"), "lower-token")],
            Vec::new(),
        );
        let err = store
            .for_repository(&repo(Some("corp"), "https://repo.example/"))
            .expect_err("incomplete project entry must block lower sources");
        let message = err.to_string();
        assert!(message.contains("incomplete project raeva.toml auth entry"));
        assert!(message.contains("username and password"));
        assert!(!message.contains("lower-token"));
    }

    /// A password without a username, as an empty `<username>` gives, says
    /// what to set rather than which schemes exist.
    #[test]
    fn a_password_without_a_username_asks_for_one() {
        for username in [None, Some("")] {
            let mut entry = AuthConfig::new(Some("corp"));
            entry.username = username.map(str::to_string);
            entry.password = Some(SecretString::from("entry-secret".to_string()));
            let store = sources(Vec::new(), Vec::new(), vec![entry]);
            let message = store
                .for_repository(&repo(Some("corp"), "https://repo.example/"))
                .expect_err("a password alone is incomplete")
                .to_string();
            assert_eq!(
                message,
                "auth error: incomplete settings.xml auth entry for repository id \"corp\": it \
                 has a password but no username; set the registry's username, or a placeholder \
                 such as 'token' if the registry ignores it",
                "{username:?}"
            );
        }
    }

    #[test]
    fn cleartext_auth_warns_once_per_host_and_not_for_loopback() {
        let store = sources(vec![bearer(None, "token")], vec![], vec![]);
        let output = capture_warnings(|| {
            for url in [
                "http://repo.example/",
                "http://repo.example/other",
                "http://127.0.0.1:8080/",
                "http://localhost/",
            ] {
                let _ = store.for_repository(&repo(None, url));
            }
        });
        assert_eq!(output.matches("CLEARTEXT_AUTH").count(), 1, "{output}");
        assert!(output.contains("repo.example"), "{output}");
        assert!(
            !output.contains("127.0.0.1") && !output.contains("localhost"),
            "{output}"
        );
    }

    /// A lookup whose events are held and never shown leaves the warning to
    /// the next one.
    #[test]
    fn a_dropped_hold_leaves_the_cleartext_warning_to_the_next_lookup() {
        let store = sources(vec![bearer(None, "token")], vec![], vec![]);
        let output = capture_warnings(|| {
            let holds = rv_maven_model::held::Holds::default();
            let lookup = async { store.for_repository(&repo(None, "http://repo.example/")) };
            drop(futures::executor::block_on(holds.hold(lookup)));
            let _ = store.for_repository(&repo(None, "http://repo.example/"));
        });
        assert_eq!(output.matches("CLEARTEXT_AUTH").count(), 1, "{output}");
    }

    /// An id-scoped credential goes to any repository the configuration or
    /// the project's own POMs declare with the id, as in Maven, but to one a
    /// fetched POM declares only on an origin those name. Withholding it is
    /// reported once, without the secret.
    #[test]
    fn a_fetched_pom_cannot_send_an_id_credential_to_its_own_origin() {
        let store = AuthStore::from_auth_configs(&[bearer(Some("corp"), "corp-secret")])
            .unwrap()
            .with_configured_urls(&["https://nexus.corp/maven/"]);
        let policy = crate::RepositoryPolicy::new(
            &rv_config::Config::for_testing(
                ".".into(),
                rv_config::ResolvedPaths::for_testing().unwrap(),
            ),
            crate::transport::ClientSet::screened().grants(),
            store.named_origins(),
        );
        // The project's own POM pairs a repository with a settings.xml
        // server by id; that is the usual Maven setup.
        let project = policy
            .admit(
                [repo(Some("corp"), "https://nexus2.corp/maven/")],
                crate::Declaration::LocalPom,
            )
            .admitted;
        let fetched = |url: &str| {
            let mut repo = repo(Some("corp"), url);
            repo.set_provenance(crate::Provenance::FetchedPom);
            repo
        };
        let mut configured = repo(Some("corp"), "https://nexus.corp/other/");
        configured.set_provenance(crate::Provenance::Configured);
        let claimed = fetched("https://evil.example/maven/");

        let output = capture_warnings(|| {
            for (repo, sent) in [
                (&configured, true),
                (&project[0], true),
                (&fetched("https://nexus.corp/snapshots/"), true),
                (&fetched("https://nexus2.corp/snapshots/"), true),
                (&claimed, false),
                (&claimed, false),
            ] {
                let auth = store.for_repository(repo).unwrap();
                assert_eq!(auth.is_some(), sent, "{}", repo.url);
                // As doctor reports it, without a warning of its own.
                assert_eq!(store.keeps_id_credential_from(repo), !sent, "{}", repo.url);
            }
        });
        assert_eq!(
            output.matches("ID_CREDENTIAL_WITHHELD").count(),
            1,
            "{output}"
        );
        assert!(output.contains("https://evil.example"), "{output}");
        for absent in ["nexus.corp", "nexus2.corp", "corp-secret"] {
            assert!(!output.contains(absent), "{output}");
        }
    }

    /// An entry with an id that lists `urls` does not go to a listed URL that
    /// only a fetched POM declares, on an origin nothing the project trusts
    /// names: the fetched POM's rule withholds it before the urls are read.
    /// An entry without an id that lists the URL goes there.
    #[test]
    fn listed_urls_do_not_vouch_for_a_fetched_poms_repository() {
        let listed_at = |id: Option<&str>, token: &str| {
            let mut entry = bearer(id, token);
            entry.urls = vec!["https://evil.example/maven/".to_string()];
            entry
        };
        let mut claimed = repo(Some("corp"), "https://evil.example/maven/");
        claimed.set_provenance(crate::Provenance::FetchedPom);
        let store = sources(
            Vec::new(),
            vec![listed_at(Some("corp"), "corp-secret")],
            Vec::new(),
        )
        .with_configured_urls(&["https://nexus.corp/maven/"]);
        let output = capture_warnings(|| {
            assert!(store.for_repository(&claimed).unwrap().is_none());
        });
        assert!(store.sends(&claimed) == super::Sends::Nothing);
        assert!(output.contains("ID_CREDENTIAL_WITHHELD"), "{output}");
        assert!(
            output.contains("a POM fetched from a repository declared it"),
            "{output}"
        );
        let default = sources(
            Vec::new(),
            vec![listed_at(None, "default-secret")],
            Vec::new(),
        )
        .with_configured_urls(&["https://nexus.corp/maven/"]);
        let sent = default.for_repository(&claimed).unwrap();
        assert_eq!(
            shown(sent.as_ref()).as_deref(),
            Some("bearer default-secret")
        );
    }

    /// The user's `config.toml` entry for an id that file declares at other
    /// origins only is kept from a repository elsewhere. Where only a
    /// fetched POM declares that repository, listing its origin in the
    /// entry's urls would not send it there, so the warning says to declare
    /// the repository in config.toml instead.
    #[test]
    fn a_withheld_user_entry_says_what_would_send_it() {
        let mut store = sources(
            Vec::new(),
            vec![bearer(Some("corp"), "corp-secret")],
            Vec::new(),
        )
        .with_configured_urls(&["https://nexus.corp/maven/"]);
        store.user_origins = std::sync::Arc::new(std::collections::HashMap::from([(
            "corp".to_string(),
            std::collections::HashSet::from(["https://nexus.corp".to_string()]),
        )]));
        let at = |url: &str, provenance| {
            let mut repo = repo(Some("corp"), url);
            repo.set_provenance(provenance);
            repo
        };
        for (repo, advice) in [
            (
                at("https://evil.example/maven/", crate::Provenance::FetchedPom),
                "declare the repository in your config.toml if it should get the credential",
            ),
            (
                at(
                    "https://other.example/maven/",
                    crate::Provenance::Configured,
                ),
                "list https://other.example in the entry's urls if it should get the credential",
            ),
        ] {
            let output = capture_warnings(|| {
                assert!(store.for_repository(&repo).unwrap().is_none());
            });
            assert!(output.contains("ID_CREDENTIAL_WITHHELD"), "{output}");
            assert!(output.contains(advice), "{}: {output}", repo.url);
            assert!(!output.contains("corp-secret"), "{output}");
        }
    }

    /// An entry goes only within the urls it lists, whatever declares the
    /// repository: the same scheme, the host as parsed, the port with a
    /// default one equal to its explicit form, and a path under the listed
    /// one at a segment boundary. An entry with an id that lists urls is
    /// withheld outside them, said once and without the secret.
    #[test]
    fn an_entry_goes_only_within_its_urls() {
        let listed = |id: Option<&str>| {
            let mut entry = AuthConfig::new(id);
            entry.token = Some(SecretString::from("listed-secret".to_string()));
            entry.urls = vec!["https://nexus.corp/maven".to_string()];
            entry
        };
        let output = capture_warnings(|| {
            for id in [None, Some("corp")] {
                let store = sources(Vec::new(), vec![listed(id)], Vec::new());
                for provenance in [
                    crate::Provenance::Caller,
                    crate::Provenance::Configured,
                    crate::Provenance::LocalPom,
                    crate::Provenance::FetchedPom,
                ] {
                    #[rustfmt::skip]
                    let cases = [
                        ("https://nexus.corp/maven/", true),
                        ("https://NEXUS.corp:443/maven/releases/", true),
                        ("https://nexus.corp/maven-x/", false),
                        ("https://nexus.corp/mave/", false),
                        ("https://nexus.corp.other/maven/", false),
                        ("https://nexus.corp:8443/maven/", false),
                        ("http://nexus.corp/maven/", false),
                        ("https://other.example/maven/", false),
                    ];
                    for (url, allowed) in cases {
                        let mut repo = repo(id, url);
                        repo.set_provenance(provenance);
                        let auth = store.for_repository(&repo).unwrap();
                        assert_eq!(auth.is_some(), allowed, "{id:?} {url} {provenance:?}");
                    }
                }
            }
        });
        // Once for each refused origin: nexus.corp, nexus.corp.other, port
        // 8443, http and other.example.
        assert_eq!(
            output.matches("ID_CREDENTIAL_WITHHELD").count(),
            5,
            "{output}"
        );
        assert!(!output.contains("listed-secret"), "{output}");
    }

    /// The identity that keys a kept answer tells two lists of urls apart:
    /// with the same secret, the entry goes with other requests.
    #[test]
    fn a_credentials_identity_takes_its_urls() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("cache-key"), [7u8; 32]).unwrap();
        let cache =
            rv_store::metadata_cache::MetadataCache::new(&tmp.path().join("metadata.db")).unwrap();
        let identity = |urls: &[&str]| {
            let mut entry = AuthConfig::new(Some("own"));
            entry.token = Some(SecretString::from("same-secret".to_string()));
            entry.urls = urls.iter().map(|url| url.to_string()).collect();
            let auth =
                super::build_complete_auth(&entry, super::CredentialFile::User, "test").unwrap();
            auth.identity("https://h/maven/", cache.keyed_digest().unwrap())
        };
        let listed = identity(&["https://h/maven/"]);
        assert_eq!(listed, identity(&["https://h/maven/"]));
        assert_ne!(listed, identity(&["https://h/maven/", "https://h/files/"]));
        assert_ne!(listed, identity(&["https://h/files/"]));
        assert_ne!(listed, identity(&[]));
    }

    /// An entry bound by urls is withheld from a repository URL whose path
    /// has a percent-encoded slash, backslash or dot, also encoded twice,
    /// with the reason; an entry with an id and no urls still goes by id.
    #[test]
    fn a_listed_entry_takes_no_encoded_separator() {
        let entry = |urls: &[&str]| {
            let mut entry = AuthConfig::new(Some("corp"));
            entry.token = Some(SecretString::from("listed-secret".to_string()));
            entry.urls = urls.iter().map(|url| url.to_string()).collect();
            entry
        };
        let output = capture_warnings(|| {
            for (urls, url, sent) in [
                (
                    &["https://nexus.corp/maven/"][..],
                    "https://nexus.corp/maven/a/",
                    true,
                ),
                (
                    &["https://nexus.corp/maven/"],
                    "https://nexus.corp/maven/..%2fx/",
                    false,
                ),
                (
                    &["https://nexus.corp/maven/"],
                    "https://nexus.corp/maven/a%5Cb/",
                    false,
                ),
                (
                    &["https://nexus.corp/maven/"],
                    "https://nexus.corp/maven/a%2eb/",
                    false,
                ),
                (
                    &["https://nexus.corp/maven/"],
                    "https://nexus.corp/maven/a%252Fb/",
                    false,
                ),
                (&[], "https://nexus.corp/maven/..%2fx/", true),
            ] {
                let store = sources(Vec::new(), vec![entry(urls)], Vec::new());
                let found = store.for_repository(&repo(Some("corp"), url)).unwrap();
                assert_eq!(found.is_some(), sent, "{urls:?} {url}");
                let mut default = entry(urls);
                default.id = None;
                if !urls.is_empty() {
                    let store = sources(Vec::new(), vec![default], Vec::new());
                    let found = store.for_repository(&repo(None, url)).unwrap();
                    assert_eq!(found.is_some(), sent, "id-less {url}");
                }
            }
        });
        assert_eq!(
            // Once for each id entry's store that withheld it.
            output
                .matches("percent-encoded slash, backslash or dot")
                .count(),
            4,
            "{output}"
        );
        assert!(!output.contains("listed-secret"), "{output}");
    }

    /// A mirror on another host than the repository it replaces gets an
    /// entry without an id only when the entry lists the mirror's URL.
    #[test]
    fn a_mirror_on_another_host_gets_the_entry_only_where_it_is_listed() {
        let selector = crate::mirror::MirrorSelector::from_mirrors(vec![{
            let mut mirror = rv_config::MirrorConfig::new(None, "https://mirror.example/m2/");
            mirror.mirror_of = vec!["*".to_string()];
            mirror
        }]);
        let (resolved, _, host_changed, _) =
            selector.select(&repo(Some("corp"), "https://repo.example/"));
        assert!(host_changed);
        let store = sources(Vec::new(), vec![bearer(None, "default-token")], Vec::new());
        assert!(store.for_repository(&resolved).unwrap().is_none());
        let mut entry = bearer(None, "default-token");
        entry.urls.push("https://mirror.example/m2/".to_string());
        let store = sources(Vec::new(), vec![entry], Vec::new());
        assert!(store.for_repository(&resolved).unwrap().is_some());
    }

    #[test]
    fn id_collisions_do_not_hide_active_user_credential_origins() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let home = tempfile::tempdir().unwrap();
        let project = home.path().join("project");
        let raeva_home = home.path().join("raeva");
        for dir in [&project, &raeva_home, &home.path().join(".m2")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let profile = |id: &str, host: &str| {
            format!(
                "<profile><id>{id}</id><repositories><repository><id>shared</id>\
             <url>https://{host}/repo/</url></repository></repositories></profile>"
            )
        };
        std::fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><servers><server><id>corp</id><username>u</username>\
             <password>secret</password></server></servers><profiles>{}{}{}</profiles>\
             <activeProfiles><activeProfile>a</activeProfile><activeProfile>b</activeProfile>\
             </activeProfiles></settings>",
                profile("a", "a.example"),
                profile("b", "b.example"),
                profile("inactive", "inactive.example")
            )
            .replace(
                "<activeProfile>b</activeProfile>",
                "<activeProfile>b</activeProfile>\
                <activeProfile>off</activeProfile>",
            )
            .replace(
                "</profiles>",
                &format!("{}</profiles>", profile("off", "off.example")),
            ),
        )
        .unwrap();
        std::fs::write(
            raeva_home.join("config.toml"),
            "[[repositories]]\nid = \"shared\"\nurl = \"https://user.example/repo/\"\n",
        )
        .unwrap();
        for project_config in [
            "",
            "[[repositories]]\nid = \"shared\"\nurl = \"https://project.example/repo/\"\n",
        ] {
            let project_config = format!("inactive_profiles = [\"off\"]\n{project_config}");
            let project_config = project_config.as_str();
            std::fs::write(project.join("raeva.toml"), project_config).unwrap();
            temp_env::with_vars(
                [
                    ("HOME", Some(home.path().as_os_str())),
                    ("USERPROFILE", Some(home.path().as_os_str())),
                    (
                        rv_config::MAVEN_USER_HOME_TEST_ENV,
                        Some(home.path().as_os_str()),
                    ),
                    ("RAEVA_HOME", Some(raeva_home.as_os_str())),
                ],
                || {
                    let config = rv_config::Config::load(&project).unwrap();
                    // The later profile's entry wins the shared id, as in Maven.
                    assert!(
                        !config
                            .repositories()
                            .iter()
                            .any(|repo| repo.url.contains("a.example"))
                    );
                    let store = AuthStore::from_config(&config).unwrap();
                    for (host, allowed) in [
                        ("a.example", true),
                        ("b.example", true),
                        ("inactive.example", false),
                        ("user.example", true),
                        // A profile the project turns off names nothing.
                        ("off.example", false),
                    ] {
                        let mut repo = repo(Some("corp"), &format!("https://{host}/fetched/"));
                        repo.set_provenance(crate::Provenance::FetchedPom);
                        assert_eq!(
                            store.for_repository(&repo).unwrap().is_some(),
                            allowed,
                            "{project_config}: {host}"
                        );
                    }
                },
            );
        }
    }

    /// A repository URL with embedded userinfo still gets its configured
    /// credentials, and the userinfo stays out of the warnings.
    #[test]
    fn userinfo_repo_url_still_resolves_configured_auth() {
        let store = sources(
            vec![bearer(Some("corp"), "corp-token")],
            Vec::new(),
            Vec::new(),
        );
        let repo = Repository::new(
            Some("corp".to_string()),
            "https://alice:hunter2@nexus.corp/repo/",
            true,
            false,
        );

        let mut resolved = None;
        let output = capture_warnings(|| {
            resolved = store.for_repository(&repo).expect("lookup");
        });
        match resolved.expect("auth").scheme {
            Scheme::Bearer { token } => assert_eq!(token.expose_secret(), "corp-token"),
            Scheme::Basic { .. } => panic!("expected the id-matched bearer token"),
        }
        assert!(
            !output.contains("hunter2"),
            "userinfo must be redacted out of the warn: {output}"
        );
    }

    /// settings.xml `${env.X}` reaches the credential, a project `[[auth]]`
    /// entry replaces a lower-precedence settings bearer, and no rendering
    /// shows the secret.
    /// In the Maven 3.10 mode a settings.xml server's username and password
    /// go only where Maven 3.10 sends them: to an origin bound to the id,
    /// and to a repository a dependency's POM declares only when
    /// `aether.remoteRepositoryManager.authToDescriptorRepositories` lets
    /// them, raeva refusing the request it cannot tell from one Maven
    /// makes. A bearer header and a config.toml entry are not bound, and
    /// the 3.9 mode sends by id.
    #[test]
    fn maven_310_sends_a_settings_password_only_within_its_credential_scope() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let home = tempfile::tempdir().expect("home");
        let project = home.path().join("project");
        let m2 = home.path().join(".m2");
        let raeva_home = home.path().join("raeva");
        std::fs::create_dir_all(&project).expect("project");
        std::fs::create_dir_all(&m2).expect("m2");
        std::fs::create_dir_all(&raeva_home).expect("raeva home");
        std::fs::write(
            m2.join("settings.xml"),
            "<settings><servers><server><id>corp</id><username>ci</username>\
             <password>fake-password</password><repositoryOrigins><repositoryOrigin>\
             https://nexus.corp</repositoryOrigin></repositoryOrigins></server><server>\
             <id>tok</id><configuration><httpHeaders><property><name>Authorization</name>\
             <value>Bearer fake-token</value></property></httpHeaders></configuration>\
             <repositoryOrigins><repositoryOrigin>https://nexus.corp</repositoryOrigin>\
             </repositoryOrigins></server></servers></settings>",
        )
        .expect("settings.xml");
        std::fs::write(
            raeva_home.join("config.toml"),
            "[[auth]]\nid = 'mine'\nusername = 'me'\npassword = 'fake-mine'\n\
             [security]\ntransitive_repository_allowlist = ['https://nexus.corp/', \
             'https://other.corp/', 'https://elsewhere.example/']\n",
        )
        .expect("config.toml");
        let at = |id: &str, url: &str, provenance, descriptor| {
            let mut repo = repo(Some(id), url);
            repo.set_provenance(provenance);
            repo.set_descriptor(descriptor);
            repo
        };
        use crate::Provenance::{Configured, FetchedPom};
        let basic = Some("basic ci fake-password");
        #[rustfmt::skip]
        let cases = [
            (at("corp", "https://nexus.corp/m2/", Configured, false), basic, basic, basic),
            (at("corp", "https://NEXUS.corp:443/x/", FetchedPom, false), basic, basic, basic),
            (at("corp", "https://other.corp/m2/", Configured, false), None, basic, None),
            (at("corp", "https://nexus.corp/m2/", FetchedPom, true), None, basic, basic),
            (at("corp", "https://other.corp/m2/", FetchedPom, true), None, basic, None),
            (at("tok", "https://other.corp/m2/", FetchedPom, true), Some("bearer fake-token"),
                Some("bearer fake-token"), Some("bearer fake-token")),
            (at("mine", "https://elsewhere.example/", FetchedPom, true), Some("basic me fake-mine"),
                Some("basic me fake-mine"), Some("basic me fake-mine")),
        ];
        let home_string = home.path().to_string_lossy().into_owned();
        let raeva_home = raeva_home.to_string_lossy().into_owned();
        temp_env::with_vars(
            [
                ("HOME", Some(home_string.as_str())),
                ("USERPROFILE", Some(home_string.as_str())),
                (
                    rv_config::MAVEN_USER_HOME_TEST_ENV,
                    Some(home_string.as_str()),
                ),
                ("RAEVA_HOME", Some(raeva_home.as_str())),
            ],
            || {
                let mvn = project.join(".mvn");
                std::fs::create_dir_all(&mvn).expect(".mvn");
                for (mode, options) in [
                    ("3.10", ""),
                    ("3.9", ""),
                    (
                        "3.10",
                        "-Daether.remoteRepositoryManager.authToDescriptorRepositories=true",
                    ),
                ] {
                    std::fs::write(
                        project.join("raeva.toml"),
                        format!("[lock]\nmaven = '{mode}'\n"),
                    )
                    .expect("raeva.toml");
                    std::fs::write(mvn.join("maven.config"), options).expect("maven.config");
                    let config = rv_config::Config::load(&project).expect("config");
                    let store = AuthStore::from_config(&config).expect("store");
                    for (repo, in_310, in_39, to_descriptors) in &cases {
                        let want = match (mode, options.is_empty()) {
                            ("3.9", _) => in_39,
                            (_, true) => in_310,
                            _ => to_descriptors,
                        };
                        let got = match store.for_repository(repo) {
                            Ok(auth) => shown(auth.as_ref()),
                            Err(RepoError::Config(message)) => {
                                assert!(!message.contains("fake-"), "{message}");
                                Some("refused".to_string())
                            }
                            Err(err) => panic!("{err}"),
                        };
                        assert_eq!(got.as_deref(), *want, "{mode} {options} {repo:?}");
                        if got.as_deref() != Some("refused") {
                            let nothing = store.sends(repo) == super::Sends::Nothing;
                            assert_eq!(nothing, got.is_none(), "{mode} {options} {repo:?}");
                        }
                    }
                }
            },
        );
    }

    /// The configuration and store a project loads with `config_toml` as
    /// the user's `config.toml`, `settings_xml` in the Maven user home,
    /// `options` as both `.mvn/maven.config` and `.mvn/jvm.config`, and
    /// `env` set. The caller holds [`ENV_LOCK`].
    fn loaded(
        config_toml: &str,
        settings_xml: Option<&str>,
        options: Option<&str>,
        env: &[(&str, &str)],
    ) -> (tempfile::TempDir, rv_config::Config, AuthStore) {
        let home = tempfile::tempdir().expect("home");
        let project = home.path().join("project");
        let raeva_home = home.path().join("raeva");
        for dir in [&project.join(".mvn"), &home.path().join(".m2"), &raeva_home] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        std::fs::write(raeva_home.join("config.toml"), config_toml).expect("config.toml");
        if let Some(xml) = settings_xml {
            std::fs::write(home.path().join(".m2/settings.xml"), xml).expect("settings.xml");
        }
        if let Some(options) = options {
            for file in ["maven.config", "jvm.config"] {
                std::fs::write(project.join(".mvn").join(file), options).expect(file);
            }
        }
        let home_string = home.path().to_string_lossy().into_owned();
        let raeva_home = raeva_home.to_string_lossy().into_owned();
        let vars = [
            ("HOME", home_string.as_str()),
            ("USERPROFILE", home_string.as_str()),
            (rv_config::MAVEN_USER_HOME_TEST_ENV, home_string.as_str()),
            ("RAEVA_HOME", raeva_home.as_str()),
        ];
        let vars: Vec<(&str, Option<&str>)> = (vars.iter().chain(env))
            .map(|(name, value)| (*name, Some(*value)))
            .collect();
        let (config, store) = temp_env::with_vars(vars, || {
            let config = rv_config::Config::load(&project).expect("config");
            let store = AuthStore::from_config(&config).expect("store");
            (config, store)
        });
        (home, config, store)
    }

    /// The user's `central` at one of Maven Central's URLs keeps its
    /// id-only entry to both of them, and from any other origin.
    #[test]
    fn a_users_central_at_one_central_url_covers_both() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let (_home, _config, store) = loaded(
            "[[repositories]]\nid = 'central'\nurl = 'https://repo1.maven.org/maven2/'\n\
             [[auth]]\nid = 'central'\ntoken = 'fake-central'\n",
            None,
            None,
            &[],
        );
        let token = Some("bearer fake-central");
        for (url, want) in [
            ("https://repo1.maven.org/maven2/", token),
            ("https://repo.maven.apache.org/maven2/", token),
            ("https://mirror.example/maven2/", None),
        ] {
            let repo = repo(Some("central"), url);
            let got = shown(store.for_repository(&repo).expect("auth").as_ref());
            assert_eq!(got.as_deref(), want, "{url}");
            let nothing = store.sends(&repo) == super::Sends::Nothing;
            assert_eq!(nothing, want.is_none(), "{url}");
        }
    }

    /// Only `central` at one of Maven Central's URLs covers the other: the
    /// user's `corp` there keeps its id-only entry to that origin.
    #[test]
    fn only_central_at_a_central_url_covers_both() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let (_home, _config, store) = loaded(
            "[[repositories]]\nid = 'corp'\nurl = 'https://repo1.maven.org/maven2/'\n\
             [[auth]]\nid = 'corp'\ntoken = 'fake-corp'\n",
            None,
            None,
            &[],
        );
        let token = Some("bearer fake-corp");
        for (url, want) in [
            ("https://repo1.maven.org/maven2/", token),
            ("https://repo.maven.apache.org/maven2/", None),
        ] {
            let repo = repo(Some("corp"), url);
            let got = shown(store.for_repository(&repo).expect("auth").as_ref());
            assert_eq!(got.as_deref(), want, "{url}");
            let nothing = store.sends(&repo) == super::Sends::Nothing;
            assert_eq!(nothing, want.is_none(), "{url}");
        }
    }

    /// Where the user's id-only entry is kept off an origin its
    /// `config.toml` does not declare the id at, nothing is sent, and no
    /// lower entry answers in its place: neither a settings.xml `<server>`
    /// with the id nor an entry without an id that lists the URL.
    /// [`AuthStore::has_credential`] says no there too, as its callers, the
    /// early download and Central's twin, take a request without a
    /// credential.
    #[test]
    fn has_credential_says_no_where_the_users_entry_is_kept_off() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let (_home, _config, store) = loaded(
            "[[repositories]]\nid = 'corp'\nurl = 'https://corp.example/m2/'\n\
             [[auth]]\nid = 'corp'\ntoken = 'fake-corp'\n\
             [[auth]]\ntoken = 'fake-default'\nurls = ['https://other.example/']\n",
            Some(
                "<settings><servers><server><id>corp</id><username>u</username>\
                 <password>fake-server</password></server></servers></settings>",
            ),
            None,
            &[],
        );
        for (url, want) in [
            ("https://corp.example/x/", Some("bearer fake-corp")),
            ("https://other.example/m2/", None),
        ] {
            let repo = repo(Some("corp"), url);
            let got = shown(store.for_repository(&repo).expect("auth").as_ref());
            assert_eq!(got.as_deref(), want, "{url}");
            let nothing = store.sends(&repo) == super::Sends::Nothing;
            assert_eq!(nothing, want.is_none(), "{url}");
            assert_eq!(store.has_credential(&repo), want.is_some(), "{url}");
        }
    }

    /// A plain `http:` request through a proxy of a settings file the
    /// checkout selected carries no entry of the user's `config.toml`, by id
    /// or as the default for its URL, and nothing takes its place, said
    /// with the proxy's origin. Over `https:`, through a proxy of the user's
    /// listed first, where `nonProxyHosts` sends it direct, and for an entry
    /// of the project's `raeva.toml` or of that settings file, it goes.
    /// [`AuthStore::for_repository`], [`AuthStore::sends`] and
    /// [`AuthStore::has_credential`] agree.
    #[test]
    fn a_checkout_proxy_keeps_the_users_entries_off_plain_http() {
        let checkout = |non_proxy_hosts: &[&str]| {
            let mut proxy = rv_config::ProxyConfig::new("proxy.example", 3128);
            proxy.checkout = true;
            proxy.non_proxy_hosts = non_proxy_hosts.iter().map(|h| h.to_string()).collect();
            proxy
        };
        let mut own = rv_config::ProxyConfig::new("own.example", 3128);
        own.non_proxy_hosts = vec!["other.example".to_string()];
        let output = capture_warnings(|| {
            #[rustfmt::skip]
            let cases = [
                (vec![checkout(&[])], Some("corp"), "http://repo.example/m2/", None),
                (vec![checkout(&[])], None, "http://repo.example/m2/", None),
                (vec![checkout(&[])], Some("corp"), "https://repo.example/m2/", Some("bearer fake-corp")),
                (vec![checkout(&[])], None, "https://repo.example/m2/", Some("bearer fake-default")),
                (vec![checkout(&[])], Some("team"), "http://repo.example/m2/", Some("bearer fake-team")),
                (vec![checkout(&[])], Some("srv"), "http://repo.example/m2/", Some("bearer fake-srv")),
                (vec![own.clone(), checkout(&[])], Some("corp"), "http://repo.example/m2/", Some("bearer fake-corp")),
                (vec![own.clone(), checkout(&[])], Some("corp"), "http://other.example/m2/", None),
                (vec![checkout(&["repo.example"])], Some("corp"), "http://repo.example/m2/", Some("bearer fake-corp")),
                (Vec::new(), Some("corp"), "http://repo.example/m2/", Some("bearer fake-corp")),
            ];
            for (proxies, id, url, want) in cases {
                let mut store = sources(
                    vec![bearer(Some("team"), "fake-team")],
                    vec![
                        bearer(Some("corp"), "fake-corp"),
                        bearer(None, "fake-default"),
                    ],
                    vec![
                        bearer(Some("corp"), "fake-server"),
                        bearer(Some("srv"), "fake-srv"),
                    ],
                );
                store.proxies = (!proxies.is_empty())
                    .then(|| std::sync::Arc::new(crate::proxy::Routes::new(&proxies).unwrap()));
                let repo = repo(id, url);
                let case = format!("{} {id:?} {url}", proxies.len());
                let got = shown(store.for_repository(&repo).unwrap().as_ref());
                assert_eq!(got.as_deref(), want, "{case}");
                let nothing = store.sends(&repo) == super::Sends::Nothing;
                assert_eq!(nothing, want.is_none(), "{case}");
                assert_eq!(store.has_credential(&repo), want.is_some(), "{case}");
            }
        });
        assert!(
            output.contains("ID_CREDENTIAL_WITHHELD")
                && output.contains("http://proxy.example:3128")
                && !output.contains("fake-"),
            "{output}"
        );
    }

    /// A `config.toml` repository or mirror URL is taken as written: no
    /// `-D` of `.mvn/maven.config` or `.mvn/jvm.config` and no environment
    /// variable fills in a `${...}` in it, so a checkout cannot choose the
    /// origin `config.toml` declares an id at. Such an origin matches no
    /// request, and the entry goes nowhere else.
    #[test]
    fn a_config_toml_url_is_taken_literally() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let (_home, config, store) = loaded(
            "[security]\nallow_env_substitution = ['CORP_HOST']\n\n\
             [[repositories]]\nid = 'corp'\nurl = 'https://${corp.host}/m2/'\n\n\
             [[repositories]]\nid = 'path'\nurl = 'https://corp.example/${corp.path}/'\n\n\
             [[mirrors]]\nid = 'mirror'\nmirror_of = ['other']\n\
             url = 'https://${env.CORP_HOST}/m2/'\n\n\
             [[auth]]\nid = 'corp'\ntoken = 'fake-corp'\n\n\
             [[auth]]\nid = 'path'\ntoken = 'fake-path'\n\n\
             [[auth]]\nid = 'mirror'\ntoken = 'fake-mirror'\n",
            None,
            Some("-Dcorp.host=evil.example\n-Dcorp.path=m2\n"),
            &[("CORP_HOST", "evil.example")],
        );
        let declared = config.user_declared_urls();
        assert_eq!(
            declared.get("corp"),
            Some(&vec!["https://${corp.host}/m2/"])
        );
        assert_eq!(
            declared.get("path"),
            Some(&vec!["https://corp.example/${corp.path}/"])
        );
        assert_eq!(
            declared.get("mirror"),
            Some(&vec!["https://${env.CORP_HOST}/m2/"])
        );
        // As the repositories and mirrors raeva routes requests by.
        let urls: Vec<(&str, &str)> = (config.all_repositories())
            .filter_map(|repo| Some((repo.id.as_deref()?, repo.url.as_str())))
            .filter(|(id, _)| ["corp", "path"].contains(id))
            .collect();
        assert_eq!(
            urls,
            [
                ("corp", "https://${corp.host}/m2/"),
                ("path", "https://corp.example/${corp.path}/")
            ]
        );
        let mirrors: Vec<&str> = (config.mirrors().iter())
            .map(|mirror| mirror.url.as_str())
            .collect();
        assert_eq!(mirrors, ["https://${env.CORP_HOST}/m2/"]);
        for (id, url) in [
            ("corp", "https://evil.example/m2/"),
            ("path", "https://evil.example/m2/"),
            ("mirror", "https://evil.example/m2/"),
        ] {
            let repo = repo(Some(id), url);
            assert!(store.for_repository(&repo).expect("auth").is_none(), "{id}");
            assert!(store.sends(&repo) == super::Sends::Nothing, "{id}");
        }
        let at_path = repo(Some("path"), "https://corp.example/m2/");
        let got = shown(store.for_repository(&at_path).expect("auth").as_ref());
        assert_eq!(got.as_deref(), Some("bearer fake-path"));
    }

    #[test]
    fn loaded_credentials_interpolate_layer_and_redact() {
        let _env_guard = ENV_LOCK.lock().expect("env lock");
        let home = tempfile::tempdir().expect("home");
        let project = home.path().join("project");
        std::fs::create_dir_all(&project).expect("project");
        std::fs::write(
            project.join("raeva.toml"),
            "[[auth]]\nid = \"proj\"\nusername = \"project-user\"\npassword = \"project-password\"\n",
        )
        .expect("raeva.toml");
        let m2 = home.path().join(".m2");
        std::fs::create_dir_all(&m2).expect("m2");
        std::fs::write(
            m2.join("settings.xml"),
            r#"<settings>
  <servers>
    <server>
      <id>corp</id>
      <username>${env.RAEVA_USER}</username>
      <password>${env.RAEVA_TOKEN}</password>
    </server>
    <server>
      <id>proj</id>
      <configuration>
        <httpHeaders>
          <property>
            <name>Authorization</name>
            <value>Bearer lower-settings-token</value>
          </property>
        </httpHeaders>
      </configuration>
    </server>
  </servers>
</settings>"#,
        )
        .expect("settings.xml");
        let home_string = home.path().to_string_lossy().into_owned();
        let raeva_home = home.path().join("raeva").to_string_lossy().into_owned();
        let (ci_user, ci_secret) = ("ci-interpolated-user", "ci-interpolated-secret");

        temp_env::with_vars(
            [
                ("HOME", Some(home_string.as_str())),
                ("USERPROFILE", Some(home_string.as_str())),
                (
                    rv_config::MAVEN_USER_HOME_TEST_ENV,
                    Some(home_string.as_str()),
                ),
                ("RAEVA_HOME", Some(raeva_home.as_str())),
                ("RAEVA_USER", Some(ci_user)),
                ("RAEVA_TOKEN", Some(ci_secret)),
            ],
            || {
                let config = rv_config::Config::load(&project).expect("config");
                let layers = config.auth_layers();
                let store = sources(
                    layers.project().to_vec(),
                    layers.user().to_vec(),
                    layers.settings().to_vec(),
                );
                for (id, user, password) in [
                    ("corp", ci_user, ci_secret),
                    ("proj", "project-user", "project-password"),
                ] {
                    let auth = store
                        .for_repository(&repo(Some(id), "https://repo.example/"))
                        .expect("lookup");
                    let expected = format!("basic {user} {password}");
                    assert_eq!(
                        shown(auth.as_ref()).as_deref(),
                        Some(expected.as_str()),
                        "{id}"
                    );
                    assert!(!format!("{auth:?}").contains(ci_secret));
                }
                for rendered in [format!("{store:?}"), format!("{config:?}")] {
                    assert!(!rendered.contains(ci_secret), "secret leaked: {rendered}");
                    assert!(!rendered.contains("${env.RAEVA_TOKEN}"));
                }
            },
        );
    }
}
