use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::HeaderValue;
use rv_config::{EnvironmentProxy, ProxyAuthType, ProxyConfig};
use secrecy::ExposeSecret;
use url::Url;

use crate::error::RepoError;

/// The proxies `config` names, with their credentials, in the form every
/// Raeva HTTP client attaches them.
///
/// A bearer proxy whose token is given by `token_env` reads that environment
/// variable here, each time this is called. It is the one environment
/// variable this crate reads; rv-config reads `HTTP_PROXY` and `HTTPS_PROXY`.
///
/// # Errors
///
/// [`RepoError::Config`] for an unknown protocol, a malformed host or a
/// proxy variable raeva cannot use, and
/// [`RepoError::AuthSetup`] when a bearer token is missing, its variable is
/// unset, or it is not a valid header value.
pub fn configured_proxies(config: &rv_config::Config) -> Result<Vec<reqwest::Proxy>, RepoError> {
    Ok(ProxySet::from_config(config)?.proxies)
}

/// The proxy's 407 behind `error`, a request to `url` whose tunnel the
/// proxy `config` sends it through refused: hyper-util tells a 407 apart
/// only in an HTTP/1.1 answer, so the proxy is asked again, with the same
/// credentials, as a download asks it. `None` for another refusal or
/// answer, or when no proxy carries `url`.
pub async fn proxy_credentials_refusal(
    config: &rv_config::Config,
    error: &reqwest::Error,
    url: &Url,
    timeout: Duration,
) -> Option<RepoError> {
    if rv_http::transient::tunnel_refusal(error) != Some(rv_http::transient::TunnelRefusal::Refused)
    {
        return None;
    }
    let proxies = ProxySet::from_config(config).ok()?;
    let endpoint = proxies.endpoint_for(url)?;
    match endpoint.tunnel_answer(url, timeout).await {
        Err(TunnelAnswer::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)) => {
            Some(RepoError::ProxyCredentials {
                proxy: endpoint.shown.clone(),
                url: rv_config::redact_url(url),
                sent: endpoint.sends_credentials(),
            })
        }
        _ => None,
    }
}

/// The configured proxies, and the rule that picks the one a URL goes
/// through, which each proxy's reqwest matcher applies.
#[derive(Clone, Default)]
pub(crate) struct ProxySet {
    pub(crate) proxies: Vec<reqwest::Proxy>,
    pub(crate) hosts: Vec<String>,
    endpoints: Vec<ProxyEndpoint>,
    routes: Arc<Routes>,
}

/// Where a proxy listens, and the `Proxy-Authorization` raeva sends it.
#[derive(Clone)]
pub(crate) struct ProxyEndpoint {
    /// `host:port`, an IPv6 literal in brackets.
    pub(crate) shown: String,
    authorization: Option<HeaderValue>,
}

impl ProxyEndpoint {
    /// Whether raeva sends this proxy credentials.
    pub(crate) fn sends_credentials(&self) -> bool {
        self.authorization.is_some()
    }

    /// What the proxy answers a `CONNECT` to `target`, asked again because
    /// hyper-util keeps only whether the answer was 200 or an HTTP/1.1 407:
    /// `Ok` for a 200, whose tunnel is closed unused.
    pub(crate) async fn tunnel_answer(
        &self,
        target: &Url,
        timeout: Duration,
    ) -> Result<(), TunnelAnswer> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (Some(host), Some(port)) = (target.host_str(), target.port_or_known_default()) else {
            return Err(TunnelAnswer::Unread);
        };
        let mut head =
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n").into_bytes();
        if let Some(authorization) = &self.authorization {
            head.extend_from_slice(b"Proxy-Authorization: ");
            head.extend_from_slice(authorization.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        let ask = async {
            let mut stream = tokio::net::TcpStream::connect(&self.shown).await.ok()?;
            stream.write_all(&head).await.ok()?;
            let mut answer = Vec::new();
            let mut buf = [0u8; 512];
            while !answer.windows(2).any(|pair| pair == b"\r\n") && answer.len() < 4096 {
                match stream.read(&mut buf).await.ok()? {
                    0 => break,
                    read => answer.extend_from_slice(&buf[..read]),
                }
            }
            Some(answer)
        };
        match tokio::time::timeout(timeout, ask).await {
            Ok(Some(answer)) if answer.is_empty() => Err(TunnelAnswer::Closed),
            Ok(Some(answer)) => match status_of_line(&answer) {
                Some(StatusCode::OK) => Ok(()),
                Some(status) => Err(TunnelAnswer::Status(status)),
                None => Err(TunnelAnswer::Unread),
            },
            _ => Err(TunnelAnswer::Unread),
        }
    }
}

/// A proxy's answer to a `CONNECT` other than 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelAnswer {
    /// The status the proxy answered with.
    Status(StatusCode),
    /// The proxy closed the connection without an answer.
    Closed,
    /// No status raeva could read, or a 200 to the question asked again.
    Unread,
    /// A refusal not asked about yet: the request's next attempt asks.
    Unasked,
}

/// The status of an `HTTP/1.x NNN` line at the start of `answer`.
fn status_of_line(answer: &[u8]) -> Option<StatusCode> {
    let rest = (answer.strip_prefix(b"HTTP/1.1 ")).or_else(|| answer.strip_prefix(b"HTTP/1.0 "))?;
    if !matches!(rest.get(3), None | Some(b' ' | b'\r' | b'\n')) {
        return None;
    }
    StatusCode::from_bytes(rest.get(..3)?).ok()
}

impl TunnelAnswer {
    /// Whether a later `CONNECT` may be let through.
    pub fn is_transient(self) -> bool {
        match self {
            Self::Status(status) => rv_http::transient::status_is_transient(status),
            Self::Closed | Self::Unasked => true,
            Self::Unread => false,
        }
    }
}

impl ProxySet {
    pub(crate) fn from_config(config: &rv_config::Config) -> Result<Self, RepoError> {
        if let Some(error) = config.proxy_error() {
            return Err(RepoError::Config(error.to_string()));
        }
        Self::new(config.proxies())
    }

    pub(crate) fn new(configs: &[ProxyConfig]) -> Result<Self, RepoError> {
        let routes = Arc::new(Routes::new(configs)?);
        let mut proxies = Vec::new();
        let mut endpoints = Vec::new();
        for (index, config) in configs.iter().enumerate() {
            let (proxy, endpoint) = build_proxy(config, Arc::clone(&routes), index)?;
            proxies.push(proxy);
            endpoints.push(endpoint);
        }
        Ok(Self {
            proxies,
            hosts: configs.iter().map(|proxy| proxy.host.clone()).collect(),
            endpoints,
            routes,
        })
    }

    pub(crate) fn carries(&self, url: &Url) -> bool {
        self.routes.select(url).is_some()
    }

    /// The proxy a request for `url` goes through.
    pub(crate) fn endpoint_for(&self, url: &Url) -> Option<&ProxyEndpoint> {
        self.endpoints.get(self.routes.select(url)?)
    }
}

/// Leaves out the `reqwest::Proxy` values: their Debug shows credentials.
impl std::fmt::Debug for ProxySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySet")
            .field("hosts", &self.hosts)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

/// The URLs a proxy's `protocol` selects. It never names how raeva talks to
/// the proxy: that is always plain HTTP, with a `CONNECT` tunnel for an
/// `https:` URL, as in Maven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http,
    Https,
    /// Not a Maven protocol: both schemes.
    All,
}

#[derive(Debug)]
struct Route {
    protocol: Protocol,
    non_proxy_hosts: Vec<String>,
    environment: Option<EnvironmentProxy>,
    /// The origin of a proxy a settings file the checkout selected declares.
    checkout: Option<String>,
}

impl Route {
    fn new(config: &ProxyConfig) -> Result<Self, RepoError> {
        // Maven's default when `<protocol>` is absent is `http`.
        let protocol = config.protocol.as_deref().unwrap_or("http");
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "http" => Protocol::Http,
            "https" => Protocol::Https,
            "all" => Protocol::All,
            _ => {
                return Err(RepoError::Config(format!(
                    "a proxy has protocol {protocol:?}; use http, https or all"
                )));
            }
        };
        Ok(Self {
            protocol,
            non_proxy_hosts: config.non_proxy_hosts.clone(),
            environment: config.environment.clone(),
            checkout: (config.checkout)
                .then(|| build_proxy_url(&config.host, config.port))
                .transpose()?,
        })
    }

    fn carries(&self, scheme: &str, url: &Url) -> bool {
        let selected = match self.protocol {
            Protocol::Http => scheme == "http",
            Protocol::Https => scheme == "https",
            Protocol::All => true,
        };
        selected
            && !url
                .host_str()
                .is_some_and(|host| should_bypass_proxy(host, &self.non_proxy_hosts))
            && !(self.environment.as_ref()).is_some_and(|environment| environment.bypasses(url))
    }
}

#[derive(Debug, Default)]
pub(crate) struct Routes(Vec<Route>);

impl Routes {
    pub(crate) fn new(configs: &[ProxyConfig]) -> Result<Self, RepoError> {
        Ok(Self(
            configs.iter().map(Route::new).collect::<Result<_, _>>()?,
        ))
    }

    /// The origin of the proxy that carries a plain `http:` request for
    /// `url` when a settings file the checkout selected declares it.
    pub(crate) fn checkout_proxy(&self, url: &Url) -> Option<&str> {
        let index = self.select(url).filter(|_| url.scheme() == "http")?;
        self.0[index].checkout.as_deref()
    }

    /// The proxy for `url`, as Maven's `DefaultProxySelector` picks it: the
    /// first proxy whose protocol is the URL's scheme and whose
    /// `non_proxy_hosts` leave its host alone; for an `https:` URL without
    /// one, the first such `http` proxy that is not `HTTP_PROXY`, which
    /// carries `http:` URLs only, as in curl.
    fn select(&self, url: &Url) -> Option<usize> {
        let first = |scheme: &str| self.0.iter().position(|route| route.carries(scheme, url));
        match url.scheme() {
            "http" => first("http"),
            "https" => first("https").or_else(|| {
                (self.0.iter())
                    .position(|route| route.environment.is_none() && route.carries("http", url))
            }),
            _ => None,
        }
    }
}

/// The reqwest proxy for `configs[index]`, which carries the URLs that
/// `routes` gives it, and where it listens.
fn build_proxy(
    config: &ProxyConfig,
    routes: Arc<Routes>,
    index: usize,
) -> Result<(reqwest::Proxy, ProxyEndpoint), RepoError> {
    let proxy_url = build_proxy_url(&config.host, config.port)?;
    let shown = Url::parse(&proxy_url)
        .ok()
        .and_then(|url| {
            Some(format!(
                "{}:{}",
                url.host_str()?,
                url.port_or_known_default()?
            ))
        })
        .ok_or_else(|| RepoError::Config("the proxy host is not valid".to_string()))?;
    let mut proxy = reqwest::Proxy::custom(move |url| {
        (routes.select(url) == Some(index)).then(|| proxy_url.clone())
    });

    let authorization = match config.auth_type.unwrap_or(ProxyAuthType::Basic) {
        ProxyAuthType::Basic => config.username.as_deref().map(|username| {
            use base64::Engine;
            let password = config.password.as_ref().map_or("", |s| s.expose_secret());
            let pair =
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
            format!("Basic {pair}")
        }),
        ProxyAuthType::Bearer => Some(format!("Bearer {}", proxy_auth_token(config)?)),
    };
    let authorization = authorization
        .map(|value| {
            let mut header = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|err| RepoError::AuthSetup(err.to_string()))?;
            header.set_sensitive(true);
            Ok::<_, RepoError>(header)
        })
        .transpose()?;
    if let Some(header) = &authorization {
        // Set on the proxy, not on each request: reqwest sends it as
        // `Proxy-Authorization` on the CONNECT for an HTTPS URL, and on the
        // request to the proxy for a plain HTTP one, which the proxy
        // consumes, never inside the tunnel to the repository.
        proxy = proxy.custom_http_auth(header.clone());
    }

    Ok((
        proxy,
        ProxyEndpoint {
            shown,
            authorization,
        },
    ))
}

/// The bearer token for a proxy: `token` when set, else the value of the
/// environment variable `token_env` names. This is the one place rv-repo
/// reads the environment.
fn proxy_auth_token(config: &ProxyConfig) -> Result<String, RepoError> {
    if let Some(token) = config.token.as_ref() {
        return Ok(token.expose_secret().to_string());
    }
    let env = (config.token_env.as_deref())
        .ok_or_else(|| RepoError::AuthSetup("proxy auth token missing".to_string()))?;
    std::env::var(env)
        .map_err(|_| RepoError::AuthSetup(format!("proxy auth env var {env} not set")))
}

/// The `http:` URL of a proxy at `host` and `port`. The host is an IP
/// address, bracketed or not when IPv6, or a host name; anything else is
/// refused without being shown, as it may hold a credential.
pub(crate) fn build_proxy_url(host: &str, port: u16) -> Result<String, RepoError> {
    let refused = |why: &str| Err(RepoError::Config(format!("proxy host {why}")));
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return refused("must not be empty");
    }
    if trimmed.contains('@') {
        return refused(
            "contains '@'; put credentials in the proxy config's username/password fields, \
             not in the host",
        );
    }
    let bracketed = (trimmed.strip_prefix('['))
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    let lower = trimmed.to_ascii_lowercase();
    let (candidate, expected) = if let Ok(addr) = bracketed.parse::<std::net::Ipv6Addr>() {
        (format!("http://[{addr}]:{port}"), url::Host::Ipv6(addr))
    } else if bracketed != trimmed || trimmed.contains(':') {
        return refused("contains ':' or brackets but is not an IPv6 address");
    } else if let Ok(addr) = trimmed.parse::<std::net::Ipv4Addr>() {
        (format!("http://{trimmed}:{port}"), url::Host::Ipv4(addr))
    } else if is_host_name(trimmed) {
        (
            format!("http://{trimmed}:{port}"),
            url::Host::Domain(lower.as_str()),
        )
    } else {
        return refused("is not a host name or an IP address");
    };
    // The URL must name that host and port: a name the URL parser reads
    // as another address, such as `127.1`, is refused.
    let parsed = Url::parse(&candidate).ok();
    let names = parsed.is_some_and(|url| {
        url.host() == Some(expected)
            && url.port_or_known_default() == Some(port)
            && url.username().is_empty()
            && url.password().is_none()
    });
    if !names {
        return refused("is not a host name or an IP address");
    }
    Ok(candidate)
}

/// Whether `host` is a DNS name: dot-separated labels of ASCII letters,
/// digits, `-` and `_`, each 1 to 63 bytes, and 253 bytes in all, with
/// an optional trailing dot beside them.
fn is_host_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && (label.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether `non_proxy_hosts` sends `host` direct. As in Maven, an entry
/// matches the whole host name, ignoring case, and `*` in it matches any run
/// of characters, so `10.*` and `*.corp.*` work. Two forms also match more
/// than in Maven: `.example.com` matches any host under `example.com`, and
/// `*.example.com` matches `example.com` itself. Maven reads an entry as a
/// Java regular expression with `.` escaped; other regex syntax, such as `?`
/// or `[...]`, is matched literally here.
pub(crate) fn should_bypass_proxy(host: &str, non_proxy_hosts: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    non_proxy_hosts.iter().any(|entry| {
        let entry = entry.trim_end_matches('.').to_ascii_lowercase();
        if entry.is_empty() {
            return false;
        }
        let dotted = entry
            .strip_prefix('.')
            .is_some_and(|suffix| !suffix.is_empty() && (host == suffix || host.ends_with(&entry)));
        dotted
            || entry.strip_prefix("*.") == Some(host.as_str())
            || glob_matches(entry.as_bytes(), host.as_bytes())
    })
}

fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            resume = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((star, matched)) = resume {
            p = star + 1;
            t = matched + 1;
            resume = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::{ProxySet, build_proxy_url, status_of_line};
    use crate::error::RepoError;
    use rv_config::ProxyConfig;
    use secrecy::SecretString;

    fn proxy(protocol: Option<&str>, non_proxy_hosts: &[&str]) -> ProxyConfig {
        let mut proxy = ProxyConfig::new("proxy.example", 8080);
        proxy.protocol = protocol.map(str::to_string);
        proxy.non_proxy_hosts = non_proxy_hosts.iter().map(|s| s.to_string()).collect();
        proxy
    }

    const HTTP: &str = "http://repo.example/a";
    const HTTPS: &str = "https://repo.example/a";

    /// Only a whole three-digit code is read from a proxy's answer to a
    /// `CONNECT`: `2000` is no 200.
    #[test]
    fn only_a_whole_status_code_is_read_from_a_connect_answer() {
        for (line, status) in [
            (&b"HTTP/1.1 200 Connection established\r\n"[..], Some(200)),
            (b"HTTP/1.0 503\r\n", Some(503)),
            (b"HTTP/1.1 429", Some(429)),
            (b"HTTP/1.1 2000 OK\r\n", None),
            (b"HTTP/1.1 20", None),
            (b"HTTP/2 200 OK\r\n", None),
        ] {
            let read = status_of_line(line).map(|status| status.as_u16());
            assert_eq!(read, status, "{}", String::from_utf8_lossy(line));
        }
    }

    /// Selection as in Maven's `DefaultProxySelector`: an absent protocol
    /// is `http`, the first proxy whose `non_proxy_hosts` leave the host
    /// alone wins, and an `https:` URL with no usable `https` proxy goes
    /// through an `http` one.
    #[test]
    fn proxy_selection_follows_maven() {
        type Spec<'a> = &'a [(Option<&'a str>, &'a [&'a str])];
        #[rustfmt::skip]
        let cases: &[(Spec<'_>, &str, Option<usize>)] = &[
            (&[(None, &[])], HTTP, Some(0)),
            (&[(None, &[])], HTTPS, Some(0)),
            (&[(Some("HTTP"), &[])], HTTPS, Some(0)),
            (&[(Some("https"), &[])], HTTP, None),
            (&[(Some("https"), &[])], HTTPS, Some(0)),
            (&[(Some("all"), &[])], HTTP, Some(0)),
            (&[(Some("all"), &[])], HTTPS, Some(0)),
            (&[(Some("all"), &[])], "file:///srv/repo", None),
            (&[(Some("http"), &[]), (Some("https"), &[])], HTTP, Some(0)),
            (&[(Some("http"), &[]), (Some("https"), &[])], HTTPS, Some(1)),
            (&[(Some("https"), &[]), (Some("http"), &[])], HTTP, Some(1)),
            (&[(Some("https"), &[]), (Some("http"), &[])], HTTPS, Some(0)),
            (&[(Some("http"), &["repo.example"]), (Some("http"), &[])], HTTP, Some(1)),
            (&[(Some("http"), &["repo.example"]), (Some("http"), &[])], "http://other.example/", Some(0)),
            (&[(Some("https"), &["*.example"]), (Some("http"), &[])], HTTPS, Some(1)),
            (&[(Some("all"), &["*"])], HTTPS, None),
            (&[(Some("http"), &["10.*", "*.corp.*"])], "https://10.0.0.5/repo/", None),
            (&[(Some("http"), &["10.*", "*.corp.*"])], "http://nexus.corp.example/", None),
            (&[(Some("http"), &["10.*", "*.corp.*"])], HTTPS, Some(0)),
            // Maven matches an entry as written, spaces included.
            (&[(Some("http"), &[" repo.example"]), (Some("http"), &[])], HTTP, Some(0)),
        ];
        for (spec, url, expected) in cases {
            let proxies: Vec<_> = spec.iter().map(|(p, hosts)| proxy(*p, hosts)).collect();
            let set = ProxySet::new(&proxies).expect("proxies");
            let got = set.routes.select(&url::Url::parse(url).unwrap());
            assert_eq!(got, *expected, "{spec:?} {url}");
        }
    }

    /// A proxy with another protocol would carry nothing, so its traffic
    /// would go direct without a word.
    #[test]
    fn an_unknown_protocol_is_refused() {
        let error = ProxySet::new(&[proxy(Some("socks5"), &[])]).unwrap_err();
        assert!(matches!(error, RepoError::Config(_)), "{error}");
        assert!(error.to_string().contains("socks5"), "{error}");
    }

    #[test]
    fn proxy_set_debug_leaves_out_credentials() {
        let mut basic = proxy(None, &[]);
        basic.username = Some("user".to_string());
        basic.password = Some(SecretString::from("proxy-pass".to_string()));
        let mut bearer = proxy(Some("https"), &[]);
        bearer.auth_type = Some(rv_config::ProxyAuthType::Bearer);
        bearer.token = Some(SecretString::from("super-secret-token".to_string()));
        let set = ProxySet::new(&[basic, bearer]).unwrap();
        let rendered = format!("{set:?} {:?}", set.proxies);
        assert!(rendered.contains("proxy.example"), "{rendered}");
        for secret in ["proxy-pass", "user", "super-secret-token"] {
            assert!(!rendered.contains(secret), "{rendered}");
        }
    }

    /// A host with `@` would otherwise be read as `userinfo@authority` and
    /// steer the connection elsewhere; no rejection echoes the host, which
    /// may hold a token.
    #[test]
    fn build_proxy_url_brackets_ipv6_and_rejects_url_delimiters() {
        for (host, port, url) in [
            ("example.com", 8080, "http://example.com:8080"),
            ("10.0.0.1", 3128, "http://10.0.0.1:3128"),
            ("::1", 8080, "http://[::1]:8080"),
            ("[::1]", 8080, "http://[::1]:8080"),
            ("2001:db8::1", 8080, "http://[2001:db8::1]:8080"),
        ] {
            assert_eq!(build_proxy_url(host, port).unwrap(), url);
        }
        for (host, says) in [
            ("user:s3cret@evil.example", "'@'"),
            ("host:with:colons", "IPv6"),
            ("proxy.example/path", ""),
            ("proxy.example/?token=s3cret", ""),
            ("proxy.example#s3cret", ""),
            ("alice:s3cret", ""),
            ("[alice:s3cret]", ""),
            ("   ", ""),
        ] {
            let rendered = build_proxy_url(host, 8080).unwrap_err().to_string();
            assert!(rendered.contains(says), "{host}: {rendered}");
            assert!(!rendered.contains("s3cret"), "{rendered}");
        }
    }

    /// A proxy host is a host name or an IP address, and the URL raeva
    /// connects to names that host and the configured port; any other
    /// text is refused without being shown.
    #[test]
    fn a_proxy_host_is_a_host_name_or_an_ip_address() {
        for (host, url) in [
            ("proxy.example", "http://proxy.example:3128"),
            (
                "Proxy-1.corp_net.example.",
                "http://Proxy-1.corp_net.example.:3128",
            ),
            ("localhost", "http://localhost:3128"),
            ("10.0.0.1", "http://10.0.0.1:3128"),
            ("::ffff:127.0.0.1", "http://[::ffff:127.0.0.1]:3128"),
            ("[::ffff:127.0.0.1]", "http://[::ffff:127.0.0.1]:3128"),
        ] {
            assert_eq!(build_proxy_url(host, 3128).unwrap(), url, "{host}");
        }
        for host in [
            "127.0.0.1\\x",
            "proxy\\example",
            "proxy example",
            "proxy%2eexample",
            "proxy.example:3128",
            "proxy..example",
            ".proxy.example",
            "pr\u{f8}xy.example",
            "1.2.3.4.5",
            "127.1",
            "0x7f.0.0.1",
            "[127.0.0.1]",
            "[::1]x",
        ] {
            let rendered = build_proxy_url(host, 3128).unwrap_err().to_string();
            assert!(rendered.contains("proxy host"), "{host}: {rendered}");
            assert!(!rendered.contains(host), "{rendered}");
        }
    }
}
