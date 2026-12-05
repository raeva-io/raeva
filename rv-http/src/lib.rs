//! HTTP client construction and the failure rules Raeva's clients share.
//!
//! [`client_builder`] starts a reqwest client builder with the trust roots
//! that the repository client and the OSV client both use, and
//! [`client_defaults`] adds the settings both send every request with.
//! [`send`] sends a request, a GET or HEAD once more at once, on a new
//! connection, when its HTTP/1.1 connection failed before the response head
//! was complete.
//! [`trust_roots`] reports where the roots come from, and [`read_env_roots`]
//! reads the ones the environment names ahead of a build. [`tls_cause`] finds a
//! TLS failure behind an error, [`tls_failure_is_permanent`] tells whether a
//! retry can help, and [`describe_tls_failure`] describes the failure on one
//! line. [`transient`] decides which other failures a retry can fix,
//! [`retry::run`] retries them under one rule, [`headers::retry_after`]
//! reads the server's requested delay, and [`body::read_limited`] reads a
//! body under a size limit.
//!
//! The crate reads `SSL_CERT_FILE` and `SSL_CERT_DIR` on purpose, once per
//! process: when either is set, the certificates it names are the only
//! trust roots (see [`client_builder`]). It reads no other environment
//! variable itself, and [`client_defaults`] turns off reqwest's own reading
//! of the proxy variables.
//!
//! It sends no requests of its own and knows nothing about Maven
//! repositories, OSV, credentials or proxies. Repository URLs,
//! authentication, address screening and the user's proxy settings belong
//! to the clients that build on [`client_defaults`].

pub mod body;
pub mod headers;
pub mod retry;
mod roots;
pub mod transient;

use std::time::Duration;

pub use roots::{TrustRoots, client_builder, read_env_roots, trust_roots};

/// The User-Agent every Raeva request sends. Some private repositories and
/// many CDN firewalls reject requests without one.
pub const USER_AGENT: &str = concat!("raeva/", env!("CARGO_PKG_VERSION"));

/// [`client_builder`] with the settings every Raeva client shares: the
/// [`USER_AGENT`], a 10 second connect timeout, HTTP/2 pings, and no
/// proxies. reqwest's own reading of the proxy variables is off because a
/// proxy resolves host names itself, past any address screen the client
/// installs; callers add the proxies of the configuration, which holds those
/// variables' proxies too, after this call.
pub fn client_defaults() -> reqwest::ClientBuilder {
    client_builder()
        .connect_timeout(Duration::from_secs(10))
        // One HTTP/2 connection carries every request to a host, retries
        // included. A ping on a request that hears nothing for 5 seconds,
        // unanswered for 5 more, closes a connection that stopped answering,
        // so the retries open a new one rather than each waiting out its
        // timeout on the dead one.
        .http2_keep_alive_interval(Duration::from_secs(5))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .no_proxy()
        .user_agent(USER_AGENT)
}

/// Sends `request`. A GET or HEAD whose HTTP/1.1 connection failed before
/// the response head was complete
/// ([`transient::transport_failed_unanswered`])
/// is sent once more at once: nothing of the response was delivered, and
/// repeating the request is safe. The second send goes through the client
/// `fresh` returns, one built as `request`'s own but keeping no idle
/// connections, so it leaves on a connection opened after the first one
/// ended and not on another pooled one the server may have closed as well.
/// When there is no such client, or the second send fails too, the caller
/// gets the first failure, the one it got before there was a second send.
/// hyper-util already sends again a request its pooled connection closed
/// under before it was written; this covers one written before it ended.
pub async fn send(
    request: reqwest::RequestBuilder,
    fresh: impl FnOnce() -> Option<reqwest::Client>,
) -> reqwest::Result<reqwest::Response> {
    let (client, request) = request.build_split();
    let request = request?;
    let safe = matches!(
        *request.method(),
        reqwest::Method::GET | reqwest::Method::HEAD
    );
    let again = safe.then(|| request.try_clone()).flatten();
    match (client.execute(request).await, again) {
        (Err(err), Some(again)) => {
            let Some(ended) = transient::failed_unanswered(&err) else {
                return Err(err);
            };
            let Some(fresh) = fresh() else {
                return Err(err);
            };
            tracing::info!(
                "a connection {ended} before its request was answered; sending it again"
            );
            fresh.execute(again).await.map_err(|_| err)
        }
        (answer, _) => answer,
    }
}

use rustls::CertificateError;

/// A TLS failure on one line. For a rejected certificate this names the
/// cause in plain words, then the verifier's own detail: the rustls variant,
/// or the operating system's message and status code on macOS and Windows,
/// where the platform verifier passes most failures on as text.
pub fn describe_tls_failure(err: &rustls::Error) -> String {
    match err {
        rustls::Error::InvalidCertificate(cert) => {
            format!("invalid peer certificate: {}", describe_certificate(cert))
        }
        other => one_line(&other.to_string()),
    }
}

fn describe_certificate(err: &CertificateError) -> String {
    use CertificateError as E;
    let plain = match err {
        E::Other(other) => return describe_platform_error(&other.0.to_string()),
        // rustls already words these, with the times or names involved.
        E::ExpiredContext { .. }
        | E::NotValidYetContext { .. }
        | E::ExpiredRevocationListContext { .. }
        | E::NotValidForNameContext { .. }
        | E::InvalidPurposeContext { .. } => return one_line(&err.to_string()),
        E::BadEncoding => "certificate is malformed",
        E::Expired => EXPIRED,
        E::NotValidYet => NOT_VALID_YET,
        E::Revoked => REVOKED,
        E::UnhandledCriticalExtension => CRITICAL_EXTENSION,
        E::UnknownIssuer => "certificate issuer is unknown or not trusted",
        E::UnknownRevocationStatus => REVOCATION_UNKNOWN,
        E::ExpiredRevocationList => "certificate revocation list has expired",
        E::BadSignature => BAD_SIGNATURE,
        E::UnsupportedSignatureAlgorithmContext { .. }
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
            "certificate signature algorithm is not supported"
        }
        E::NotValidForName => WRONG_NAME,
        E::InvalidPurpose => WRONG_PURPOSE,
        E::InvalidOcspResponse => "stapled OCSP response is not valid",
        E::ApplicationVerificationFailure => "certificate was rejected by the application",
        _ => return one_line(&err.to_string()),
    };
    format!("{plain} ({})", one_line(&format!("{err:?}")))
}

const EXPIRED: &str = "certificate has expired";
const NOT_VALID_YET: &str = "certificate is not valid yet";
const REVOKED: &str = "certificate has been revoked";
const REVOCATION_UNKNOWN: &str = "certificate revocation status could not be checked";
const CRITICAL_EXTENSION: &str = "certificate has an unsupported critical extension";
const BAD_SIGNATURE: &str = "certificate signature is not valid";
const WRONG_NAME: &str = "certificate is not valid for this host name";
const WRONG_PURPOSE: &str = "certificate is not valid for server authentication";
const NOT_TRUSTED: &str = "certificate is not trusted";

/// The text rustls-platform-verifier puts in `CertificateError::Other`:
/// `"<description>: <OSStatus>"` from the Security framework on macOS, and
/// `"<message> (os error <HRESULT>)"` from the CryptoAPI on Windows.
fn describe_platform_error(text: &str) -> String {
    let text = one_line(text);
    if let Some((description, status)) = text
        .rsplit_once(": ")
        .and_then(|(description, code)| Some((description, code.parse::<i32>().ok()?)))
        .filter(|(_, status)| *status < 0)
    {
        let detail = format!("{description}, OSStatus {status}");
        return with_cause(apple_cause(status), detail);
    }
    if let Some((message, code)) = text
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" (os error "))
        .and_then(|(message, code)| Some((message, code.parse::<i32>().ok()?)))
    {
        let message = message.trim_end_matches('.');
        // HRESULTs are documented in hex.
        let hresult = code.cast_unsigned();
        let detail = format!("{message}, 0x{hresult:08X}");
        return with_cause(windows_cause(hresult), detail);
    }
    text
}

fn with_cause(cause: Option<&str>, detail: String) -> String {
    match cause {
        Some(cause) => format!("{cause} ({detail})"),
        None => detail,
    }
}

/// Trust evaluation results from `SecBase.h`.
fn apple_cause(status: i32) -> Option<&'static str> {
    Some(match status {
        -67818 => EXPIRED,
        -67819 => NOT_VALID_YET,
        -67843 => NOT_TRUSTED,
        -25318 => "certificate chain to a trusted root could not be built",
        -67654 => "certificate is denied by the trust settings",
        -67612 => "root certificate is not valid",
        -67602 => WRONG_NAME,
        -67900 => "certificate is not allowed to name this host",
        -67820 => REVOKED,
        -67821 => "certificate has been suspended",
        -67635 => REVOCATION_UNKNOWN,
        -67608 | -67609 => WRONG_PURPOSE,
        -67901 => "certificate validity period is longer than macOS allows",
        -67603 => CRITICAL_EXTENSION,
        -67880 => "certificate lacks a required extension",
        -67604 | -67605 => "issuer certificate lacks basic constraints",
        -67611 => "certificate chain is longer than an issuer allows",
        -67902 => "certificate is a CA certificate, not a server certificate",
        -67688 => BAD_SIGNATURE,
        -67815 => "certificate digest algorithm is not supported",
        -67735 => "certificate key size is not supported",
        _ => return None,
    })
}

/// Certificate trust HRESULTs from `winerror.h`.
fn windows_cause(hresult: u32) -> Option<&'static str> {
    Some(match hresult {
        // CERT_E_EXPIRED covers both ends of the validity period.
        0x800B_0101 => "certificate has expired or is not valid yet",
        0x800B_0102 => "certificate validity period does not nest in its issuer's",
        0x800B_0109 | 0x800B_010D => "certificate root is not trusted",
        0x800B_010A => "certificate chain to a trusted root could not be built",
        0x800B_0112 => "certificate issuer is not trusted",
        0x800B_0111 => "certificate is explicitly distrusted",
        0x800B_0107 => "certificate issuer chain is not valid",
        0x800B_010C | 0x8009_2010 => REVOKED,
        0x800B_010E | 0x8009_2012 | 0x8009_2013 => REVOCATION_UNKNOWN,
        0x800B_010F | 0x800B_0114 => WRONG_NAME,
        0x800B_0106 | 0x800B_0110 => WRONG_PURPOSE,
        0x800B_0105 => CRITICAL_EXTENSION,
        0x800B_0108 => "certificate is malformed",
        0x8009_6004 => BAD_SIGNATURE,
        0x8009_6019 => "certificate basic constraints are not valid",
        0x800B_0104 => "certificate chain is longer than an issuer allows",
        0x800B_0103 => "certificate is used in a role it may not have",
        0x800B_0113 => "certificate policy is not valid",
        _ => return None,
    })
}

/// Collapses line breaks and runs of whitespace, which some platform
/// messages contain, to single spaces.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The TLS failure behind an error, if any, such as a `reqwest::Error`.
/// reqwest classifies these as connect errors and its message omits the
/// cause, which only the source chain carries.
pub fn tls_cause<'a>(err: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    std::iter::successors(Some(err), |current| {
        // `io::Error::source` skips the error it wraps, and the TLS stack
        // nests the rustls error in io errors.
        match current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => current.source(),
        }
    })
    .find_map(|error| error.downcast_ref::<rustls::Error>())
}

/// Whether a TLS failure comes from trust or protocol configuration, which
/// retrying cannot change, rather than from a server having a bad moment.
pub fn tls_failure_is_permanent(err: &rustls::Error) -> bool {
    use rustls::AlertDescription as Alert;
    match err {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::NoCertificatesPresented
        | rustls::Error::InvalidCertRevocationList(_)
        | rustls::Error::PeerIncompatible(_) => true,
        rustls::Error::AlertReceived(alert) => matches!(
            alert,
            Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::CertificateRevoked
                | Alert::CertificateExpired
                | Alert::CertificateUnknown
                | Alert::UnknownCA
                | Alert::CertificateRequired
                | Alert::ProtocolVersion
                | Alert::InsufficientSecurity
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{client_builder, describe_tls_failure, send, tls_failure_is_permanent, transient};
    use rustls::{AlertDescription as Alert, CertificateError, OtherError};
    use std::sync::Arc;
    use std::time::Duration;

    fn platform(text: &str) -> rustls::Error {
        let error = Box::<dyn std::error::Error + Send + Sync>::from(text.to_string());
        rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::from(error))))
    }

    #[test]
    fn tls_failures_name_the_cause_and_keep_the_platform_detail() {
        let cert = rustls::Error::InvalidCertificate;
        let unix = |secs| rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(secs));
        for (error, expected) in [
            (
                platform("\u{201c}*.badssl.com\u{201d} certificate is expired: -67818"),
                "certificate has expired (\u{201c}*.badssl.com\u{201d} certificate is expired, \
                 OSStatus -67818)",
            ),
            (
                platform("\u{201c}x\u{201d} certificate\n  has a problem: -99999"),
                "\u{201c}x\u{201d} certificate has a problem, OSStatus -99999",
            ),
            (
                platform(
                    "The revocation function was unable to check revocation because the \
                     revocation server was offline.\r\n (os error -2146885613)",
                ),
                "certificate revocation status could not be checked (The revocation function \
                 was unable to check revocation because the revocation server was offline, \
                 0x80092013)",
            ),
            (
                platform("Something else. (os error -2146762485)"),
                "Something else, 0x800B010B",
            ),
            (
                cert(CertificateError::UnknownIssuer),
                "certificate issuer is unknown or not trusted (UnknownIssuer)",
            ),
            (
                cert(CertificateError::ExpiredContext {
                    time: unix(200),
                    not_after: unix(100),
                }),
                "certificate expired: verification time 200 (UNIX), but certificate is not \
                 valid after 100 (100 seconds ago)",
            ),
        ] {
            assert_eq!(
                describe_tls_failure(&error),
                format!("invalid peer certificate: {expected}")
            );
        }
        assert_eq!(
            describe_tls_failure(&rustls::Error::General("line one\nline two".to_string())),
            "unexpected error: line one line two"
        );
    }

    #[test]
    fn only_trust_and_protocol_tls_failures_are_permanent() {
        for (error, permanent) in [
            (
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
                true,
            ),
            (
                rustls::Error::AlertReceived(Alert::CertificateRequired),
                true,
            ),
            (rustls::Error::AlertReceived(Alert::HandshakeFailure), false),
        ] {
            assert_eq!(tls_failure_is_permanent(&error), permanent, "{error:?}");
        }
    }

    /// What a test server does with a request, by the number of the
    /// connection it came on and of the request on that connection.
    #[derive(Clone, Copy)]
    enum Reply {
        Answer,
        /// Close the connection before any byte of the response.
        Close,
        /// Reset the connection before any byte of the response.
        Reset,
        /// Close after these bytes.
        CloseAfter(&'static [u8]),
        /// Reset after these bytes, once the test says the client has read
        /// them ([`HEAD_READ`]).
        ResetAfter(&'static [u8]),
        /// Wait longer than a 500 ms timeout.
        Stall,
    }

    static HEAD_READ: tokio::sync::Notify = tokio::sync::Notify::const_new();

    /// A server that replies as `reply` says, and counts connections and
    /// requests.
    async fn server(
        reply: fn(usize, usize) -> Reply,
    ) -> (String, std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>) {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let counts = std::sync::Arc::new([0, 0].map(std::sync::atomic::AtomicUsize::new));
        let seen = std::sync::Arc::clone(&counts);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let connection = seen[0].fetch_add(1, SeqCst);
                let seen = std::sync::Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    for request in 0.. {
                        while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                            let mut chunk = [0; 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let end = buffer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                        buffer.drain(..end + 4);
                        seen[1].fetch_add(1, SeqCst);
                        let bytes: &[u8] = match reply(connection, request) {
                            Reply::Answer => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            Reply::Close => return,
                            Reply::Reset => {
                                socket.set_zero_linger().unwrap();
                                return;
                            }
                            Reply::CloseAfter(bytes) => {
                                let _ = socket.write_all(bytes).await;
                                return;
                            }
                            Reply::ResetAfter(bytes) => {
                                let _ = socket.write_all(bytes).await;
                                HEAD_READ.notified().await;
                                socket.set_zero_linger().unwrap();
                                return;
                            }
                            Reply::Stall => {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                return;
                            }
                        };
                        if socket.write_all(bytes).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (format!("http://{address}/"), counts)
    }

    /// Waits, up to 10 s, until `done`.
    async fn until(done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .unwrap();
    }

    fn counted(counts: &[std::sync::atomic::AtomicUsize; 2]) -> [usize; 2] {
        counts
            .each_ref()
            .map(|count| count.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// A client with a timeout no loopback exchange of a loaded test machine
    /// comes near.
    fn client() -> reqwest::Client {
        client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    /// [`client`] with no idle connections, for the second send.
    fn fresh() -> Option<reqwest::Client> {
        let client = client_builder().timeout(Duration::from_secs(5));
        Some(client.pool_max_idle_per_host(0).build().unwrap())
    }

    /// A kept-alive connection that the server closes as the next request
    /// goes down it costs that request one more send, on a new connection,
    /// and no error.
    #[tokio::test]
    async fn a_request_whose_connection_closes_unanswered_is_sent_once_more() {
        let (url, counts) = server(|connection, request| match (connection, request) {
            (0, 1) => Reply::Close,
            _ => Reply::Answer,
        })
        .await;
        let client = client();
        for _ in 0..2 {
            let response = send(client.get(&url), fresh).await.expect("answered");
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        assert_eq!(counted(&counts), [2, 3]);
    }

    /// A reset in place of the close, which a server's kernel sends when the
    /// server closes the connection with the next request unread, is the
    /// same event, and that request is sent once more too.
    #[tokio::test]
    async fn a_request_whose_connection_is_reset_unanswered_is_sent_once_more() {
        let (url, counts) = server(|connection, request| match (connection, request) {
            (0, 1) => Reply::Reset,
            _ => Reply::Answer,
        })
        .await;
        let client = client();
        for _ in 0..2 {
            let response = send(client.get(&url), fresh).await.expect("answered");
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        assert_eq!(counted(&counts), [2, 3]);
    }

    /// The second send is the last free one: a connection that closes or is
    /// reset unanswered again fails the request, for the caller's retry rule.
    #[tokio::test]
    async fn a_second_close_unanswered_is_the_callers_failure() {
        let replies: [fn(usize, usize) -> Reply; 2] = [|_, _| Reply::Close, |_, _| Reply::Reset];
        for reply in replies {
            let (url, counts) = server(reply).await;
            let error = send(client().head(&url), fresh).await.unwrap_err();
            assert!(transient::transport_failed_unanswered(&error), "{error:?}");
            assert!(transient::transport_is_transient(&error), "{error:?}");
            assert_eq!(counted(&counts), [2, 2]);
        }
    }

    /// Only a GET or HEAD is sent again, and only after a failure before the
    /// response head: not a request that may change the server's state, a
    /// body cut off, a timeout or a failed connection.
    #[tokio::test]
    async fn nothing_else_is_sent_again() {
        let replies: [fn(usize, usize) -> Reply; 2] = [|_, _| Reply::Close, |_, _| Reply::Reset];
        for reply in replies {
            let (url, counts) = server(reply).await;
            let error = send(client().post(&url), fresh).await.unwrap_err();
            assert!(transient::transport_failed_unanswered(&error), "{error:?}");
            assert_eq!(counted(&counts), [1, 1]);
        }

        const CUT: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        let replies: [fn(usize, usize) -> Reply; 2] =
            [|_, _| Reply::CloseAfter(CUT), |_, _| Reply::ResetAfter(CUT)];
        for reply in replies {
            let (url, counts) = server(reply).await;
            let response = send(client().get(&url), fresh)
                .await
                .expect("the head arrived");
            if matches!(reply(0, 0), Reply::ResetAfter(_)) {
                HEAD_READ.notify_one();
            }
            let error = response.bytes().await.unwrap_err();
            assert!(!error.is_timeout(), "{error:?}");
            assert!(!transient::transport_failed_unanswered(&error), "{error:?}");
            assert_eq!(counted(&counts), [1, 1]);
        }

        // hyper-util refuses an HTTP/2 request on an HTTP/1.1 connection
        // once it has the connection.
        let (url, counts) = server(|_, _| Reply::Answer).await;
        let request = client().get(&url).version(reqwest::Version::HTTP_2);
        let error = send(request, fresh).await.unwrap_err();
        assert!(!transient::transport_failed_unanswered(&error), "{error:?}");
        // The client can be done before the server has counted the accept.
        until(|| counted(&counts)[0] > 0).await;
        assert_eq!(counted(&counts), [1, 0]);

        let (url, counts) = server(|_, _| Reply::Stall).await;
        let impatient = client_builder().timeout(Duration::from_millis(500));
        let error = send(impatient.build().unwrap().get(&url), fresh)
            .await
            .unwrap_err();
        assert!(error.is_timeout(), "{error:?}");
        assert_eq!(counted(&counts), [1, 1]);

        // A TLS handshake the server closes or resets unanswered fails the
        // connection.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let handshakes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = std::sync::Arc::clone(&handshakes);
        tokio::spawn(async move {
            use std::sync::atomic::Ordering::SeqCst;
            use tokio::io::AsyncReadExt;
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0; 1024]).await;
                if accepted.fetch_add(1, SeqCst) == 1 {
                    socket.set_zero_linger().unwrap();
                }
            }
        });
        for _ in 0..2 {
            let error = send(client().get(&url), fresh).await.unwrap_err();
            assert!(error.is_connect(), "{error:?}");
        }
        // A handshake sent again fails only once the server closed it.
        let handshakes = || handshakes.load(std::sync::atomic::Ordering::SeqCst);
        until(|| handshakes() >= 2).await;
        assert_eq!(handshakes(), 2);
    }

    /// hyper reports a close after part of the response head as it reports
    /// one before any byte, so that request is sent again too.
    #[tokio::test]
    async fn a_close_inside_the_response_head_is_sent_again() {
        let (url, counts) = server(|connection, _| match connection {
            0 => Reply::CloseAfter(b"HTTP/1.1 200 OK\r\nContent-Le"),
            _ => Reply::Answer,
        })
        .await;
        let response = send(client().get(&url), fresh).await.expect("answered");
        assert_eq!(response.text().await.unwrap(), "ok");
        assert_eq!(counted(&counts), [2, 2]);
    }

    /// A response head that does not parse is sent again too: the connection
    /// broke before an answer the client could read, and on a reused
    /// connection the bytes may be what an earlier response left behind.
    #[tokio::test]
    async fn a_request_whose_response_head_does_not_parse_is_sent_once_more() {
        let (url, counts) = server(|connection, _| match connection {
            0 => Reply::CloseAfter(b"HTTP/1.1 2x0 OK\r\n\r\n"),
            _ => Reply::Answer,
        })
        .await;
        let response = send(client().get(&url), fresh).await.expect("answered");
        assert_eq!(response.text().await.unwrap(), "ok");
        assert_eq!(counted(&counts), [2, 2]);
    }

    /// A TLS server config for 127.0.0.1 from the test certificates,
    /// offering `alpn`, and with `client_auth` asking for a client
    /// certificate the test CA issued.
    fn tls_config(alpn: &[u8], client_auth: bool) -> std::sync::Arc<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let fixture =
            |name: &str| format!("{}/../test-fixtures/tls/{name}", env!("CARGO_MANIFEST_DIR"));
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certs = CertificateDer::pem_file_iter(fixture("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
        let builder = rustls::ServerConfig::builder();
        let builder = if client_auth {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_file(fixture("ca.pem")).unwrap())
                .unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder(roots.into());
            builder.with_client_cert_verifier(verifier.build().unwrap())
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder.with_single_cert(certs, key).unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        std::sync::Arc::new(config)
    }

    /// [`client`] and [`fresh`] trusting the test certificates.
    fn tls_clients() -> (reqwest::Client, impl Fn() -> Option<reqwest::Client>) {
        tls_clients_through(None)
    }

    /// [`tls_clients`] going through `proxy`.
    fn tls_clients_through(
        proxy: Option<&str>,
    ) -> (reqwest::Client, impl Fn() -> Option<reqwest::Client>) {
        let pem = include_bytes!("../../test-fixtures/tls/ca.pem");
        let proxy = proxy.map(|proxy| reqwest::Proxy::all(proxy).unwrap());
        let builder = move || {
            let builder = client_builder()
                .tls_certs_only([reqwest::Certificate::from_pem(pem).unwrap()])
                .timeout(Duration::from_secs(5));
            match proxy.clone() {
                Some(proxy) => builder.proxy(proxy),
                None => builder,
            }
        };
        let fresh = {
            let builder = builder.clone();
            move || Some(builder().pool_max_idle_per_host(0).build().unwrap())
        };
        (builder().build().unwrap(), fresh)
    }

    /// An HTTP proxy that tunnels each CONNECT where it asks, and counts
    /// the tunnels.
    async fn tunnel_proxy() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&tunnels);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut chunk = [0; 1024];
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let target = head.split_whitespace().nth(1).unwrap_or_default();
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
                    if socket.write_all(established).await.is_ok() {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    }
                });
            }
        });
        (url, tunnels)
    }

    /// [`server`] over TLS, for [`Reply::Answer`] and [`Reply::Close`], which
    /// closes with a FIN and no close_notify, as many load balancers do.
    async fn tls_server(
        reply: fn(usize, usize) -> Reply,
    ) -> (String, std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>) {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_config(b"http/1.1", false));
        let counts = std::sync::Arc::new([0, 0].map(std::sync::atomic::AtomicUsize::new));
        let seen = std::sync::Arc::clone(&counts);
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let connection = seen[0].fetch_add(1, SeqCst);
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    for request in 0.. {
                        let mut head = Vec::new();
                        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                            let mut chunk = [0; 1024];
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => head.extend_from_slice(&chunk[..n]),
                            }
                        }
                        seen[1].fetch_add(1, SeqCst);
                        if let Reply::Close = reply(connection, request) {
                            let _ = tls.into_inner().0.shutdown().await;
                            return;
                        }
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if tls.write_all(answer).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (url, counts)
    }

    /// Over HTTPS a server that closes the kept-alive connection without
    /// TLS close_notify costs the request one more send too.
    #[tokio::test]
    async fn a_request_whose_tls_connection_closes_without_close_notify_is_sent_once_more() {
        let (url, counts) = tls_server(|connection, request| match (connection, request) {
            (0, 1) => Reply::Close,
            _ => Reply::Answer,
        })
        .await;
        let (client, fresh) = tls_clients();
        for _ in 0..2 {
            let response = send(client.get(&url), &fresh).await.expect("answered");
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        assert_eq!(counted(&counts), [2, 3]);
    }

    /// When the second send meets the same close, the caller gets the first,
    /// which says nothing of the response arrived.
    #[tokio::test]
    async fn a_tls_close_before_any_response_is_told_as_one() {
        let (url, counts) = tls_server(|_, _| Reply::Close).await;
        let (client, fresh) = tls_clients();
        let error = send(client.get(&url), &fresh).await.unwrap_err();
        assert!(transient::transport_failed_unanswered(&error), "{error:?}");
        assert_eq!(
            transient::transport_detail(&error).as_deref(),
            Some("connection closed before a response arrived")
        );
        assert_eq!(counted(&counts), [2, 2]);
    }

    /// What an HTTP/2 test server does with a stream, by the number of the
    /// connection and of the stream on it.
    #[derive(Clone, Copy)]
    enum Stream {
        Answer,
        /// End the connection with its open streams: no GOAWAY and no TLS
        /// close_notify.
        Close,
        /// Reset the connection with its open streams. Only as the first
        /// stream of a connection, which is then set up to end with a reset.
        Abort,
        /// Reset the stream with INTERNAL_ERROR.
        Reset,
    }

    /// An HTTP/2 server over TLS that replies as `reply` says, and counts
    /// connections and streams.
    async fn h2_server(
        reply: fn(usize, usize) -> Stream,
    ) -> (String, std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>) {
        use std::sync::atomic::Ordering::SeqCst;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_config(b"h2", false));
        let counts = std::sync::Arc::new([0, 0].map(std::sync::atomic::AtomicUsize::new));
        let seen = std::sync::Arc::clone(&counts);
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let connection = seen[0].fetch_add(1, SeqCst);
                if let Stream::Abort = reply(connection, 0) {
                    socket.set_zero_linger().unwrap();
                }
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let Ok(mut h2) = h2::server::handshake(tls).await else {
                        return;
                    };
                    for stream in 0.. {
                        let Some(Ok((_, mut respond))) = h2.accept().await else {
                            return;
                        };
                        seen[1].fetch_add(1, SeqCst);
                        match reply(connection, stream) {
                            Stream::Answer => {
                                tokio::spawn(async move {
                                    let head = hyper::Response::new(());
                                    let mut body = respond.send_response(head, false).unwrap();
                                    let _ = body.send_data(bytes::Bytes::from_static(b"ok"), true);
                                });
                            }
                            Stream::Close | Stream::Abort => return,
                            Stream::Reset => respond.send_reset(h2::Reason::INTERNAL_ERROR),
                        }
                    }
                });
            }
        });
        (url, counts)
    }

    /// A server that wants a client certificate rejects its absence after
    /// the client's side of a TLS 1.3 handshake is done, so the failure
    /// reaches the first request, which is not sent again.
    #[tokio::test]
    async fn a_request_refused_for_a_missing_client_certificate_is_not_sent_again() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_config(b"http/1.1", true));
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counted.fetch_add(1, SeqCst);
                // Read what the client sent before closing, so that no
                // reset can overtake the alert.
                if let Err((_, mut socket)) = acceptor.accept(socket).into_fallible().await {
                    let _ = socket.read_to_end(&mut Vec::new()).await;
                }
            }
        });
        let (client, fresh) = tls_clients();
        let error = send(client.get(&url), &fresh).await.unwrap_err();
        assert!(!transient::transport_failed_unanswered(&error), "{error:?}");
        until(|| accepted.load(SeqCst) > 0).await;
        assert_eq!(accepted.load(SeqCst), 1);
    }

    /// An HTTP/2 connection that ends under an open stream, closed or reset,
    /// fails it to the caller, whose retry rule takes it: nothing is sent
    /// again over HTTP/2, also inside a proxy's tunnel, where the client's
    /// own connection is to the proxy.
    #[tokio::test]
    async fn an_http2_stream_whose_connection_ends_is_not_sent_again() {
        let replies: [fn(usize, usize) -> Stream; 2] = [
            |connection, _| [Stream::Close, Stream::Answer][connection.min(1)],
            |connection, _| [Stream::Abort, Stream::Answer][connection.min(1)],
        ];
        let (proxy, tunnels) = tunnel_proxy().await;
        for (reply, proxy) in replies
            .into_iter()
            .flat_map(|r| [(r, None), (r, Some(&*proxy))])
        {
            let tunneled = tunnels.load(std::sync::atomic::Ordering::SeqCst);
            let (url, counts) = h2_server(reply).await;
            let (client, fresh) = tls_clients_through(proxy);
            let error = send(client.get(&url), &fresh).await.unwrap_err();
            assert!(!transient::transport_failed_unanswered(&error), "{error:?}");
            assert!(transient::transport_is_retryable(&error), "{error:?}");
            assert_eq!(counted(&counts), [1, 1]);
            let response = client.get(&url).send().await.expect("answered");
            assert_eq!(response.version(), reqwest::Version::HTTP_2);
            let through = tunnels.load(std::sync::atomic::Ordering::SeqCst) - tunneled;
            assert_eq!(through, if proxy.is_some() { 2 } else { 0 });
        }
    }

    /// An HTTP/2 stream the server resets is its answer, not sent again.
    #[tokio::test]
    async fn an_http2_stream_reset_by_the_server_is_not_sent_again() {
        let (url, counts) = h2_server(|_, _| Stream::Reset).await;
        let (client, fresh) = tls_clients();
        let error = send(client.get(&url), &fresh).await.unwrap_err();
        assert!(!transient::transport_failed_unanswered(&error), "{error:?}");
        assert_eq!(counted(&counts), [1, 1]);
    }

    /// A second send that fails too leaves the caller the close, as it was
    /// before there was a second send: here a connection the server then
    /// refuses would otherwise read as a host that never answered.
    #[tokio::test]
    async fn a_failed_second_send_leaves_the_caller_the_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn read_head(socket: &mut tokio::net::TcpStream) {
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0, "the request ended early");
                head.extend_from_slice(&chunk[..n]);
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            drop(listener);
            read_head(&mut socket).await;
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            socket.write_all(answer).await.unwrap();
            read_head(&mut socket).await;
        });
        let client = client();
        let response = send(client.get(&url), fresh).await.expect("answered");
        assert_eq!(response.text().await.unwrap(), "ok");
        let error = send(client.get(&url), fresh).await.unwrap_err();
        served.await.unwrap();
        assert!(transient::transport_failed_unanswered(&error), "{error:?}");
    }

    /// A server that closes every connection on reading its second request
    /// fails no second send: the pooled connections all close under their
    /// next request, and the second send leaves on a new connection, also
    /// when the fresh client has sent one before.
    #[tokio::test]
    async fn a_second_send_does_not_meet_another_closed_connection() {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let counts = std::sync::Arc::new([0, 0].map(std::sync::atomic::AtomicUsize::new));
        let seen = std::sync::Arc::clone(&counts);
        // Every connection answers one request and closes on reading the
        // next; the first three answer theirs all together.
        let together = std::sync::Arc::new(tokio::sync::Barrier::new(3));
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let connection = seen[0].fetch_add(1, SeqCst);
                let (seen, together) = (seen.clone(), together.clone());
                tokio::spawn(async move {
                    for request in 0.. {
                        let mut head = Vec::new();
                        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                            let mut chunk = [0; 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => head.extend_from_slice(&chunk[..n]),
                            }
                        }
                        seen[1].fetch_add(1, SeqCst);
                        if request > 0 {
                            return;
                        }
                        if connection < 3 {
                            together.wait().await;
                        }
                        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if socket.write_all(answer).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let client = client();
        let (a, b, c) = tokio::join!(
            client.get(&url).send(),
            client.get(&url).send(),
            client.get(&url).send()
        );
        for response in [a, b, c] {
            assert_eq!(response.unwrap().text().await.unwrap(), "ok");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let fresh = fresh().unwrap();
        for _ in 0..3 {
            let response =
                (send(client.get(&url), || Some(fresh.clone())).await).expect("answered");
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        assert_eq!(counted(&counts), [6, 9]);
    }
}
