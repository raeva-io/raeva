//! Ordinary HTTP/1.1 fixtures. Transport failures belong in individual tests,
//! except a connection closed or reset in place of an answer
//! ([`Response::unanswered`], [`Response::reset`]).

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::net::ClosedPort;

/// Reads from `stream` until the request head ends with a blank line.
///
/// Returns the bytes read so far, which can include the start of a body, or
/// `None` when the peer closes or fails first. For raw test servers that
/// need byte-level control of the response; [`StubServer`] covers the rest.
pub async fn read_request_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0_u8; 4096];
    while !head_complete(&head) {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    Some(head)
}

pub fn read_request_head_blocking(stream: &mut impl std::io::Read) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0_u8; 4096];
    while !head_complete(&head) {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    Some(head)
}

fn head_complete(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|window| window == b"\r\n\r\n")
}

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Request text, including the body, for credential and payload assertions.
    pub raw: String,
    /// Which request this is on its connection, from 1.
    pub on_connection: usize,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// How long the server waits before it sends the response, while it
    /// goes on serving other connections.
    pub delay: Option<std::time::Duration>,
    /// Whether the server closes the connection instead of answering.
    pub unanswered: bool,
    /// Whether the server resets the connection instead of answering.
    pub reset: bool,
    /// The pieces the body is sent in, and the wait before each piece
    /// after the first, as a slow server sends it.
    pub trickle: Option<(usize, std::time::Duration)>,
}

impl Response {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            delay: None,
            unanswered: false,
            reset: false,
            trickle: None,
        }
    }

    /// No answer: the server closes the connection once it has read the
    /// request, as one that drops a kept-alive connection while the next
    /// request is on its way down it does.
    pub fn unanswered() -> Self {
        Self {
            unanswered: true,
            ..Self::new(0, "")
        }
    }

    /// No answer: the server resets the connection once it has read the
    /// request, as a server's kernel does when the server closes it with
    /// the request unread.
    pub fn reset() -> Self {
        Self {
            reset: true,
            ..Self::unanswered()
        }
    }

    pub fn delayed(mut self, delay: std::time::Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// This response with its body sent in `pieces` pieces, `gap` apart.
    pub fn trickled(mut self, pieces: usize, gap: std::time::Duration) -> Self {
        self.trickle = Some((pieces, gap));
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Default)]
struct State {
    connections: AtomicUsize,
    answered: AtomicUsize,
    requests: Mutex<Vec<Request>>,
    /// Whether the next connection holds the port for [`StubServer::close`]
    /// rather than being served, and that connection's accepting end.
    hold: std::sync::atomic::AtomicBool,
    held: Mutex<Option<std::net::TcpStream>>,
}

/// Runs on its own thread so synchronous tests and subprocesses can use it too.
/// Dropping the fixture stops the listener and all open connections, then joins.
///
/// Connections stay open between requests unless the request or the response
/// says `Connection: close`. A host's packet filter can keep state for every
/// loopback connection until a while after it closes; once that table is
/// full, new connections hang for seconds or time out.
pub struct StubServer {
    addr: SocketAddr,
    state: Arc<State>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl StubServer {
    /// The handler runs on the server's only runtime thread. It must not wait
    /// for anything the test releases after `stop()` or drop, which join that
    /// thread.
    pub fn start(handler: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind HTTP stub");
        let addr = listener.local_addr().expect("HTTP stub address");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let state = Arc::new(State::default());
        let serving = state.clone();
        let (shutdown, mut stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("HTTP stub runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
                let handler = Arc::new(handler);
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        result = tasks.join_next(), if !tasks.is_empty() => {
                            result.expect("connection task").expect("HTTP handler panicked");
                        }
                        accepted = listener.accept() => {
                            let (socket, _) = accepted.expect("accept HTTP connection");
                            if serving.hold.swap(false, Ordering::SeqCst) {
                                let socket = socket.into_std().expect("holding connection");
                                *serving.held.lock().expect("held connection") = Some(socket);
                                continue;
                            }
                            serving.connections.fetch_add(1, Ordering::SeqCst);
                            let handler = handler.clone();
                            let state = serving.clone();
                            tasks.spawn(async move {
                                let _ = serve(socket, &*handler, &state).await;
                            });
                        }
                    }
                }
                tasks.abort_all();
                while let Some(result) = tasks.join_next().await {
                    if let Err(error) = result {
                        assert!(error.is_cancelled(), "HTTP handler panicked: {error}");
                    }
                }
            });
        });
        Self {
            addr,
            state,
            shutdown: Some(shutdown),
            thread: Some(thread),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    pub fn answered(&self) -> usize {
        self.state.answered.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<Request> {
        self.state.requests.lock().expect("request log").clone()
    }

    pub fn stop(self) {
        drop(self);
    }

    /// Stop the server and keep its port, which then refuses connections
    /// while the returned value lives, rather than free it for the next
    /// server that binds port 0. No request may be under way: the next
    /// connection is the one that holds the port.
    pub fn close(self) -> ClosedPort {
        self.state.hold.store(true, Ordering::SeqCst);
        let connection = std::net::TcpStream::connect(self.addr).expect("connect to hold the port");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let accepted = loop {
            if let Some(accepted) = self.state.held.lock().expect("held connection").take() {
                break accepted;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the stub accepted no connection to hold its port"
            );
            thread::sleep(std::time::Duration::from_millis(1));
        };
        drop(self);
        ClosedPort::held(accepted, connection)
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        let _ = self.shutdown.take().expect("shutdown sender").send(());
        let result = self.thread.take().expect("server thread").join();
        if !thread::panicking() {
            result.expect("HTTP stub panicked");
        }
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

async fn serve(
    socket: tokio::net::TcpStream,
    handler: &impl Fn(&Request) -> Response,
    state: &State,
) -> std::io::Result<()> {
    let mut socket = BufReader::new(socket);
    let mut on_connection = 0;
    loop {
        on_connection += 1;
        let mut raw = String::new();
        if socket.read_line(&mut raw).await? == 0 {
            return Ok(());
        }
        let mut parts = raw.split_whitespace();
        let method = parts.next().expect("request method").to_string();
        let path = parts.next().expect("request path").to_string();
        let mut headers = Vec::new();
        loop {
            let start = raw.len();
            let read = socket.read_line(&mut raw).await?;
            assert_ne!(read, 0, "request ended before its headers were complete");
            let line = raw[start..].trim_end();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').expect("request header");
            headers.push((name.to_string(), value.trim().to_string()));
        }
        let length = header(&headers, "Content-Length")
            .map(|value| value.parse().expect("request Content-Length"))
            .unwrap_or(0);
        let mut body = vec![0; length];
        socket
            .read_exact(&mut body)
            .await
            .expect("request ended before its body was complete");
        raw.push_str(&String::from_utf8_lossy(&body));
        let request = Request {
            method,
            path,
            headers,
            body,
            raw,
            on_connection,
        };
        state
            .requests
            .lock()
            .expect("request log")
            .push(request.clone());
        let response = handler(&request);
        if response.reset {
            return socket.get_ref().set_zero_linger();
        }
        if response.unanswered {
            return socket.get_mut().shutdown().await;
        }
        let keep_alive = !header(&response.headers, "Connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
            && !request
                .header("Connection")
                .is_some_and(|value| value.eq_ignore_ascii_case("close"));
        let mut head = format!("HTTP/1.1 {} Stub\r\n", response.status);
        for (name, value) in &response.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if header(&response.headers, "Content-Length").is_none() {
            head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
        }
        head.push_str("\r\n");
        if let Some(delay) = response.delay {
            tokio::time::sleep(delay).await;
        }
        // Counted before writing: a client that has read the response must
        // already see it in `answered()`.
        state.answered.fetch_add(1, Ordering::SeqCst);
        socket.get_mut().write_all(head.as_bytes()).await?;
        if request.method != "HEAD" {
            match response.trickle {
                Some((pieces, gap)) => {
                    let size = response.body.len().div_ceil(pieces.max(1)).max(1);
                    for (at, piece) in response.body.chunks(size).enumerate() {
                        if at > 0 {
                            tokio::time::sleep(gap).await;
                        }
                        socket.get_mut().write_all(piece).await?;
                        socket.get_mut().flush().await?;
                    }
                }
                None => socket.get_mut().write_all(&response.body).await?,
            }
        }
        if !keep_alive {
            return socket.get_mut().shutdown().await;
        }
    }
}
