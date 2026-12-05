//! Network endpoints for transport failure tests.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A loopback port that refuses every connection.
///
/// The port is the local end of an established loopback connection, so it
/// stays reserved while this value lives and nothing listens on it. A socket
/// that is only bound would do on Linux, but macOS silently drops connection
/// attempts to one, and they time out instead of being refused.
pub struct RefusingPort {
    _connection: TcpStream,
    _peer: TcpStream,
    addr: SocketAddr,
}

impl RefusingPort {
    pub fn bind() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind peer listener");
        let connection = TcpStream::connect(listener.local_addr().expect("peer address"))
            .expect("connect reserved port");
        let (peer, _) = listener.accept().expect("accept reserved connection");
        let addr = connection.local_addr().expect("refusing port address");
        Self {
            _connection: connection,
            _peer: peer,
            addr,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// A loopback port that refuses every connection and that no other server
/// can take while this value lives, though one listened on it before:
/// the port of a stopped [`crate::http::StubServer`], or one to listen on
/// later with [`ClosedPort::listen`].
///
/// A server's port, once closed, is free for the next one that binds port
/// 0, of this test or of another running beside it, which then answers
/// requests meant to find nothing there. This port is held instead by the
/// accepting end of an established loopback connection, as
/// [`RefusingPort`] holds its own, and nothing listens on it.
pub struct ClosedPort {
    accepted: TcpStream,
    connection: TcpStream,
    addr: SocketAddr,
}

impl ClosedPort {
    pub fn bind() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let connection =
            TcpStream::connect(listener.local_addr().expect("listener address")).expect("connect");
        let (accepted, _) = listener.accept().expect("accept the holding connection");
        Self::held(accepted, connection)
    }

    /// The port `accepted`, accepted from `connection`, holds once its
    /// listener has closed.
    pub(crate) fn held(accepted: TcpStream, connection: TcpStream) -> Self {
        let addr = accepted.local_addr().expect("closed port address");
        Self {
            accepted,
            connection,
            addr,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// A listener on this port. The connection that held it closes first,
    /// accepting end first, so the port waits out its close as that end's
    /// and no binding of port 0 takes it meanwhile.
    pub fn listen(self) -> TcpListener {
        let Self {
            accepted,
            connection,
            addr,
        } = self;
        drop(accepted);
        drop(connection);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match TcpListener::bind(addr) {
                Ok(listener) => return listener,
                Err(error) if Instant::now() > deadline => panic!("listen on {addr}: {error}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
    }
}

/// A loopback port whose connections time out, as a repository behind a
/// firewall that drops them: Linux drops each new connection to a listener
/// whose queue of connections not yet accepted is full, and this one has
/// room for one, which it holds.
#[cfg(target_os = "linux")]
pub struct SilentPort {
    _listener: TcpListener,
    _queued: TcpStream,
    addr: SocketAddr,
}

#[cfg(target_os = "linux")]
impl SilentPort {
    pub fn bind() -> Self {
        // A thread of its own, so a test on a runtime may bind one too.
        let listener = std::thread::spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let socket = tokio::net::TcpSocket::new_v4().expect("socket");
                socket
                    .bind((Ipv4Addr::LOCALHOST, 0).into())
                    .expect("bind silent port");
                let listener = socket.listen(0).expect("listen");
                listener.into_std().expect("silent listener")
            })
        })
        .join()
        .expect("bind silent port");
        let addr = listener.local_addr().expect("silent port address");
        let queued = TcpStream::connect(addr).expect("fill the accept queue");
        Self {
            _listener: listener,
            _queued: queued,
            addr,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// A loopback port that takes every connection and never answers, so a TLS
/// handshake with it times out within the connection timeout, as a
/// connection to a host that drops them does, on every platform. It notes
/// when it took each connection, and lets them go when dropped.
pub struct MutePort {
    addr: SocketAddr,
    taken: Arc<Mutex<Vec<Instant>>>,
    done: Arc<AtomicBool>,
}

impl MutePort {
    pub fn bind() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mute port");
        let addr = listener.local_addr().expect("mute port address");
        let taken = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let (noted, stop) = (Arc::clone(&taken), Arc::clone(&done));
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                noted.lock().expect("mute port").push(Instant::now());
                held.push(stream);
            }
        });
        Self { addr, taken, done }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// When it took each connection so far, in order.
    pub fn connections(&self) -> Vec<Instant> {
        self.taken.lock().expect("mute port").clone()
    }
}

impl Drop for MutePort {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // Wakes the thread waiting for a connection, so it ends.
        let _ = TcpStream::connect(self.addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Response, StubServer};

    /// A stopped stub's port refuses connections, no binding of port 0
    /// takes it while it is held, and a listener can take it back.
    #[test]
    fn a_closed_stub_port_refuses_and_stays_held() {
        let server = StubServer::start(|_| Response::new(404, ""));
        let closed = server.close();
        let addr = closed.addr();
        let refused = TcpStream::connect(addr).expect_err("nothing listens");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        let others: Vec<_> = (0..200)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind"))
            .collect();
        assert!(
            others
                .iter()
                .all(|other| other.local_addr().unwrap() != addr),
            "{addr} was handed out again"
        );
        let listener = closed.listen();
        assert_eq!(listener.local_addr().unwrap(), addr);
        TcpStream::connect(addr).expect("the listener answers");
    }
}
