//! Version 2 over real sockets: the endpoint's `PostQuantum` settings, the
//! two-frame first flight, and `Connection::connect_post_quantum`.
//!
//! The frames themselves are `fectp-core`'s `tests/post_quantum.rs`; what is
//! here is everything an endpoint adds around them — the wait for the
//! `KemKey`, resending both frames together, which versions each setting
//! answers, and the reply that no longer fits.

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::Echo;
use fectp::{Connection, Endpoint, Event, Identity, PayloadType, PeerId, PostQuantum};

const TIMEOUT: Duration = Duration::from_secs(10);

/// How a connect ended, and the server's handle and 0-RTT data for it.
type Outcome = (Result<PeerId, ()>, Option<(PeerId, Vec<u8>)>);

/// Polls both endpoints until `client` reports how its connect ended, and
/// returns that with the server's handle for the same session, if any.
fn handshake(
    client: &mut Endpoint,
    server: &mut Endpoint,
    server_addr: SocketAddr,
    zero_rtt: &[u8],
) -> Outcome {
    let server_key = *server.public_key().expect("public-key mode");
    let id = client
        .connect_and_send(server_addr, Some(&server_key), zero_rtt)
        .expect("connect");
    let deadline = Instant::now() + TIMEOUT;
    let mut accepted = None;
    let mut outcome = None;
    while Instant::now() < deadline && (outcome.is_none() || accepted.is_none()) {
        if let Ok(Event::Connected { peer, zero_rtt, .. }) =
            server.poll(Some(Duration::from_millis(5)))
        {
            accepted = Some((peer, zero_rtt));
        }
        match client.poll(Some(Duration::from_millis(5))) {
            Ok(Event::Connected { peer, .. }) if peer == id => outcome = Some(Ok(peer)),
            Ok(Event::ConnectFailed { peer }) if peer == id => {
                outcome = Some(Err(()));
                break;
            }
            _ => {}
        }
    }
    (
        outcome.expect("the connect ended one way or the other"),
        accepted,
    )
}

fn pair(
    client_setting: PostQuantum,
    server_setting: PostQuantum,
) -> (Endpoint, Endpoint, SocketAddr) {
    let mut client = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("client");
    let mut server = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("server");
    client
        .set_post_quantum(client_setting)
        .expect("client setting");
    server
        .set_post_quantum(server_setting)
        .expect("server setting");
    // A refused connect should be over in well under the test timeout.
    client.set_handshake_attempts(2);
    let addr = server.local_addr().expect("addr");
    (client, server, addr)
}

fn exchanges(client: &mut Endpoint, server: &mut Endpoint, to_server: PeerId) -> bool {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        let _ = client.send(to_server, b"ping", PayloadType::Opaque);
        let until = Instant::now() + Duration::from_millis(100);
        while Instant::now() < until {
            if let Ok(Event::Message { data, .. }) = server.poll(Some(Duration::from_millis(5))) {
                if data == b"ping" {
                    return true;
                }
            }
            let _ = client.poll(Some(Duration::from_millis(1)));
        }
    }
    false
}

#[test]
fn a_post_quantum_connect_reaches_a_default_server() {
    let (mut client, mut server, addr) = pair(PostQuantum::Connect, PostQuantum::default());
    let (outcome, accepted) = handshake(&mut client, &mut server, addr, b"early");
    let id = outcome.expect("connected");
    let (server_side, zero_rtt) = accepted.expect("the server filed it");
    assert_eq!(zero_rtt, b"early", "0-RTT data still arrives in version 2");
    assert!(client.is_post_quantum(id));
    assert!(server.is_post_quantum(server_side));
    assert!(exchanges(&mut client, &mut server, id));
}

#[test]
fn the_default_still_connects_in_version_1() {
    assert_eq!(PostQuantum::default(), PostQuantum::Accept);
    let (mut client, mut server, addr) = pair(PostQuantum::default(), PostQuantum::default());
    let (outcome, accepted) = handshake(&mut client, &mut server, addr, b"");
    let id = outcome.expect("connected");
    assert!(!client.is_post_quantum(id));
    assert!(!server.is_post_quantum(accepted.expect("filed").0));
}

#[test]
fn a_server_that_requires_it_ignores_version_1() {
    let (mut client, mut server, addr) = pair(PostQuantum::Accept, PostQuantum::Require);
    let (outcome, accepted) = handshake(&mut client, &mut server, addr, b"");
    assert!(outcome.is_err(), "a version-1 connect must not be answered");
    assert!(accepted.is_none());

    let (mut client, mut server, addr) = pair(PostQuantum::Require, PostQuantum::Require);
    let (outcome, _) = handshake(&mut client, &mut server, addr, b"");
    assert!(outcome.is_ok(), "version 2 is");
}

#[test]
fn a_server_with_it_off_ignores_version_2_and_nothing_falls_back() {
    let (mut client, mut server, addr) = pair(PostQuantum::Connect, PostQuantum::Off);
    let (outcome, accepted) = handshake(&mut client, &mut server, addr, b"");
    assert!(
        outcome.is_err(),
        "no answer, and no quiet retry in version 1"
    );
    assert!(accepted.is_none());
}

#[test]
fn a_handshake_reply_has_42_bytes_while_version_2_is_answered() {
    let mut server = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("server");
    assert!(server.set_handshake_reply(&[0; 42]).is_ok());
    assert!(server.set_handshake_reply(&[0; 43]).is_err());

    server.set_post_quantum(PostQuantum::Off).expect("off");
    assert!(server.set_handshake_reply(&[0; 1130]).is_ok());
    assert!(
        server.set_post_quantum(PostQuantum::Accept).is_err(),
        "the reply already set would not fit"
    );
    assert_eq!(
        server.post_quantum(),
        PostQuantum::Off,
        "and nothing changed"
    );
}

#[test]
fn the_reply_arrives_through_a_version_2_handshake() {
    let mut server = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("server");
    server.set_handshake_reply(b"welcome").expect("reply");
    let echo = Echo::with(server, true);
    let server_key = echo.public();
    let conn =
        Connection::connect_post_quantum(echo.addr(), &server_key, &Identity::generate(), b"")
            .expect("connect");
    assert!(conn.is_post_quantum().expect("open"));
    conn.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    let mut buf = [0u8; 64];
    let n = conn.recv(&mut buf).expect("the reply");
    assert_eq!(&buf[..n], b"welcome");
}

#[test]
fn a_connection_resumes_into_version_2() {
    let echo = Echo::start();
    let server_key = echo.public();
    let identity = Identity::generate();
    let first = Connection::connect_post_quantum(echo.addr(), &server_key, &identity, b"")
        .expect("connect");
    let ticket = first.resumption_ticket().expect("ticket");
    assert_eq!(ticket.version(), fectp::VERSION_2);
    drop(first);

    let resumed = Connection::resume(echo.addr(), &ticket, &server_key).expect("resume");
    assert!(resumed.is_post_quantum().expect("open"));
    assert!(echo_once(&resumed, b"after resumption"));
}

fn echo_once(conn: &Connection, message: &[u8]) -> bool {
    conn.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let mut buf = vec![0u8; 1024];
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        let _ = conn.send(message, PayloadType::Opaque);
        if let Ok(n) = conn.recv(&mut buf) {
            if buf[..n] == *message {
                return true;
            }
        }
    }
    false
}

// --------------------------------------------- the two frames, on a bad path

/// Forwards one client's datagrams to a server and back, holding or dropping
/// the client's first `KemKey`.
struct Relay {
    addr: SocketAddr,
    seen_kem_keys: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Copy)]
enum Fault {
    /// The first `KemKey` never arrives.
    DropFirstKemKey,
    /// The first `KemKey` arrives before the `HandshakeInit` it follows.
    KemKeyFirst,
}

/// The low nibble of a frame's first byte is its type; 14 is `KemKey`.
fn is_kem_key(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|b| b & 0x0f == 14)
}

fn is_init(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|b| b & 0x0f == 1)
}

impl Relay {
    fn start(server: SocketAddr, fault: Fault) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("relay");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("timeout");
        let addr = socket.local_addr().expect("addr");
        let seen = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (count, flag) = (Arc::clone(&seen), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut client = None;
            let mut held: Option<Vec<u8>> = None;
            let mut faulted = false;
            while !flag.load(Ordering::Relaxed) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let datagram = &buf[..n];
                if from == server {
                    if let Some(client) = client {
                        let _ = socket.send_to(datagram, client);
                    }
                    continue;
                }
                client = Some(from);
                if is_kem_key(datagram) {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                match fault {
                    Fault::DropFirstKemKey if !faulted && is_kem_key(datagram) => {
                        faulted = true;
                        continue;
                    }
                    Fault::KemKeyFirst if !faulted && is_init(datagram) => {
                        held = Some(datagram.to_vec());
                        continue;
                    }
                    Fault::KemKeyFirst if !faulted && is_kem_key(datagram) => {
                        faulted = true;
                        let _ = socket.send_to(datagram, server);
                        if let Some(init) = held.take() {
                            let _ = socket.send_to(&init, server);
                        }
                        continue;
                    }
                    _ => {}
                }
                let _ = socket.send_to(datagram, server);
            }
        });
        Self {
            addr,
            seen_kem_keys: seen,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn connects_through(fault: Fault) {
    let echo = Echo::start();
    let relay = Relay::start(echo.addr(), fault);
    let conn =
        Connection::connect_post_quantum(relay.addr, &echo.public(), &Identity::generate(), b"")
            .expect("the handshake recovers by resending both frames");
    assert!(conn.is_post_quantum().expect("open"));
    assert!(
        relay.seen_kem_keys.load(Ordering::Relaxed) >= 2,
        "the KemKey was sent again with the HandshakeInit"
    );
    assert!(echo_once(&conn, b"through the relay"));
}

#[test]
fn a_lost_kem_key_is_recovered_by_the_retransmission() {
    connects_through(Fault::DropFirstKemKey);
}

#[test]
fn a_kem_key_that_overtakes_its_handshake_is_recovered_too() {
    connects_through(Fault::KemKeyFirst);
}

// ------------------------------------------- what a stranger can make it send

/// A raw version-2 initiator on its own socket: the frames, not an endpoint,
/// so a test can send exactly the bytes it means to.
struct RawClient {
    socket: UdpSocket,
    init: Vec<u8>,
    kem_key: Vec<u8>,
}

impl RawClient {
    fn new(bind: &str, server_public: &fectp_core::PublicKey, session_id: u32) -> Option<Self> {
        use fectp_core::keys::Keypair;
        use fectp_core::session::{Capabilities, Initiator, KEM_KEY_FRAME_LEN};
        let socket = UdpSocket::bind(bind).ok()?;
        socket
            .set_read_timeout(Some(Duration::from_millis(30)))
            .expect("timeout");
        let mut initiator = Initiator::post_quantum(
            Keypair::generate(&mut rand_core::UnwrapErr(getrandom::SysRng)),
            *server_public,
            session_id,
            Capabilities::minimal(1200),
        )
        .expect("initiator");
        let mut init = vec![0u8; 1200];
        let n = initiator
            .write_init(&mut rand_core::UnwrapErr(getrandom::SysRng), b"", &mut init)
            .expect("init");
        init.truncate(n);
        let mut kem_key = vec![0u8; KEM_KEY_FRAME_LEN];
        initiator.write_kem_key(&mut kem_key).expect("kem key");
        Some(Self {
            socket,
            init,
            kem_key,
        })
    }

    /// Sends `frame`, lets the server run, and counts what comes back.
    fn replies_to(&self, frame: &[u8], server: &mut Endpoint, addr: SocketAddr) -> usize {
        self.socket.send_to(frame, addr).expect("send");
        for _ in 0..10 {
            let _ = server.poll(Some(Duration::from_millis(2)));
        }
        let mut buf = [0u8; 2048];
        let mut replies = 0;
        while self.socket.recv_from(&mut buf).is_ok() {
            replies += 1;
        }
        replies
    }
}

#[test]
fn only_a_full_kem_key_brings_back_a_version_2_reply_and_only_eight_times() {
    let mut server = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("server");
    let addr = server.local_addr().expect("addr");
    let public = *server.public_key().expect("public");
    let client = RawClient::new("127.0.0.1:0", &public, 0x0eed).expect("client");

    assert_eq!(
        client.replies_to(&client.init, &mut server, addr),
        0,
        "waits for the key"
    );
    assert_eq!(
        client.replies_to(&client.kem_key, &mut server, addr),
        1,
        "answered"
    );

    // The header alone is 14 bytes; the reply is 1,158. Nor does the whole
    // HandshakeInit, at 150, buy it back: only a frame at least as long.
    assert_eq!(client.replies_to(&client.init[..14], &mut server, addr), 0);
    assert_eq!(client.replies_to(&client.init, &mut server, addr), 0);
    assert_eq!(
        client.replies_to(&client.kem_key[..14], &mut server, addr),
        0
    );

    let resent: usize = (0..12)
        .map(|_| client.replies_to(&client.kem_key, &mut server, addr))
        .sum();
    assert_eq!(resent, 8, "HANDSHAKE_REPLIES resends, not one more");
}

#[test]
fn one_address_cannot_push_another_out_of_the_kem_key_table() {
    let mut server = Endpoint::bind("127.0.0.1:0", Identity::generate()).expect("server");
    let addr = server.local_addr().expect("addr");
    let public = *server.public_key().expect("public");

    let victim = RawClient::new("127.0.0.1:0", &public, 0x7777).expect("victim");
    assert_eq!(victim.replies_to(&victim.init, &mut server, addr), 0);

    // One version-2 opening frame, replayed from a port for every place in the
    // table and more. Another loopback address, so it is not the victim's IP.
    let Some(attacker) = RawClient::new("127.0.0.2:0", &public, 0x6666) else {
        eprintln!("skipped: 127.0.0.2 cannot be bound here");
        return;
    };
    let ports: Vec<UdpSocket> = (0..fectp::MAX_PENDING_KEM_KEYS + 8)
        .map(|_| UdpSocket::bind("127.0.0.2:0").expect("port"))
        .collect();
    for port in &ports {
        port.send_to(&attacker.init, addr).expect("send");
        for _ in 0..3 {
            let _ = server.poll(Some(Duration::from_millis(1)));
        }
    }

    assert_eq!(
        victim.replies_to(&victim.kem_key, &mut server, addr),
        1,
        "the victim's handshake must still be waiting for its key"
    );
}
