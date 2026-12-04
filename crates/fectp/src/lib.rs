//! # FECTP
//!
//! Fast encrypted transport. Send bytes, get bytes; the encryption, framing,
//! and compression decisions are not something the caller has to think about.
//!
//! <div class="warning">
//!
//! **This has not been security-audited.** No cryptographer has reviewed the
//! handshake, the key schedule or the replay window, and none is going to:
//! [D74](https://github.com/YounghyeonPark/fectp/blob/main/docs/DECISIONS.md)
//! records that decision and what was done instead. What exists is
//! `#![forbid(unsafe_code)]` in the layers that can carry it, cross-validation
//! against [`snow`](https://docs.rs/snow) in both handshake roles, a symbolic
//! model of the resumption handshake, published test vectors, and a
//! specification written to be implemented from. That is more than most
//! unaudited transports have and it is not the same as an audit. Use it where
//! being wrong is survivable.
//!
//! </div>
//!
//! ```no_run
//! use std::time::Duration;
//! use fectp::{Connection, Endpoint, Event, Identity, PayloadType};
//!
//! # fn main() -> fectp::Result<()> {
//! // Endpoint
//! let server_identity = Identity::generate();
//! let server_public = *server_identity.public();
//! let mut server = Endpoint::bind("0.0.0.0:4433", server_identity)?;
//!
//! // Client. The server's public key must already be known; FECTP has no
//! // certificate authority to look one up from.
//! let mut client = Connection::connect("127.0.0.1:4433", &server_public, &Identity::generate())?;
//! client.send(b"hello", PayloadType::Opaque)?;
//!
//! match server.poll(Some(Duration::from_secs(1)))? {
//!     Event::Message { peer, data } => server.send(peer, &data, PayloadType::Opaque)?,
//!     _ => {}
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## What "no delay" means here
//!
//! [`Connection::send`] returns once the datagram has been handed to the
//! kernel. It does not wait for an acknowledgement, and it never coalesces
//! payloads the way a stream protocol would. Connection setup costs one round
//! trip, and the first message already carries application data, so a request
//! can be in flight before the handshake completes.
//!
//! ## Delivery guarantees
//!
//! [`Connection::send`] is fire and forget: a lost datagram stays lost, like
//! the UDP beneath it.
//!
//! [`Connection::send_reliable`] retransmits until the peer acknowledges. It is
//! reliable but **not ordered** — a message that arrives is delivered at once,
//! even if an earlier one is still in flight. Holding it back would be
//! head-of-line blocking, which is the cost this protocol exists to avoid.
//!
//! Retransmission is driven by [`Connection::recv`] and
//! [`Connection::flush`], so one of them must be called for delivery to make
//! progress.
//!
//! ## What this does not do
//!
//! **Delivery is not ordered**, by decision rather than oversight: holding a
//! message back for an earlier one is head-of-line blocking, which is the cost
//! this protocol exists to avoid. An application that needs order sequences its
//! own payloads.
//!
//! Path MTU discovery runs only up to a ceiling the application raises
//! ([`set_max_datagram`]); at the default, 1200 bytes, which any path carries,
//! there is nothing to discover. On Windows, where the don't-fragment bit
//! cannot be set safely, a size it settles on may be one that crosses the path
//! in pieces (D85, D89).
//!
//! A `Connection` does not follow a *server* that changes address — its socket
//! is connected to one — though an [`Endpoint`] follows a peer that does.
//!
//! This list has been wrong before. It said there was no congestion control for
//! three commits after congestion control was built, and said address migration
//! was absent after it was built too; no extractor catches a sentence. The
//! standing lists are `README.md` and the gaps table in `docs/DECISIONS.md`,
//! and this paragraph is the summary of them rather than a separate claim.

// Nothing here needs raw pointers, and the claim that the layers above the C
// ABI carry this was made in several documents before the attribute existed —
// the crate happened to contain no `unsafe`, which is not the same as refusing
// it. `crates/ffi` is the one crate that cannot have this, for the reasons its
// own module documentation gives.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod compress;
mod pipeline;
mod pmtu;
pub mod rendezvous;
use pipeline::{decoded_capacity, deliver, Ingested, Peer, Pending};
use pmtu::Pmtu;
mod endpoint;
pub mod udp;

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fectp_core::codec::{CODECS_CORE, CODEC_ZSTD};
use fectp_core::frame::HEADER_LEN;
use fectp_core::reliability::MessageId;
use fectp_core::session::{
    preshared_key, Initiator, ResumeInitiator, ResumptionTicket, Session, INITIATOR_OVERHEAD,
    INITIATOR_PQ_OVERHEAD, KEM_KEY_FRAME_LEN, PATH_TOKEN_LEN,
};
use fectp_core::{Keypair, PublicKey, Transport};
// `StaticKey` and `DHLEN` arrive through the `pub use` below.
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use zeroize::Zeroize;

pub use compress::PayloadType;
pub use endpoint::{
    Endpoint, Event, PeerId, PostQuantum, HANDSHAKE_ATTEMPTS, KEM_KEY_TIMEOUT,
    MAX_HANDSHAKES_PER_SECOND, MAX_MIGRATION_ATTEMPTS_PER_PEER, MAX_PEERS, MAX_PENDING_KEM_KEYS,
    MAX_PENDING_KEM_KEYS_PER_IP, MIN_KEEPALIVE, MIN_PEER_TIMEOUT,
};
pub use fectp_core::codec::{CODECS_CORE as CORE_CODECS, CODEC_HEADER_LEN as CODEC_OVERHEAD};
pub use pipeline::MAX_QUEUED;
pub use pipeline::{MAX_TICKETS, TICKET_LIFETIME};
pub use rendezvous::Rendezvous;
/// How long a handshake waits for the peer's reply before giving up.
///
/// Applies to every way of opening a connection, which is why none of them
/// takes a timeout argument.
///
/// Something like this is not optional. A responder that cannot authenticate a
/// frame simply drops it — there is no reply and no error to observe — so a
/// handshake aimed at an unreachable peer, or at the wrong static key, has
/// nothing to wait for and would wait for ever. `connect` did exactly that
/// until it was measured; `connect_with_timeout` existed beside it as the way
/// around it, which is how the argument came to be on some constructors and
/// not others.
///
/// Ten seconds is generous enough for a satellite path and short enough that
/// an unreachable peer is reported rather than waited on.
///
/// It was five, and five was too close to the work. Three lost opening frames
/// put the fourth attempt at 1.5 s on the linear 250 ms backoff — thirty per
/// cent of the budget — and a desktop that has been idle runs two to three
/// times slow, which `cargo run --release --bin idle` shows on a loopback UDP
/// echo with none of this in it. `handshake_loss.rs` failed about one run in
/// thirty, timing out at 5.02 s with every intended drop accounted for, and
/// one observed success took 2.6 s where 1.5 was nominal. Doubling it buys a
/// factor of two on a margin that was 3.3 and is now 6.6; it does not make an
/// unreachable peer noticeably slower to report, because nothing waits the
/// whole budget unless there is nothing there.
///
/// **The failure that argued for ten was mostly the test's relay.** It read in
/// a loop of 25 ms timeouts, which on Windows can swallow a datagram (D80), and
/// it counted only the drops it was told to make, so "every intended drop
/// accounted for" could not see one it made by accident. Re-measured, three
/// lost opening frames, 150 connects each: through that relay 34 took over two
/// seconds, in steps of one backoff interval — 2.54, 3.80, 5.31 s — and one
/// would have failed a five-second budget; through a relay that blocks, none
/// did, the slowest at 1.57 s. The "2.6 s where 1.5 was nominal" above is the
/// first of those steps. Ten seconds stays: a loaded host and a lossy path are
/// real, and reporting an unreachable peer five seconds later costs little.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub use fectp_core::fragment::{MAX_FRAGMENTS, MAX_MESSAGE_LEN};
/// The protocol versions: [`VERSION`] is X25519 alone, [`VERSION_2`] mixes in
/// ML-KEM-768. What [`Ticket::version`] and [`PostQuantum`] speak of.
pub use fectp_core::frame::{VERSION, VERSION_2};
pub use fectp_core::reliability::{
    INITIAL_CWND, MAX_IN_FLIGHT as MAX_UNACKED, MAX_RETRIES, MIN_CWND,
};
pub use fectp_core::session::{ResumptionTicket as Ticket, CAP_PMTU_PROBE, CAP_RELIABLE, CAP_ZSTD};
/// `StaticKey`, `DHLEN`, `ProtocolError` and `ProtocolResult` are here so that
/// implementing a [`SharedKey`] needs nothing but this crate. `ProtocolError`
/// is the error [`Error::Protocol`] already carries, named for the variant
/// that carries it. `Keypair` is deliberately not re-exported: [`Identity`] is
/// this crate's key type and two names for one idea is how they get confused.
pub use fectp_core::{
    Capabilities, Error as ProtocolError, PublicKey as PeerKey, Result as ProtocolResult,
    StaticKey, DHLEN,
};
pub use udp::{
    max_datagram, path_mtu_discovery, set_max_datagram, set_path_mtu_discovery, DatagramSocket,
    UdpTransport, DEFAULT_MAX_DATAGRAM, MIN_MAX_DATAGRAM,
};

/// Whether an I/O error is a receive timeout rather than a real failure.
///
/// Platforms disagree: Unix reports `WouldBlock`, Windows `TimedOut`.
pub(crate) fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Whether an error is the kernel reporting an ICMP message about an *earlier*
/// datagram, rather than a failure of the operation being attempted.
///
/// A UDP socket has no connection to reset, but sending to a port with nothing
/// behind it draws an ICMP unreachable, and the kernel hands that back on the
/// next call — `WSAECONNRESET` on Windows, `ECONNREFUSED` on Linux for a
/// connected socket. It says a datagram was not delivered somewhere, which for
/// a datagram protocol is Tuesday.
///
/// It matters because an endpoint serving many peers is one socket. Treating
/// this as fatal means one peer that has gone away takes down the loop serving
/// everybody else — and keep-alives make sending to a departed peer the normal
/// course of events rather than a rarity.
pub(crate) fn is_stale_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    )
}

/// Sends one frame of a reliable message, treating one too large for the path
/// as lost rather than as the connection failing: with fragmenting forbidden
/// (D89) that is what an oversize datagram becomes at the sender, and the
/// message is resent, or given up on, like any other loss.
fn send_frame(transport: &mut UdpTransport, frame: &[u8]) -> Result<()> {
    match transport.send(frame) {
        Err(e) if udp::is_too_long(&e) => Ok(()),
        other => other.map(drop).map_err(Error::Io),
    }
}

/// How long to wait for a handshake reply before sending the opening frame again.
///
/// The same schedule [`Endpoint`] already used for the connections it starts.
const HANDSHAKE_RETRY_MS: u64 = 250;

/// Sends the opening frame and waits for the reply, sending it again if either
/// goes missing.
///
/// A handshake frame is one datagram and carries no acknowledgement of its own,
/// so without this a single lost packet meant the full
/// [`HANDSHAKE_TIMEOUT`] of silence and then a failed connect — no retry, on a
/// protocol whose data path has retransmitted since the beginning. `Endpoint`
/// resent its opening frames all along; the blocking client did not, which left
/// the simpler of the two APIs the less robust one.
///
/// Backoff is linear from [`HANDSHAKE_RETRY_MS`] and the whole thing is bounded
/// by [`HANDSHAKE_TIMEOUT`], so a peer that is genuinely absent is still
/// reported inside that budget rather than waited on — it just costs a handful
/// of datagrams to establish that instead of one.
///
/// This schedule stays fixed while [`Endpoint`](crate::Endpoint)'s adapts
/// (D71). A `Connection` is one blocking call with nothing before or after it,
/// so there is nowhere to keep what a path measured and nothing to keep it
/// from: the first handshake to an address is the only handshake there is.
fn exchange_handshake(
    transport: &mut UdpTransport,
    frames: &[&[u8]],
    rx: &mut [u8],
) -> Result<usize> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

    for attempt in 1u64.. {
        // Version 2's first flight is two frames, and they go together every
        // time: a responder holds nothing for a `KemKey` that arrives alone.
        for frame in frames {
            transport.send(frame)?;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = Duration::from_millis(HANDSHAKE_RETRY_MS * attempt).min(remaining);
        transport.set_read_timeout(Some(wait))?;

        match transport.recv(rx) {
            Ok(n) => return Ok(n),
            // Nothing came back in time: assume the frame was lost and repeat
            // it. A responder that simply refused us is silent in exactly the
            // same way, which is why this is bounded rather than persistent.
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }

    Err(Error::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "no handshake reply within the handshake timeout",
    )))
}

/// Resolves the first address `addr` names.
fn resolve(addr: impl ToSocketAddrs) -> Result<SocketAddr> {
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address resolved").into())
}

/// Errors surfaced by the FECTP API.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The duplex protocol thread has stopped, so the connection is over.
    ///
    /// Either half being dropped ends it, as does an unrecoverable socket
    /// error on the thread.
    Closed,

    /// The underlying socket failed.
    Io(io::Error),
    /// A protocol-level failure from the core.
    Protocol(fectp_core::Error),
    /// A compressed payload could not be decoded.
    Decompress,
    /// The payload exceeds what one frame can carry to this peer.
    PayloadTooLarge {
        /// Bytes offered.
        len: usize,
        /// Largest payload the peer accepts in one frame.
        limit: usize,
    },
    /// The handshake did not complete.
    Handshake,
    /// Reliable messages were abandoned after exhausting their retries.
    Unacknowledged {
        /// How many messages were given up on.
        count: usize,
    },
    /// The peer does not implement the reliability layer.
    ReliabilityUnsupported,
    /// A resumption named a ticket this peer does not hold.
    UnknownTicket,
    /// The handle does not name a connected peer.
    UnknownPeer,
    /// Public-key mode needs the peer's public key, and none was given.
    MissingPeerKey,
    /// An introduction was asked for with no rendezvous connected.
    NoRendezvous,
    /// A group secret shorter than
    /// [`MIN_GROUP_SECRET`](crate::rendezvous::MIN_GROUP_SECRET).
    GroupSecretTooShort,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "transport error: {e}"),
            Error::Protocol(e) => write!(f, "protocol error: {e}"),
            Error::Decompress => f.write_str("could not decompress payload"),
            Error::PayloadTooLarge { len, limit } => {
                write!(
                    f,
                    "payload of {len} bytes exceeds the {limit}-byte frame limit"
                )
            }
            Error::Handshake => f.write_str("handshake failed"),
            Error::Unacknowledged { count } => {
                write!(f, "{count} reliable message(s) were never acknowledged")
            }
            Error::ReliabilityUnsupported => {
                f.write_str("the peer does not implement the reliability layer")
            }
            Error::UnknownTicket => f.write_str("unknown or already-used resumption ticket"),
            Error::UnknownPeer => f.write_str("no such connected peer"),
            Error::MissingPeerKey => f.write_str("public-key mode requires the peer's public key"),
            Error::NoRendezvous => f.write_str("no rendezvous is connected"),
            Error::GroupSecretTooShort => {
                f.write_str("the group secret is too short to be guessed at")
            }
            Error::Closed => f.write_str("the connection is closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<fectp_core::Error> for Error {
    fn from(e: fectp_core::Error) -> Self {
        Error::Protocol(e)
    }
}

/// Convenience alias for this crate's results.
pub type Result<T> = std::result::Result<T, Error>;

/// A long-term X25519 identity.
///
/// The secret is kept as raw bytes so it can be written to flash and restored,
/// which is how a constrained device avoids repeating a costly handshake after
/// every reset.
#[derive(Clone)]
pub struct Identity {
    secret: [u8; 32],
    public: PublicKey,
}

/// Wipes the secret when the identity goes.
///
/// A `[u8; 32]` has no destructor, so without this the long-term secret stayed
/// readable in memory the allocator was free to hand out again — demonstrated
/// in `tests/secret_wiping.rs` rather than assumed. The session keys were
/// already wiped and the keypair inside `fectp-core` is wiped by
/// `x25519-dalek`; this was the copy in between, and the one a caller holds.
///
/// `Clone` is derived, so a cloned identity wipes its own copy on its own
/// drop. Nothing here can reach a copy the caller made of the bytes
/// themselves, which is why `secret()` is documented the way it is.
impl Drop for Identity {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Identity {
    /// Generates a new identity from the operating system's RNG.
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut secret);
        Self::from_secret(secret)
    }

    /// Restores an identity from stored secret bytes.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let public = *Keypair::from_secret(secret).public();
        Self { secret, public }
    }

    /// This identity's public key, which peers need in order to reach it.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The secret bytes, for persisting to storage.
    ///
    /// This is the one way the long-term secret leaves memory that gets wiped.
    /// An `Identity` clears its own copy when it is dropped (D67), and nothing
    /// here can reach a copy the caller has made — a `Vec` it was written
    /// into, a buffer handed to a file write, a `bytes` object on the far side
    /// of a language binding. Copy it as late as possible, keep it as briefly
    /// as possible, and wipe it yourself.
    ///
    /// A binding to another language should not expose this at all. Load and
    /// store the identity behind an opaque handle and let the host name a file
    /// instead; see `docs/OTHER-LANGUAGES.md`.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    fn keypair(&self) -> Keypair {
        Keypair::from_secret(self.secret)
    }
}

impl StaticKey for Identity {
    fn public(&self) -> PublicKey {
        self.public
    }

    /// Never fails: the key is in this process, which is the thing
    /// [`SharedKey`] exists to stop being the only option.
    fn dh(&self, peer: &PublicKey) -> fectp_core::Result<[u8; DHLEN]> {
        Ok(self.keypair().dh(peer))
    }
}

/// A long-term key an [`Endpoint`] or [`Connection`] authenticates with, which
/// may not be in this process.
///
/// [`Identity`] is thirty-two bytes here in memory and is what almost every
/// caller wants. The other case is a secure element or an HSM, which performs
/// the Diffie-Hellman and never releases the key — the whole reason to have
/// one. `fectp-core` has taken a [`StaticKey`] since D76; this is what carries
/// that through the front ends.
///
/// **Shared rather than owned.** The `Arc` is the point: a device belongs to
/// the application, outlives any one handshake, and gets asked things an
/// endpoint knows nothing about — a health check, an unlock, a key rotation.
/// An endpoint that took ownership would end that.
///
/// The public half is read once and kept. An element is a chip on a bus and
/// asking it the same question on every frame would be paying for nothing.
///
/// Nothing below names another crate, which is the point of the re-exports
/// beside [`PeerKey`]: an element is implemented against `fectp` alone.
///
/// ```no_run
/// use fectp::{Connection, Endpoint, PeerKey, ProtocolResult, StaticKey, DHLEN};
/// use std::sync::Arc;
///
/// struct Element;
///
/// impl StaticKey for Element {
///     fn public(&self) -> PeerKey {
///         // Read once, at startup, from the device.
///         # unimplemented!()
///     }
///
///     fn dh(&self, peer: &PeerKey) -> ProtocolResult<[u8; DHLEN]> {
///         // Ask the device. It can be busy, locked or unplugged, which is
///         // why this may fail: return `ProtocolError::KeyUnavailable` then.
///         # unimplemented!()
///     }
/// }
///
/// # fn main() -> fectp::Result<()> {
/// # let peer_public: PeerKey = unimplemented!();
/// let element = Arc::new(Element);
/// let server = Endpoint::bind_with_key("0.0.0.0:4433", element.clone())?;
/// // The same key opens a client connection.
/// let conn = Connection::connect_with_key("host:4433", &peer_public, element, b"")?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct SharedKey {
    key: std::sync::Arc<dyn StaticKey + Send + Sync>,
    public: PublicKey,
}

impl SharedKey {
    /// Wraps a key that lives somewhere this process cannot read.
    pub fn new(key: std::sync::Arc<dyn StaticKey + Send + Sync>) -> Self {
        let public = key.public();
        Self { key, public }
    }

    /// The public half, which peers need in order to reach this key.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }
}

impl From<Identity> for SharedKey {
    fn from(identity: Identity) -> Self {
        Self::new(std::sync::Arc::new(identity))
    }
}

/// So an application that holds its element as `Arc<MyElement>` — which it
/// will, because the element is shared — passes it directly. `new` is for a
/// handle already erased to `Arc<dyn StaticKey>`, which the blanket cannot
/// cover: it is unsized.
impl<T: StaticKey + Send + Sync + 'static> From<std::sync::Arc<T>> for SharedKey {
    fn from(key: std::sync::Arc<T>) -> Self {
        Self::new(key)
    }
}

impl StaticKey for SharedKey {
    fn public(&self) -> PublicKey {
        self.public
    }

    fn dh(&self, peer: &PublicKey) -> fectp_core::Result<[u8; DHLEN]> {
        self.key.dh(peer)
    }
}

impl std::fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Capabilities this build advertises.
///
/// The core transforms are always available: they are pure integer code with
/// no allocator and no tables, so every profile can reverse them. Zstandard is
/// advertised only when this build actually has it.
/// A buffer for an opening handshake frame carrying `zero_rtt`, or the reason
/// it cannot have one.
///
/// The whole frame has to fit in `budget`, overhead included. The buffer used
/// to be `budget` *plus* the overhead, so the payload alone could fill the
/// budget and the frame went out 118 bytes over it: 1318 at the default, past
/// the 1200 that is the reason for the default and past IPv6's 1280 minimum.
/// Nothing about the path is known while a handshake runs, so this is the one
/// frame that most needs to fit. Too large a payload was refused only by the
/// buffer running out, as `BufferTooSmall`; it is refused here, saying how much
/// would have fitted.
pub(crate) fn opening_frame(budget: usize, overhead: usize, zero_rtt: &[u8]) -> Result<Vec<u8>> {
    let limit = budget.saturating_sub(overhead);
    if zero_rtt.len() > limit {
        return Err(Error::PayloadTooLarge {
            len: zero_rtt.len(),
            limit,
        });
    }
    Ok(vec![0u8; overhead + zero_rtt.len()])
}

pub(crate) fn local_capabilities() -> Capabilities {
    let has_zstd = cfg!(feature = "compress");
    Capabilities {
        // Every session answers a probe, whether or not it sends any: the
        // answer is the ordinary path response, and costs nothing to give.
        flags: CAP_RELIABLE | CAP_PMTU_PROBE | if has_zstd { CAP_ZSTD } else { 0 },
        max_frame_size: udp::max_datagram() as u16,
        codecs: CODECS_CORE | if has_zstd { CODEC_ZSTD } else { 0 },
    }
}

/// An established connection to one peer.
struct Core {
    transport: UdpTransport,
    /// Session, coding, and reliability state. Shared with the multi-client
    /// [`Endpoint`] so the two cannot drift apart.
    peer: Peer,
    tx: Vec<u8>,
    /// Data frames read while waiting for acknowledgements, held so that
    /// `flush` never has to discard one.
    inbox: VecDeque<Vec<u8>>,
    /// Origin for the millisecond clock the reliability layer is driven by.
    epoch: Instant,
    /// The caller's own receive timeout, which retransmission scheduling must
    /// not silently override.
    read_timeout: Option<Duration>,
    /// How long this connection may go without sending, or `None` to say
    /// nothing when there is nothing to say.
    keepalive: Option<Duration>,
    /// When something was last put on the wire, on the same clock as the
    /// reliability layer.
    last_sent_ms: u64,
    /// What this connection has learned about its path's frame size, when it
    /// is looking: none when discovery is off or the peer does not answer
    /// probes, and the limit is then the ceiling, as it always was.
    pmtu: Option<Pmtu>,
    /// Whether anything authenticated has arrived since the handshake. Probes
    /// wait for it, as an endpoint's do.
    spoke: bool,
}

impl Core {
    fn new(transport: UdpTransport, link: Session) -> Self {
        let size = transport.max_datagram_size();
        let caps = link.peer_capabilities();
        let cap = (caps.max_frame_size as usize).min(size);
        let pmtu =
            (udp::path_mtu_discovery() && caps.supports_pmtu_probe() && cap > udp::BASE_DATAGRAM)
                .then(|| Pmtu::new(cap, Instant::now()));
        Self {
            transport,
            peer: Peer::new(link, size),
            pmtu,
            spoke: false,
            tx: vec![0u8; size],
            inbox: VecDeque::new(),
            epoch: Instant::now(),
            read_timeout: None,
            keepalive: None,
            last_sent_ms: 0,
        }
    }

    /// Hands `self.tx[..n]` to the socket, remembering when.
    ///
    /// Every outgoing frame goes through here, because a keep-alive is
    /// measured from the last thing sent — and a NAT mapping is refreshed by
    /// any datagram, not only by an interesting one.
    fn transmit(&mut self, n: usize) -> Result<()> {
        self.transport.send(&self.tx[..n])?;
        self.last_sent_ms = self.now_ms();
        Ok(())
    }

    /// Sends a frame whose only purpose is to have been sent.
    ///
    /// A path challenge is what this uses, because it already exists, is
    /// authenticated, is 38 bytes, and is answered — so one exchange refreshes
    /// the mapping in both directions rather than only this one.
    fn send_keepalive(&mut self) -> Result<()> {
        let mut token = [0u8; PATH_TOKEN_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut token);
        let n = self.peer.challenge(&token, &mut self.tx)?;
        self.transmit(n)
    }

    /// The largest datagram to send now.
    ///
    /// The peer's own limit is applied on top of this wherever it is used.
    fn limit(&self) -> usize {
        self.pmtu
            .as_ref()
            .map_or(self.transport.max_datagram_size(), Pmtu::current)
    }

    /// How long to wait for a probe's answer before asking again.
    fn probe_retry(&self) -> Duration {
        Duration::from_millis(self.peer.retransmit.rto_ms().into())
    }

    /// Sends whatever path MTU probes are due.
    ///
    /// A probe that fails to send is left to go unanswered, which is what a
    /// size the path does not carry looks like anyway; it is not an error of
    /// the connection's.
    fn drive_pmtu(&mut self) {
        if !self.spoke {
            return;
        }
        let retry = self.probe_retry();
        let Some(pmtu) = &mut self.pmtu else {
            return;
        };
        let sends = pmtu.due(Instant::now(), retry);
        for send in sends {
            let Ok(n) = self.peer.probe(&send.token, send.size, &mut self.tx) else {
                continue;
            };
            if self.transport.send(&self.tx[..n]).is_ok() {
                self.last_sent_ms = self.now_ms();
            }
        }
    }

    /// How long until a probe is next due, if one will be.
    fn pmtu_due_in(&self) -> Option<Duration> {
        if !self.spoke {
            return None;
        }
        let at = self.pmtu.as_ref()?.next_deadline(self.probe_retry())?;
        Some(at.saturating_duration_since(Instant::now()))
    }

    /// When the next keep-alive is due, if any.
    fn keepalive_due_ms(&self) -> Option<u64> {
        self.keepalive
            .map(|every| self.last_sent_ms.saturating_add(every.as_millis() as u64))
    }

    /// Milliseconds since this connection was established.
    ///
    /// The core reliability layer never reads a clock; this is the only place
    /// time enters, which is what keeps that code portable and its tests
    /// deterministic.
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Connects to `addr`, whose static public key is `peer_public`.
    ///
    /// Costs one round trip. The peer's public key must be known in advance:
    /// the IK handshake authenticates the responder by that key, and there is
    /// no certificate authority to discover it from.
    pub fn connect(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
    ) -> Result<Self> {
        Self::connect_and_send(addr, peer_public, identity, &[])
    }

    /// Connects while carrying `zero_rtt` in the first handshake message.
    ///
    /// The data reaches the peer without waiting for the handshake to
    /// complete. It is encrypted, but protected only by the responder's static
    /// key: it has no forward secrecy and an attacker who captures the frame
    /// can replay it. Send only requests that are safe to repeat.
    ///
    /// Returns the connection and any payload the peer sent back.
    pub fn connect_and_send(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        let mut transport = UdpTransport::connect(resolve(addr)?)?;
        transport.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut conn = Self::handshake(transport, peer_public, identity, zero_rtt, false)?;
        // The handshake's deadline is not the caller's; `recv` gets its own.
        conn.set_read_timeout(None)?;
        Ok(conn)
    }

    /// Connects in protocol version 2, which mixes ML-KEM-768 into the
    /// handshake so that a recording of the session cannot be opened later by
    /// solving X25519 alone.
    ///
    /// Otherwise [`connect_and_send`](Self::connect_and_send), with two
    /// differences. The opening flight is two datagrams rather than one. And
    /// `zero_rtt` is protected by X25519 only — ML-KEM has not run when it is
    /// sealed — so it gets none of the quantum protection the session does;
    /// it is also limited to 1,050 bytes.
    ///
    /// The peer has to answer version 2: a 0.4 endpoint does by default, and
    /// a 0.3 one never will. There is no fallback to version 1, because a
    /// fallback an attacker could trigger by dropping frames would be a
    /// downgrade; a peer that does not answer is a timeout, as any silent
    /// peer is.
    pub fn connect_post_quantum(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        let mut transport = UdpTransport::connect(resolve(addr)?)?;
        transport.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut conn = Self::handshake(transport, peer_public, identity, zero_rtt, true)?;
        conn.set_read_timeout(None)?;
        Ok(conn)
    }

    /// Whether this connection's keys depend on ML-KEM-768 as well as X25519:
    /// it was opened with [`connect_post_quantum`](Self::connect_post_quantum),
    /// or resumed from a ticket of one that was.
    pub fn is_post_quantum(&self) -> bool {
        self.peer.session.version() == fectp_core::frame::VERSION_2
    }

    /// Connects with a long-term key that lives outside this process.
    ///
    /// For a secure element or an HSM, which performs the Diffie-Hellman and
    /// never releases the key. [`connect`](Self::connect) is the same thing
    /// with the key in memory and is what almost every caller wants; see
    /// [`SharedKey`].
    ///
    /// A `Connection`'s handshake happens once, here, so the key is used and
    /// released rather than held — two Diffie-Hellman operations for the
    /// initiator's side of `IK`, and the device is not touched again.
    pub fn connect_with_key(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        key: impl Into<SharedKey>,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        let mut transport = UdpTransport::connect(resolve(addr)?)?;
        transport.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut conn = Self::handshake(transport, peer_public, key.into(), zero_rtt, false)?;
        conn.set_read_timeout(None)?;
        Ok(conn)
    }

    /// The ticket that lets the next connection skip most of the handshake.
    ///
    /// Store `*ticket.key()` — 32 bytes — alongside the peer's public key, in
    /// flash on a constrained device, and hand both to
    /// [`resume`](Self::resume) next time. A ticket from a post-quantum
    /// connection needs its [`version`](ResumptionTicket::version) stored too,
    /// and rebuilding with
    /// [`from_key_and_version`](ResumptionTicket::from_key_and_version):
    /// rebuilt from the key alone it asks for a version-1 resumption, which
    /// the peer refuses.
    ///
    /// Tickets are single use. Each resumption yields a fresh one, which must
    /// replace the stored value or the next attempt will be refused.
    pub fn resumption_ticket(&self) -> ResumptionTicket {
        self.peer.session.resumption_ticket()
    }

    /// Reconnects using a ticket from an earlier session.
    ///
    /// This is the reason resumption exists: a full handshake costs each peer
    /// four X25519 operations, which on a microcontroller is on the order of a
    /// hundred milliseconds and is paid again after every reset. Resumption
    /// costs **one**, because authentication comes from the ticket rather than
    /// from static-key agreement. Fresh ephemerals are still exchanged, so the
    /// resumed session keeps forward secrecy.
    ///
    /// `peer_public` is used only to report the peer's identity on the
    /// resulting connection; the handshake does not consult it.
    ///
    /// If the peer has forgotten the ticket — it was already used, or the peer
    /// restarted — it cannot answer, and this fails with a timeout. Fall back
    /// to [`connect`](Self::connect).
    pub fn resume(
        addr: impl ToSocketAddrs,
        ticket: &ResumptionTicket,
        peer_public: &PublicKey,
    ) -> Result<Self> {
        Self::resume_and_send(addr, ticket, peer_public, &[])
    }

    /// [`resume`](Self::resume), carrying 0-RTT data in the first message.
    ///
    /// The same caveats apply as to 0-RTT on a full handshake: the data is
    /// encrypted, but replayable by anyone who captures the frame. Send only
    /// what is safe to repeat.
    pub fn resume_and_send(
        addr: impl ToSocketAddrs,
        ticket: &ResumptionTicket,
        peer_public: &PublicKey,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        let mut transport = UdpTransport::connect(resolve(addr)?)?;
        transport.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;

        let size = transport.max_datagram_size();
        let mut tx = opening_frame(
            size.min(udp::BASE_DATAGRAM),
            ResumeInitiator::OVERHEAD,
            zero_rtt,
        )?;
        let mut rx = vec![0u8; size];
        let mut scratch = vec![0u8; size];

        let mut initiator = ResumeInitiator::new(
            ticket.clone(),
            *peer_public,
            UnwrapErr(SysRng).next_u32(),
            local_capabilities(),
        )?;

        let n = initiator.write_init(&mut UnwrapErr(SysRng), zero_rtt, &mut tx)?;
        let n = exchange_handshake(&mut transport, &[&tx[..n]], &mut rx)?;
        let (session, len) = initiator.read_response(&rx[..n], &mut scratch)?;
        let reply = scratch[..len].to_vec();

        let mut conn = Self::new(transport, session);
        conn.set_read_timeout(None)?;
        conn.transport.set_read_timeout(None)?;
        conn.queue_first(reply);
        Ok(conn)
    }

    /// Connects using a pre-shared secret instead of a public key.
    ///
    /// The traffic is encrypted exactly as in public-key mode; what changes is
    /// what has to be distributed beforehand. Instead of the server's public
    /// key, both sides configure one secret — a passphrase, a device serial,
    /// bytes burned in at manufacture. For a closed system that is usually the
    /// difference between a deployment procedure and none.
    ///
    /// The handshake performs **one** Diffie-Hellman rather than four, because
    /// authentication comes from the secret rather than static-key agreement.
    /// Fresh ephemerals are still exchanged, so forward secrecy holds.
    ///
    /// The secret is symmetric: anyone holding it can impersonate either side.
    /// That is fine within one system and wrong across organisations, where
    /// [`connect`](Self::connect) and its per-peer identities belong.
    pub fn connect_psk(addr: impl ToSocketAddrs, secret: &[u8]) -> Result<Self> {
        Self::connect_psk_and_send(addr, secret, &[])
    }

    /// [`connect_psk`](Self::connect_psk), carrying 0-RTT data.
    pub fn connect_psk_and_send(
        addr: impl ToSocketAddrs,
        secret: &[u8],
        zero_rtt: &[u8],
    ) -> Result<Self> {
        // A pre-shared key and a resumption ticket drive the same handshake;
        // only the provenance of the key differs.
        let ticket = preshared_key(secret);
        let mut transport = UdpTransport::connect(resolve(addr)?)?;
        transport.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;

        let size = transport.max_datagram_size();
        let mut tx = opening_frame(
            size.min(udp::BASE_DATAGRAM),
            ResumeInitiator::OVERHEAD,
            zero_rtt,
        )?;
        let mut rx = vec![0u8; size];
        let mut scratch = vec![0u8; size];

        let mut initiator = ResumeInitiator::new(
            ticket,
            fectp_core::ANONYMOUS,
            UnwrapErr(SysRng).next_u32(),
            local_capabilities(),
        )?;
        let n = initiator.write_init(&mut UnwrapErr(SysRng), zero_rtt, &mut tx)?;
        let n = exchange_handshake(&mut transport, &[&tx[..n]], &mut rx)?;
        let (session, len) = initiator.read_response(&rx[..n], &mut scratch)?;
        let reply = scratch[..len].to_vec();

        let mut conn = Self::new(transport, session);
        conn.transport.set_read_timeout(None)?;
        conn.queue_first(reply);
        Ok(conn)
    }

    /// Puts whatever the peer sent alongside its handshake reply where
    /// `recv` will find it.
    ///
    /// It is the peer's first data, not a different kind of thing, so it
    /// arrives the way every other message does rather than as an extra return
    /// value the caller has to know about.
    fn queue_first(&mut self, first: Vec<u8>) {
        if !first.is_empty() {
            self.inbox.push_back(first);
        }
    }

    fn handshake<S: StaticKey>(
        mut transport: UdpTransport,
        peer_public: &PublicKey,
        key: S,
        zero_rtt: &[u8],
        post_quantum: bool,
    ) -> Result<Self> {
        let size = transport.max_datagram_size();
        let overhead = if post_quantum {
            INITIATOR_PQ_OVERHEAD
        } else {
            INITIATOR_OVERHEAD
        };
        // Sized for a path nothing is known about yet; `rx` stays at the
        // ceiling, because that is what this side has told the peer it can
        // receive.
        let mut tx = opening_frame(size.min(udp::BASE_DATAGRAM), overhead, zero_rtt)?;
        let mut rx = vec![0u8; size];
        let mut scratch = vec![0u8; size];

        let session_id = UnwrapErr(SysRng).next_u32();
        let mut initiator = if post_quantum {
            Initiator::post_quantum(key, *peer_public, session_id, local_capabilities())?
        } else {
            Initiator::new(key, *peer_public, session_id, local_capabilities())?
        };

        let n = initiator.write_init(&mut UnwrapErr(SysRng), zero_rtt, &mut tx)?;
        let mut kem_key = [0u8; KEM_KEY_FRAME_LEN];
        let n = if post_quantum {
            initiator.write_kem_key(&mut kem_key)?;
            exchange_handshake(&mut transport, &[&tx[..n], &kem_key], &mut rx)?
        } else {
            exchange_handshake(&mut transport, &[&tx[..n]], &mut rx)?
        };
        let (session, len) = initiator.read_response(&rx[..n], &mut scratch)?;
        let reply = scratch[..len].to_vec();

        let mut conn = Self::new(transport, session);
        conn.queue_first(reply);
        Ok(conn)
    }

    /// The peer's authenticated static public key.
    pub fn peer_public_key(&self) -> &PublicKey {
        self.peer.remote_static()
    }

    /// The peer's socket address.
    pub fn peer_addr(&self) -> Result<SocketAddr> {
        Ok(self.transport.peer_addr()?)
    }

    /// Largest uncompressed payload that fits in a single [`send`](Self::send).
    ///
    /// A larger payload can still succeed if it compresses below this limit,
    /// since what has to fit is the frame that goes on the wire.
    ///
    /// This is the limit for an *unreliable* send. A reliable one also carries
    /// a message identifier, so its limit is
    /// [`max_reliable_payload`](Self::max_reliable_payload), which is smaller.
    pub fn max_payload(&self) -> usize {
        self.peer.max_payload(self.limit())
    }

    /// Largest slice of a split message that one
    /// frame carries.
    ///
    /// A fragment gives up room to both the message identifier and the
    /// fragment descriptor.
    pub fn max_fragment_payload(&self) -> usize {
        self.peer.max_fragment_payload(self.limit())
    }

    /// Largest uncompressed payload for a single
    /// [`send_reliable`](Self::send_reliable).
    ///
    /// Smaller than [`max_payload`](Self::max_payload) by the message
    /// identifier a reliable frame carries. Anything above this needs
    /// [`send_reliable`](Self::send_reliable), which splits it across frames.
    pub fn max_reliable_payload(&self) -> usize {
        self.peer.payload_room(self.limit(), true, false)
    }

    /// Pads outgoing frames to a 64-byte boundary to mask payload lengths.
    ///
    /// Off by default: a 10-byte message becomes a 64-byte one, which is a
    /// steep price for the small messages this protocol targets. Turn it on
    /// when the lengths themselves are sensitive. The peer follows the
    /// per-frame flag, so the two directions are independent.
    pub fn set_padding(&mut self, enabled: bool) {
        self.peer.session.set_padding(enabled);
    }

    /// Sets how long [`recv`](Self::recv) waits before giving up.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        // Recorded rather than applied directly: `recv` has to wake for
        // retransmission deadlines too, so it computes the socket timeout as
        // the earlier of the two.
        self.read_timeout = timeout;
        Ok(())
    }

    /// Sends `data`, telling the transport what shape it has.
    ///
    /// Declaring a type lets a transform suited to that data run before the
    /// generic compressor. Interleaved `i16` sensor samples, for instance, are
    /// split by channel and delta-coded first, which typically beats running
    /// Zstandard on the raw bytes by a wide margin — an interleaved buffer
    /// hides its redundancy from a byte-oriented compressor.
    ///
    /// A wrong declaration is safe: the payload still round-trips, it just
    /// compresses badly. If the peer cannot reverse the transform, or coding
    /// does not actually shrink the payload, the original bytes are sent.
    pub fn send_one(&mut self, data: &[u8], payload_type: PayloadType) -> Result<()> {
        let n = self.seal(data, payload_type, None)?;
        self.transmit(n)
    }

    /// Sends `data` and keeps resending it until the peer acknowledges it.
    ///
    /// Delivery is guaranteed but **not ordered**. A message that arrives is
    /// delivered immediately, even if an earlier one is still in flight.
    /// Holding it back would be head-of-line blocking, which is the cost this
    /// protocol exists to avoid; an application that needs ordering should
    /// sequence its own payloads.
    ///
    /// Returns as soon as the first transmission is handed to the kernel.
    /// Sends one reliable frame, for a payload that fits in one.
    pub fn send_one_reliable(
        &mut self,
        data: &[u8],
        payload_type: PayloadType,
    ) -> Result<MessageId> {
        if !self.peer.session.peer_capabilities().supports_reliable() {
            // Without a peer that acknowledges, every message would be resent
            // until it was abandoned. Refusing now beats failing slowly.
            return Err(Error::ReliabilityUnsupported);
        }
        let now = self.now_ms();
        let id = self.peer.retransmit.register(now)?;
        let n = self.seal(data, payload_type, Some(id))?;
        self.transmit(n)?;
        self.peer.pending.push(Pending {
            id,
            payload_type,
            data: data.to_vec(),
            fragment: None,
            limit: self.limit(),
        });
        Ok(id)
    }

    /// Codes if it pays, then seals into `self.tx`.
    fn seal(
        &mut self,
        data: &[u8],
        payload_type: PayloadType,
        message_id: Option<MessageId>,
    ) -> Result<usize> {
        let limit = self.limit();
        self.peer
            .seal(data, payload_type, message_id, None, limit, &mut self.tx)
    }

    /// Resends whatever has timed out, and drops whatever has run out of
    /// retries.
    fn drive_retransmits(&mut self) -> Result<()> {
        let now = self.now_ms();
        let transport = &mut self.transport;
        // A retransmission is a datagram like any other and refreshes a
        // mapping like any other, so it counts. Stamped inside the closure
        // rather than around the call: `drive_retransmits` runs on every pass
        // and usually sends nothing, and stamping unconditionally would mean
        // the clock always read "just now" and a keep-alive never came due.
        let stamp = &mut self.last_sent_ms;
        let mut large_resent = false;
        self.peer.drive_retransmits(now, &mut self.tx, |frame| {
            large_resent |= frame.len() > udp::BASE_DATAGRAM;
            send_frame(transport, frame)?;
            *stamp = now;
            Ok(())
        })?;
        // A large frame needing another go is ordinary loss, or a path that
        // no longer carries large frames. Asking is how to tell.
        if large_resent {
            if let Some(pmtu) = &mut self.pmtu {
                pmtu.suspect(Instant::now());
            }
        }
        Ok(())
    }
}

/// The receive path's own resources.
///
/// Separate from [`Core`] so that a blocking read holds only this lock, and a
/// send on another thread is not waiting behind it.
struct Reader {
    /// A second handle on the same socket. One kernel socket may be sent on
    /// and received on at once; that property is the operating system's, and
    /// it is what lets the two directions run at the same time.
    transport: UdpTransport,
    rx: Vec<u8>,
    /// Decoding scratch space, grown on demand.
    scratch: Vec<u8>,
}

/// An established session with one peer.
///
/// Every method takes `&self`, so one thread may send while another is blocked
/// receiving. Nothing has to be wrapped or converted first:
///
/// ```no_run
/// # fn main() -> fectp::Result<()> {
/// # let conn: fectp::Connection = unimplemented!();
/// use fectp::PayloadType;
/// std::thread::scope(|s| {
///     s.spawn(|| loop {
///         let _ = conn.recv(&mut [0u8; 2048]);
///     });
///     conn.send(b"sent while the other thread is blocked reading", PayloadType::Opaque)
/// })?;
/// # Ok(()) }
/// ```
///
/// The two directions hold separate cipher states once the handshake splits,
/// and the state they do share — the reliability layer — sits behind a lock
/// held for microseconds, never across a blocking read.
///
/// Retransmission happens inside `recv`, [`flush`](Self::flush) and the send
/// calls, as it always has: a program that sends reliably and then calls none
/// of them will not retransmit.
pub struct Connection {
    core: Mutex<Core>,
    reader: Mutex<Reader>,
}

impl Connection {
    fn wrap(core: Core) -> Result<Self> {
        let size = core.transport.max_datagram_size();
        let reader = Reader {
            transport: core.transport.try_clone()?,
            rx: vec![0u8; size],
            scratch: vec![0u8; size],
        };
        Ok(Self {
            core: Mutex::new(core),
            reader: Mutex::new(reader),
        })
    }

    fn core(&self) -> Result<std::sync::MutexGuard<'_, Core>> {
        self.core.lock().map_err(|_| Error::Closed)
    }

    // ── opening a connection ──────────────────────────────────────────────

    /// Connects to a peer whose public key is already known.
    pub fn connect(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
    ) -> Result<Self> {
        Self::wrap(Core::connect(addr, peer_public, identity)?)
    }

    /// [`connect`](Self::connect), carrying a payload in the first message.
    ///
    /// That payload is encrypted but **replayable** and has no forward
    /// secrecy; see `SPEC.md` §4.4.1.
    pub fn connect_and_send(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        Self::wrap(Core::connect_and_send(
            addr,
            peer_public,
            identity,
            zero_rtt,
        )?)
    }

    /// Connects in protocol version 2, mixing ML-KEM-768 into the handshake.
    ///
    /// A recording of the session cannot be opened later by solving X25519
    /// alone. Otherwise [`connect_and_send`](Self::connect_and_send), except
    /// that the opening flight is two datagrams, and `zero_rtt` — at most
    /// 1,050 bytes — is protected by X25519 only, because ML-KEM has not run
    /// when it is sealed. Pass `&[]` for none.
    ///
    /// The peer has to answer version 2: a 0.4 endpoint does by default, and
    /// a 0.3 one never will. There is no fallback to version 1, because one
    /// an attacker could trigger by dropping frames would be a downgrade.
    pub fn connect_post_quantum(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        identity: &Identity,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        Self::wrap(Core::connect_post_quantum(
            addr,
            peer_public,
            identity,
            zero_rtt,
        )?)
    }

    /// Whether this connection's keys depend on ML-KEM-768 as well as X25519.
    pub fn is_post_quantum(&self) -> Result<bool> {
        Ok(self.core()?.is_post_quantum())
    }

    /// Connects with a long-term key that lives outside this process.
    ///
    /// For a secure element or an HSM, which performs the Diffie-Hellman and
    /// never releases the key — the whole reason to have one.
    /// [`connect`](Self::connect) is the same thing with the key in memory and
    /// is what almost every caller wants; see [`SharedKey`].
    ///
    /// The handshake happens once, here, so the device is used and released
    /// rather than held: two Diffie-Hellman operations for the initiator's
    /// side of `IK`, and it is not touched again.
    ///
    /// `zero_rtt` carries the caveats of [`connect_and_send`](Self::connect_and_send).
    /// Pass `&[]` for none.
    pub fn connect_with_key(
        addr: impl ToSocketAddrs,
        peer_public: &PublicKey,
        key: impl Into<SharedKey>,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        Self::wrap(Core::connect_with_key(addr, peer_public, key, zero_rtt)?)
    }

    /// Redeems a resumption ticket, sparing three of the four key agreements.
    pub fn resume(
        addr: impl ToSocketAddrs,
        ticket: &ResumptionTicket,
        peer_public: &PublicKey,
    ) -> Result<Self> {
        Self::wrap(Core::resume(addr, ticket, peer_public)?)
    }

    /// [`resume`](Self::resume), carrying a payload in the first message.
    pub fn resume_and_send(
        addr: impl ToSocketAddrs,
        ticket: &ResumptionTicket,
        peer_public: &PublicKey,
        zero_rtt: &[u8],
    ) -> Result<Self> {
        Self::wrap(Core::resume_and_send(addr, ticket, peer_public, zero_rtt)?)
    }

    /// Connects in pre-shared-key mode.
    pub fn connect_psk(addr: impl ToSocketAddrs, secret: &[u8]) -> Result<Self> {
        Self::wrap(Core::connect_psk(addr, secret)?)
    }

    /// [`connect_psk`](Self::connect_psk), carrying a payload in the first
    /// message.
    pub fn connect_psk_and_send(
        addr: impl ToSocketAddrs,
        secret: &[u8],
        zero_rtt: &[u8],
    ) -> Result<Self> {
        Self::wrap(Core::connect_psk_and_send(addr, secret, zero_rtt)?)
    }

    // ── asking about the connection ───────────────────────────────────────

    /// A single-use ticket for resuming this session later.
    ///
    /// `None` only if the connection is already closed. It used to be `None`
    /// for a plaintext session too, which had no key schedule to carry
    /// forward; there is no such session any more.
    pub fn resumption_ticket(&self) -> Option<ResumptionTicket> {
        Some(self.core().ok()?.resumption_ticket())
    }

    /// The peer's authenticated static public key.
    pub fn peer_public_key(&self) -> Result<PublicKey> {
        Ok(*self.core()?.peer_public_key())
    }

    /// The peer's socket address.
    pub fn peer_addr(&self) -> Result<SocketAddr> {
        self.core()?.peer_addr()
    }

    /// Largest uncompressed payload that fits in a single [`send`](Self::send).
    ///
    /// A larger payload can still succeed if it compresses below this limit,
    /// since what has to fit is the frame that goes on the wire.
    ///
    /// This is the limit for an *unreliable* send. A reliable one also carries
    /// a message identifier, so its limit is
    /// [`max_reliable_payload`](Self::max_reliable_payload), which is smaller.
    pub fn max_payload(&self) -> usize {
        self.core().map(|c| c.max_payload()).unwrap_or(0)
    }

    /// Largest uncompressed payload for a single
    /// [`send_reliable`](Self::send_reliable).
    pub fn max_reliable_payload(&self) -> usize {
        self.core().map(|c| c.max_reliable_payload()).unwrap_or(0)
    }

    /// Largest slice of a split message that one
    /// frame carries.
    pub fn max_fragment_payload(&self) -> usize {
        self.core().map(|c| c.max_fragment_payload()).unwrap_or(0)
    }

    /// Fragmented messages this side has begun receiving but not completed.
    pub fn reassembling(&self) -> usize {
        self.core()
            .map(|c| c.peer.reassembly.in_progress())
            .unwrap_or(0)
    }

    /// Reliable messages still awaiting acknowledgement.
    pub fn unacknowledged(&self) -> usize {
        self.core()
            .map(|c| c.peer.retransmit.in_flight())
            .unwrap_or(0)
    }

    /// The current retransmission timeout estimate, in milliseconds.
    pub fn rto_ms(&self) -> u32 {
        self.core().map(|c| c.peer.retransmit.rto_ms()).unwrap_or(0)
    }

    // ── settings ──────────────────────────────────────────────────────────

    /// Pads outgoing frames to a 64-byte boundary to mask payload lengths.
    ///
    /// Off by default: a 10-byte message becomes a 64-byte one, which is a
    /// steep price for the small messages this protocol targets.
    pub fn set_padding(&self, enabled: bool) {
        if let Ok(mut core) = self.core() {
            core.set_padding(enabled);
        }
    }

    /// How long [`recv`](Self::recv) waits before reporting a timeout.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.core()?.set_read_timeout(timeout)
    }

    /// Sends `data` to the peer as one datagram.
    ///
    /// `payload_type` says what shape the bytes have, so a transform suited to
    /// them can run before the generic compressor — interleaved sensor samples
    /// are split by channel and delta-coded, for instance, which a byte-oriented
    /// compressor cannot do for itself. [`PayloadType::Opaque`] means "just
    /// bytes" and is always correct; a wrong declaration still round-trips, it
    /// just compresses badly.
    ///
    /// It is named at every call rather than set once on the connection. A
    /// setting would mean this line's behaviour depended on a call somewhere
    /// else, and forgetting it would cost compression silently — no error, no
    /// warning. Repeating a shape is cheap: `PayloadType` is two bytes and
    /// `Copy`, so bind it to a local and pass it.
    ///
    /// Returns once the bytes are handed to the kernel. There is no
    /// acknowledgement and no retransmission: a lost datagram is lost, and
    /// anything above one frame is refused.
    pub fn send(&self, data: &[u8], payload_type: PayloadType) -> Result<()> {
        self.core()?.send_one(data, payload_type)
    }

    /// Sends `data` and keeps resending it until the peer acknowledges it.
    ///
    /// Any size. A payload larger than one frame is split across several, each
    /// retransmitted on its own — so a lost piece costs one frame rather than
    /// the message. There is no separate call for that and no size for the
    /// caller to check, which matters because the frame limit depends on what
    /// the *peer* advertised and is not knowable in advance.
    ///
    /// Returns once the message is on its way, not once it has arrived. A large
    /// one will not fit in the congestion window, so the rest is queued and fed
    /// out by [`recv`](Self::recv), [`flush`](Self::flush) and later sends.
    /// [`flush`](Self::flush) is how you wait for delivery.
    ///
    /// Fails with [`Error::WindowFull`](fectp_core::Error::WindowFull) when too
    /// many messages are already queued, and with
    /// [`Error::ReliabilityUnsupported`] if the peer never advertised the
    /// capability. Payloads above [`MAX_MESSAGE_LEN`] are refused rather than
    /// split.
    pub fn send_reliable(&self, data: &[u8], payload_type: PayloadType) -> Result<()> {
        {
            let mut core = self.core()?;
            let limit = core.limit();

            // One frame is the common case and does not need the queue: it goes
            // straight out, as it always has.
            if data.len() <= core.peer.payload_room(limit, true, false) {
                return core.send_one_reliable(data, payload_type).map(|_| ());
            }
            core.peer.queue_message(data, payload_type, limit)?;
        }
        // Start it now rather than at the next call, so a caller that queues
        // and then blocks in `flush` does not wait a round trip for nothing.
        self.drive_queue()?;
        Ok(())
    }

    /// Feeds whatever is queued into the free part of the send window.
    fn drive_queue(&self) -> Result<()> {
        let mut core = self.core()?;
        let now = core.now_ms();
        let Core {
            peer,
            transport,
            tx,
            last_sent_ms: stamp,
            ..
        } = &mut *core;
        peer.drive_queue(now, tx, |frame| {
            send_frame(transport, frame)?;
            *stamp = now;
            Ok(())
        })?;
        Ok(())
    }

    /// Messages split across frames and not yet fully sent.
    pub fn queued(&self) -> usize {
        self.core().map(|c| c.peer.queued()).unwrap_or(0)
    }

    /// Receives the next authentic datagram, writing its payload to `out`.
    ///
    /// Frames that fail to authenticate, that replay a sequence number already
    /// seen, or that belong to another session are discarded and the call keeps
    /// waiting. Anyone can send bytes to a UDP port, so a forged frame is not
    /// an application-level error; surfacing it as one would hand an off-path
    /// attacker a denial of service.
    /// Sends a small frame whenever nothing has been sent for `every`.
    ///
    /// Off by default, and deliberately so: a battery-powered peer that wakes,
    /// reports a reading and sleeps must not be kept awake by the library.
    ///
    /// Turn it on for a connection that stays open and mostly listens. A NAT
    /// maps an inside address to an outside one when something is sent out and
    /// forgets the mapping when nothing has been for a while — thirty seconds
    /// on plenty of equipment — after which **inbound datagrams have nowhere
    /// to go**. A peer with traffic of its own never notices; one waiting for
    /// commands stops hearing them, with both ends still believing the session
    /// is fine.
    ///
    /// The frame sent is a path challenge, which the peer answers, so one
    /// exchange refreshes the mapping in both directions. It costs 38 bytes
    /// each way.
    ///
    /// This only runs while a call is inside [`recv`](Self::recv) or
    /// [`flush`](Self::flush) — a `Connection` has no thread of its own. A
    /// program that leaves one idle without reading from it will not send
    /// keep-alives, and wants an [`Endpoint`] instead.
    ///
    /// Anything shorter than [`MIN_KEEPALIVE`] is raised to it — a zero
    /// interval taken literally sends one datagram per pass of the read loop.
    /// `None` turns it off.
    pub fn set_keepalive(&self, every: Option<Duration>) -> Result<()> {
        let mut core = self.core()?;
        core.keepalive = every.map(|t| t.max(MIN_KEEPALIVE));
        core.last_sent_ms = core.now_ms();
        Ok(())
    }

    /// Sets how many times a reliable message is resent before it is given up
    /// on, replacing [`MAX_RETRIES`].
    ///
    /// The default of five is a count, and what an application usually wants
    /// is a span of time. They are not the same thing: the budget a count buys
    /// is roughly twice the last backoff interval, and that interval is
    /// derived from the round trip this connection has measured. On a path
    /// whose estimate has settled near the 20 ms floor, five attempts are
    /// spent in about 1.3 seconds; from a cold start they last about eleven.
    /// A sender descheduled for longer than that gives up on a message a
    /// slower estimate would still be retrying.
    ///
    /// So a caller passing a long timeout to [`flush`](Self::flush) is not
    /// thereby asking for more attempts, and will not get them.
    ///
    /// Zero is raised to one. Past five the backoff stops doubling: each
    /// further attempt repeats the fifth interval rather than twice the last.
    /// That interval is the measured timeout shifted five times, so on a fast
    /// path it is 640 ms and twelve attempts come to 5.7 seconds; from a cold
    /// start it is the five-second ceiling and twelve attempts are 46.
    pub fn set_max_retries(&self, attempts: u8) -> Result<()> {
        self.core()?.peer.retransmit.set_max_retries(attempts);
        Ok(())
    }

    /// Receives the next authentic datagram, writing its payload to `out`.
    ///
    /// Frames that fail to authenticate, that replay a sequence number already
    /// seen, or that belong to another session are discarded and the call keeps
    /// waiting. Anyone can send bytes to a UDP port, so a forged frame is not
    /// an application-level error; surfacing it as one would hand an off-path
    /// attacker a denial of service.
    pub fn recv(&self, out: &mut [u8]) -> Result<usize> {
        // Anything queued while flushing is delivered before going back to the
        // socket, so ordering between the two paths stays sane.
        let queued = self.core()?.inbox.pop_front();
        if let Some(message) = queued {
            let mut reader = self.reader.lock().map_err(|_| Error::Closed)?;
            return deliver(&message, false, &mut reader.scratch, out);
        }

        let deadline = self.core()?.read_timeout.map(|t| Instant::now() + t);
        loop {
            if let Some(len) = self.pump(deadline, Some(out))? {
                return Ok(len);
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no frame arrived within the read timeout",
                )));
            }
        }
    }

    /// Waits until every reliable message has been acknowledged.
    ///
    /// Fails with [`Error::Unacknowledged`] if any message was abandoned after
    /// exhausting its retries, or if the timeout expires first.
    pub fn flush(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        self.core()?.peer.abandoned_count = 0;

        loop {
            // Queued fragments are part of what "unflushed" means, so this has
            // to keep feeding them or a large message would never finish.
            self.drive_queue()?;
            {
                let core = self.core()?;
                if core.peer.retransmit.in_flight() == 0 && core.peer.queued() == 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(Error::Unacknowledged {
                        count: core.peer.retransmit.in_flight()
                            + core.peer.abandoned_count as usize,
                    });
                }
            }
            self.pump(Some(deadline), None)?;
        }

        let abandoned = self.core()?.peer.abandoned_count as usize;
        if abandoned > 0 {
            return Err(Error::Unacknowledged { count: abandoned });
        }
        Ok(())
    }

    /// Reads one datagram and applies it, driving retransmission on the way.
    ///
    /// The blocking read holds only the reader lock, so a send on another
    /// thread proceeds while this is waiting.
    fn pump(&self, deadline: Option<Instant>, out: Option<&mut [u8]>) -> Result<Option<usize>> {
        // Wake for whichever comes first: the caller's timeout or the next
        // retransmission deadline. Sleeping past the latter would leave a lost
        // message unnoticed until some unrelated frame arrived.
        self.drive_queue()?;
        let wait = {
            let mut core = self.core()?;
            core.drive_retransmits()?;
            // A flush waits for outstanding work to finish, and the line above
            // can finish it — by giving up on the last message rather than by
            // delivering it. Blocking after that sleeps out the caller's whole
            // remaining deadline with nothing left to wait for, and `flush`
            // cannot re-check its own exit condition until this returns.
            // Measured at 58 seconds, three times in one run of 200 messages.
            if out.is_none() && core.peer.retransmit.in_flight() == 0 && core.peer.queued() == 0 {
                return Ok(None);
            }
            // Before working out how long to sleep, say something if it has
            // been too long since anything was said.
            if core
                .keepalive_due_ms()
                .is_some_and(|at| core.now_ms() >= at)
            {
                core.send_keepalive()?;
            }
            core.drive_pmtu();
            let now = core.now_ms();
            let until_retransmit = core
                .peer
                .retransmit
                .next_deadline_ms()
                .map(|at| Duration::from_millis(at.saturating_sub(now)));
            let until_deadline = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            // A keep-alive is a third thing worth waking for. Sleeping past it
            // would let a NAT mapping lapse while this connection sat in
            // `recv` with nothing to do.
            let until_keepalive = core
                .keepalive_due_ms()
                .map(|at| Duration::from_millis(at.saturating_sub(now)));
            let until_probe = core.pmtu_due_in();
            [
                until_retransmit,
                until_deadline,
                until_keepalive,
                until_probe,
            ]
            .into_iter()
            .flatten()
            .min()
        };

        let mut reader = self.reader.lock().map_err(|_| Error::Closed)?;
        let Reader {
            transport,
            rx,
            scratch,
        } = &mut *reader;

        // A zero timeout means "block forever" to the socket layer, which is
        // the opposite of what is meant here.
        transport.set_read_timeout(wait.map(|w| w.max(Duration::from_millis(1))))?;
        let n = match transport.recv(rx) {
            Ok(n) => n,
            // Whose deadline expired, and what that means, is the caller's
            // business: `recv` reports a timeout, `flush` reports the messages
            // still outstanding.
            Err(e) if is_timeout(&e) => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };

        let mut core = self.core()?;
        let now = core.now_ms();
        let mut ack_len = 0;
        let Core {
            peer,
            transport: sender,
            tx,
            inbox,
            pmtu,
            spoke,
            ..
        } = &mut *core;
        let ingested = peer.ingest(&mut rx[..n], now, tx, &mut ack_len)?;
        if ack_len > 0 {
            sender.send(&tx[..ack_len])?;
        }
        if !matches!(ingested, Ingested::Rejected) {
            *spoke = true;
        }
        if let (Ingested::PathValidated(token), Some(pmtu)) = (&ingested, pmtu) {
            pmtu.answered(token, Instant::now());
        }

        let (len, compressed) = match ingested {
            Ingested::Rejected | Ingested::Nothing => return Ok(None),
            // A `Connection` never asks an address to prove itself: its socket
            // is connected to one peer, so a frame from anywhere else does not
            // reach it. Answering a challenge is the half it does need, and
            // `ingest` has already written that answer into the reply buffer
            // sent above.
            Ingested::PathValidated(_) => return Ok(None),
            Ingested::Data { len, compressed } => (len, compressed),
            // Already whole and already decoded; it never lived in `rx`.
            Ingested::Message(data) => match out {
                Some(out) => {
                    if out.len() < data.len() {
                        return Err(Error::PayloadTooLarge {
                            len: data.len(),
                            limit: out.len(),
                        });
                    }
                    out[..data.len()].copy_from_slice(&data);
                    return Ok(Some(data.len()));
                }
                None => {
                    inbox.push_back(data);
                    return Ok(None);
                }
            },
        };

        let body = HEADER_LEN..HEADER_LEN + len;
        match out {
            Some(out) => deliver(&rx[body], compressed, scratch, out).map(Some),
            None => {
                let mut staging = vec![0u8; decoded_capacity(&rx[body.clone()], compressed)];
                deliver(&rx[body], compressed, scratch, &mut staging).map(|written| {
                    staging.truncate(written);
                    inbox.push_back(staging);
                    None
                })
            }
        }
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("Connection");
        match self.core.lock() {
            Ok(core) => out
                .field("peer", &core.transport.peer_addr().ok())
                .field("session_id", &core.peer.session.session_id()),
            Err(_) => out.field("state", &"poisoned"),
        }
        .finish_non_exhaustive()
    }
}
