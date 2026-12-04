//! Rendezvous and relay: two peers behind NATs reaching one another through a
//! third that both can reach (SPEC Appendix A).
//!
//! [`Rendezvous`] is that third peer. Clients are ordinary [`Endpoint`]s that
//! register with it ([`Endpoint::connect_rendezvous`]) and ask for one
//! another by key ([`Endpoint::introduce`]). When both have asked, each is
//! told where the other is, and they punch holes in their NATs and connect
//! directly. When a NAT will not allow that — a symmetric one gives every
//! destination its own mapping, so the address the rendezvous saw is no use
//! to anyone else — the rendezvous relays their datagrams instead, without
//! being able to read them: the session is still between the two clients'
//! keys.
//!
//! Every message here rides on an ordinary FECTP session, so nothing about a
//! frame changes. What is defined is what the messages say.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use fectp_core::PublicKey;
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

use crate::{Endpoint, Event, Identity, PayloadType, PeerId, Result};

/// Takes a lock whatever happened to its last holder. Every value behind one
/// here is complete after each write, so a thread that panicked holding it
/// left nothing half-done — and a panic here would end the poll loop, or, in
/// a binding, the process.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A key, as the messages carry it.
pub(crate) type Key = PublicKey;

/// Byte 0 of every datagram here that is not a frame: version 15, which no
/// version-1 receiver implements (SPEC A.5).
pub(crate) const NOT_A_FRAME: u8 = 0xF0;
pub(crate) const PUNCH: u8 = 0x50;
pub(crate) const BIND: u8 = 0x42;
pub(crate) const CHECK: u8 = 0x43;
pub(crate) const PROOF: u8 = 0x44;
pub(crate) const HELLO: u8 = 0x45;
pub(crate) const ANSWER: u8 = 0x46;
/// A bind's token and a check's nonce.
pub(crate) const SECRET_LEN: usize = 16;

/// How long one client's request waits for the other's (SPEC A.3).
pub const INTRODUCTION_WINDOW: Duration = Duration::from_secs(30);

/// How long after an introduction a relay may be asked for it (SPEC A.4).
pub const RELAY_WINDOW: Duration = Duration::from_secs(60);

/// How long a relay allocation lives without forwarding anything.
pub const RELAY_IDLE: Duration = Duration::from_secs(60);

/// Relay allocations held at once, by one rendezvous.
pub const MAX_RELAYS: usize = 64;

/// Relay allocations held at once for clients at one IP address.
///
/// Per address rather than per key: keys cost nothing to make, so a cap per
/// key is no cap at all.
pub const MAX_RELAYS_PER_IP: usize = 4;

/// Clients registered at once from one IP address.
pub const MAX_CLIENTS_PER_IP: usize = 32;

/// Bytes a second one relay allocation forwards, in both directions together.
/// More is dropped.
pub const RELAY_BYTES_PER_SECOND: usize = 1 << 20;

/// Requests — to be introduced, or to be relayed — that one IP address may
/// make of a rendezvous in a second, sustained; a burst of twice this is
/// allowed.
pub const INTRODUCTIONS_PER_SECOND: f32 = 4.0;

/// What a group is known by at a rendezvous: derived from its secret, and
/// all the rendezvous learns of it (SPEC A.7).
pub type GroupTag = [u8; 16];

/// The shortest group secret accepted.
///
/// The rendezvous sees each group's tag, which is a hash of the secret, and
/// can try guesses against it at its leisure; a secret it guesses is one it
/// can forge members with. Length is the only thing this can check. Make the
/// secret random — sixteen bytes from a CSPRNG, not a password.
pub const MIN_GROUP_SECRET: usize = 16;

/// Members one group may have at one rendezvous.
pub const MAX_GROUP_MEMBERS: usize = 64;

/// Groups one client may be in at once.
pub const MAX_GROUPS: usize = 8;

/// A group's tag: what the rendezvous files it under.
pub(crate) fn group_tag(secret: &[u8]) -> GroupTag {
    let digest = fectp_core::noise::hash(&[b"fectp group tag", secret]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// A group's member key: what members' certificates are keyed with. Never
/// leaves the client, so the rendezvous cannot make a certificate.
pub(crate) fn group_key(secret: &[u8]) -> [u8; 32] {
    fectp_core::noise::hash(&[b"fectp group key", secret])
}

/// The certificate a member files with its key: the first half of BLAKE2s
/// over a label, the group's member key and the member's static key.
pub(crate) fn member_mac(group_key: &[u8; 32], member: &Key) -> [u8; 16] {
    let digest = fectp_core::noise::hash(&[b"fectp group member", group_key, member]);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&digest[..16]);
    mac
}

/// Why a rendezvous would not introduce or relay (SPEC A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// The key is not registered with the rendezvous.
    NotRegistered,
    /// The rendezvous will not introduce this pair.
    Refused,
    /// The rendezvous will not relay for this pair.
    NoRelay,
    /// The key's holder did not ask for this client in time.
    NotAsked,
    /// A reason this version does not know.
    Other(u8),
    /// Nothing answered: the direct handshake and the relayed one both failed,
    /// or the rendezvous never replied.
    Unreachable,
}

impl Unavailable {
    pub(crate) fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::NotRegistered,
            1 => Self::Refused,
            2 => Self::NoRelay,
            3 => Self::NotAsked,
            other => Self::Other(other),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::NotRegistered => 0,
            Self::Refused => 1,
            Self::NoRelay => 2,
            Self::NotAsked => 3,
            Self::Other(b) => b,
            Self::Unreachable => 0xFF,
        }
    }
}

/// One message between a client and the rendezvous (SPEC A.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Control {
    Register,
    Introduce(Key),
    Relay(Key),
    Observed(SocketAddr),
    Introduction(Key, SocketAddr),
    Unavailable(Key, u8),
    RelayOffer(Key, SocketAddr, [u8; SECRET_LEN]),
    Join(GroupTag, [u8; 16]),
    Leave(GroupTag),
    Members(GroupTag, Vec<(Key, [u8; 16])>),
}

fn put_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_le_bytes());
}

/// An address at the start of `body`, and what follows it.
fn take_addr(body: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&family, rest) = body.split_first()?;
    let len = match family {
        4 => 4,
        6 => 16,
        _ => return None,
    };
    if rest.len() < len + 2 {
        return None;
    }
    let ip = match family {
        4 => IpAddr::from(<[u8; 4]>::try_from(&rest[..4]).ok()?),
        _ => IpAddr::from(<[u8; 16]>::try_from(&rest[..16]).ok()?),
    };
    let port = u16::from_le_bytes([rest[len], rest[len + 1]]);
    Some((SocketAddr::new(ip, port), &rest[len + 2..]))
}

fn take_key(body: &[u8]) -> Option<(Key, &[u8])> {
    if body.len() < 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&body[..32]);
    Some((key, &body[32..]))
}

impl Control {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Control::Register => out.push(0x01),
            Control::Introduce(key) => {
                out.push(0x02);
                out.extend_from_slice(key);
            }
            Control::Relay(key) => {
                out.push(0x03);
                out.extend_from_slice(key);
            }
            Control::Observed(addr) => {
                out.push(0x81);
                put_addr(&mut out, *addr);
            }
            Control::Introduction(key, addr) => {
                out.push(0x82);
                out.extend_from_slice(key);
                put_addr(&mut out, *addr);
            }
            Control::Unavailable(key, reason) => {
                out.push(0x83);
                out.extend_from_slice(key);
                out.push(*reason);
            }
            Control::RelayOffer(key, addr, token) => {
                out.push(0x84);
                out.extend_from_slice(key);
                put_addr(&mut out, *addr);
                out.extend_from_slice(token);
            }
            Control::Join(tag, mac) => {
                out.push(0x04);
                out.extend_from_slice(tag);
                out.extend_from_slice(mac);
            }
            Control::Leave(tag) => {
                out.push(0x05);
                out.extend_from_slice(tag);
            }
            Control::Members(tag, members) => {
                out.push(0x85);
                out.extend_from_slice(tag);
                for (key, mac) in members {
                    out.extend_from_slice(key);
                    out.extend_from_slice(mac);
                }
            }
        }
        out
    }

    /// `None` for a kind this version does not know, or a body of the wrong
    /// length for its kind: both are ignored (SPEC A.2).
    pub(crate) fn decode(message: &[u8]) -> Option<Self> {
        let (&kind, body) = message.split_first()?;
        let parsed = match kind {
            0x01 if body.is_empty() => Control::Register,
            0x02 => {
                let (key, rest) = take_key(body)?;
                rest.is_empty().then_some(())?;
                Control::Introduce(key)
            }
            0x03 => {
                let (key, rest) = take_key(body)?;
                rest.is_empty().then_some(())?;
                Control::Relay(key)
            }
            0x81 => {
                let (addr, rest) = take_addr(body)?;
                rest.is_empty().then_some(())?;
                Control::Observed(addr)
            }
            0x82 => {
                let (key, rest) = take_key(body)?;
                let (addr, rest) = take_addr(rest)?;
                rest.is_empty().then_some(())?;
                Control::Introduction(key, addr)
            }
            0x83 => {
                let (key, rest) = take_key(body)?;
                match rest {
                    [reason] => Control::Unavailable(key, *reason),
                    _ => return None,
                }
            }
            0x84 => {
                let (key, rest) = take_key(body)?;
                let (addr, rest) = take_addr(rest)?;
                let token: [u8; SECRET_LEN] = rest.try_into().ok()?;
                Control::RelayOffer(key, addr, token)
            }
            0x04 if body.len() == 32 => {
                let tag: GroupTag = body[..16].try_into().ok()?;
                let mac: [u8; 16] = body[16..].try_into().ok()?;
                Control::Join(tag, mac)
            }
            0x05 => Control::Leave(body.try_into().ok()?),
            0x85 if body.len() >= 16 && (body.len() - 16) % 48 == 0 => {
                let tag: GroupTag = body[..16].try_into().ok()?;
                let members: Vec<(Key, [u8; 16])> = body[16..]
                    .chunks_exact(48)
                    .map(|m| {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&m[..32]);
                        let mut mac = [0u8; 16];
                        mac.copy_from_slice(&m[32..]);
                        (key, mac)
                    })
                    .collect();
                if members.len() > MAX_GROUP_MEMBERS {
                    return None;
                }
                Control::Members(tag, members)
            }
            _ => return None,
        };
        Some(parsed)
    }
}

/// Whether the holder of `ours` starts the handshake with the holder of
/// `theirs`: the smaller key does (SPEC A.3).
pub(crate) fn starts(ours: &Key, theirs: &Key) -> bool {
    ours < theirs
}

/// A pair of keys in a fixed order, so either side's request finds the same
/// entry.
type Pair = (Key, Key);

fn pair(a: &Key, b: &Key) -> Pair {
    if a < b {
        (*a, *b)
    } else {
        (*b, *a)
    }
}

/// A registered client.
struct Client {
    key: Key,
    addr: SocketAddr,
}

/// What one IP address may still ask of a rendezvous, refilled over time.
///
/// Per address rather than per client: keys cost nothing, so one address can
/// hold many registrations, and a budget per registration would multiply by
/// however many it chose to make.
struct Budget {
    left: f32,
    refilled: Instant,
}

/// Who may be introduced to whom.
type Policy = Box<dyn Fn(&Key, &Key) -> bool + Send + Sync>;

/// The longest [`Rendezvous::poll`] waits, whatever it is asked to: requests
/// and relays expire on time only if it comes round.
const MAX_POLL_WAIT: Duration = Duration::from_secs(1);

/// The third party two NATed peers both reach (SPEC Appendix A).
///
/// An [`Endpoint`] underneath, in public-key mode, plus the bookkeeping for
/// introductions and the relay allocations. Drive it with [`poll`](Self::poll)
/// in a loop, as an endpoint is driven.
pub struct Rendezvous {
    endpoint: Endpoint,
    clients: HashMap<PeerId, Client>,
    by_key: HashMap<Key, PeerId>,
    budgets: HashMap<IpAddr, Budget>,
    /// Who asked for whom, and when.
    asked: HashMap<(Key, Key), Instant>,
    /// Pairs introduced, and when, which is what a relay may be asked for.
    introduced: HashMap<Pair, Instant>,
    relays: HashMap<Pair, Allocation>,
    policy: Policy,
    window: Duration,
    public: PublicKey,
    /// The address relay ports are advertised at, when it is not the one the
    /// rendezvous is bound to.
    relay_ip: Option<IpAddr>,
    /// Members of each group, by tag, with the certificates they filed.
    groups: HashMap<GroupTag, Vec<(PeerId, Key, [u8; 16])>>,
}

impl Rendezvous {
    /// Binds to `addr`, serving `identity`. Clients must know its public key.
    ///
    /// Relay ports are opened on the same IP address and advertised at it. If
    /// that is a wildcard — `0.0.0.0`, `[::]` — or not the address clients
    /// reach this host at, as behind a cloud provider's 1:1 NAT, say which one
    /// they do reach with [`set_relay_address`](Self::set_relay_address);
    /// until then a wildcard-bound rendezvous refuses to relay rather than
    /// advertise an address nobody can send to.
    pub fn bind(addr: impl ToSocketAddrs, identity: Identity) -> Result<Self> {
        let public = *identity.public();
        let mut endpoint = Endpoint::bind(addr, identity)?;
        // A rendezvous holds sessions with strangers for as long as they want
        // to be found. Keep-alives keep their NAT mappings open, and the
        // timeout releases the ones that have gone, so a departed client's
        // address — which may be someone else's by now — is not handed out.
        endpoint.set_keepalive(Some(Duration::from_secs(15)));
        endpoint.set_peer_timeout(Some(Duration::from_secs(60)));
        Ok(Self {
            endpoint,
            clients: HashMap::new(),
            by_key: HashMap::new(),
            budgets: HashMap::new(),
            asked: HashMap::new(),
            introduced: HashMap::new(),
            relays: HashMap::new(),
            policy: Box::new(|_, _| true),
            window: INTRODUCTION_WINDOW,
            public,
            relay_ip: None,
            groups: HashMap::new(),
        })
    }

    /// The key clients connect to.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Where it is bound.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// The IP address clients reach this host at, for relay ports to be
    /// advertised at. Needed when it is bound to a wildcard, or reached
    /// through a NAT of its own.
    pub fn set_relay_address(&mut self, ip: IpAddr) {
        self.relay_ip = Some(ip);
    }

    /// Decides which pairs may be introduced, and so relayed. Every pair
    /// that has asked for each other, by default.
    pub fn set_policy(&mut self, allow: impl Fn(&Key, &Key) -> bool + Send + Sync + 'static) {
        self.policy = Box::new(allow);
    }

    /// How long one client's request waits for the other's, replacing
    /// [`INTRODUCTION_WINDOW`].
    ///
    /// A client gives up on an introduction after
    /// [`INTRODUCTION_DEADLINE`], ninety seconds, whatever this says, so a
    /// window longer than that ends in the client reporting it unreachable
    /// first.
    pub fn set_introduction_window(&mut self, window: Duration) {
        self.window = window;
    }

    /// Clients registered now.
    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    /// Relay allocations held now.
    pub fn relays(&self) -> usize {
        self.relays.len()
    }

    /// Does whatever is due, waiting up to `timeout` for something to.
    ///
    /// Returns within a second whatever `timeout` says, `None` included:
    /// requests and relays expire on time only if this comes round.
    ///
    /// A client cannot make this fail. What it sends that cannot be answered
    /// — a full window, a session that has gone — is that client's problem
    /// and is dropped; an error here is the socket's.
    pub fn poll(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.expire();
        let wait = timeout.map_or(MAX_POLL_WAIT, |t| t.min(MAX_POLL_WAIT));
        match self.endpoint.poll(Some(wait))? {
            Event::Message { peer, data } => {
                if let Some(control) = Control::decode(&data) {
                    self.handle(peer, control);
                }
            }
            Event::PeerLost { peer } => self.forget(peer),
            _ => {}
        }
        Ok(())
    }

    /// Sends a client a message, dropping it if it cannot go.
    fn send(&mut self, peer: PeerId, control: &Control) {
        let _ = self
            .endpoint
            .send_reliable(peer, &control.encode(), PayloadType::Opaque);
    }

    fn forget(&mut self, peer: PeerId) {
        if let Some(client) = self.clients.remove(&peer) {
            if self.by_key.get(&client.key) == Some(&peer) {
                self.by_key.remove(&client.key);
            }
        }
        // A client that has gone leaves its groups, and the rest are told.
        let left: Vec<GroupTag> = self
            .groups
            .iter()
            .filter(|(_, members)| members.iter().any(|(p, _, _)| *p == peer))
            .map(|(tag, _)| *tag)
            .collect();
        for tag in left {
            self.leave(peer, tag);
        }
    }

    /// Files `peer` in a group, or refiles it, and tells the group.
    fn join(&mut self, peer: PeerId, key: Key, tag: GroupTag, mac: [u8; 16]) {
        let groups_of_peer = self
            .groups
            .iter()
            .filter(|(t, members)| **t != tag && members.iter().any(|(p, _, _)| *p == peer))
            .count();
        let members = self.groups.entry(tag).or_default();
        members.retain(|(p, k, _)| *p != peer && *k != key);
        // Bounded both ways: a group is sent to every member whenever it
        // changes, so its size is the size of every message about it.
        if members.len() >= MAX_GROUP_MEMBERS || groups_of_peer >= MAX_GROUPS {
            if members.is_empty() {
                self.groups.remove(&tag);
            }
            return;
        }
        members.push((peer, key, mac));
        self.tell_group(tag);
    }

    fn leave(&mut self, peer: PeerId, tag: GroupTag) {
        let Some(members) = self.groups.get_mut(&tag) else {
            return;
        };
        let before = members.len();
        members.retain(|(p, _, _)| *p != peer);
        if members.len() == before {
            return;
        }
        if members.is_empty() {
            self.groups.remove(&tag);
        } else {
            self.tell_group(tag);
        }
    }

    /// Sends every member of a group the whole of it. Each checks the
    /// certificates itself; this rendezvous cannot make one, and cannot tell
    /// a good one from a bad.
    fn tell_group(&mut self, tag: GroupTag) {
        let Some(members) = self.groups.get(&tag) else {
            return;
        };
        let list: Vec<(Key, [u8; 16])> = members.iter().map(|(_, k, m)| (*k, *m)).collect();
        let to: Vec<PeerId> = members.iter().map(|(p, _, _)| *p).collect();
        let message = Control::Members(tag, list);
        for peer in to {
            self.send(peer, &message);
        }
    }

    /// Takes one request's worth from an address's budget, if it has one.
    fn spend(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let budget = self.budgets.entry(ip).or_insert(Budget {
            left: 2.0 * INTRODUCTIONS_PER_SECOND,
            refilled: now,
        });
        let refill = now.duration_since(budget.refilled).as_secs_f32();
        budget.left =
            (budget.left + refill * INTRODUCTIONS_PER_SECOND).min(2.0 * INTRODUCTIONS_PER_SECOND);
        budget.refilled = now;
        if budget.left < 1.0 {
            return false;
        }
        budget.left -= 1.0;
        true
    }

    fn handle(&mut self, peer: PeerId, control: Control) {
        if control == Control::Register {
            return self.register(peer);
        }
        // Nothing but registration is listened to from a session that has not
        // registered: the address of one that has not spoken is unproven.
        let Some(client) = self.clients.get(&peer) else {
            return;
        };
        let (from, ip) = (client.key, client.addr.ip());
        match control {
            Control::Join(tag, mac) => {
                // From the same budget as every other request: each join
                // sends the whole group to every member of it.
                if self.spend(ip) {
                    self.join(peer, from, tag, mac);
                }
                return;
            }
            Control::Leave(tag) => return self.leave(peer, tag),
            _ => {}
        }
        let target = match control {
            Control::Introduce(target) | Control::Relay(target) => target,
            _ => return,
        };
        // Bounded per address: each request has its target send to an
        // address it did not choose (SPEC A.3), and a relay costs this host's
        // bandwidth. Over budget, it is refused, not silently dropped.
        if !self.spend(ip) {
            // Told to the asker only, relay or not. Over budget is the cheap
            // path by design: answering the other side as well would let a
            // flood of requests become a flood of messages to whoever they
            // name.
            return self.send(
                peer,
                &Control::Unavailable(target, Unavailable::Refused.to_byte()),
            );
        }
        match control {
            Control::Introduce(_) => self.introduce(peer, from, target),
            _ => self.relay(peer, from, target),
        }
    }

    fn register(&mut self, peer: PeerId) {
        let (Some(key), Some(addr)) = (
            self.endpoint.peer_public_key(peer).copied(),
            self.endpoint.peer_addr(peer),
        ) else {
            return;
        };
        if !self.clients.contains_key(&peer) {
            let from_ip = self
                .clients
                .values()
                .filter(|c| c.addr.ip() == addr.ip())
                .count();
            if from_ip >= MAX_CLIENTS_PER_IP {
                return;
            }
        }
        // A key reconnecting replaces its old registration.
        if let Some(old) = self.by_key.insert(key, peer) {
            if old != peer {
                self.clients.remove(&old);
            }
        }
        self.clients.insert(peer, Client { key, addr });
        self.send(peer, &Control::Observed(addr));
    }

    fn introduce(&mut self, peer: PeerId, from: Key, target: Key) {
        if target == from {
            return;
        }
        if !(self.policy)(&from, &target) {
            return self.send(
                peer,
                &Control::Unavailable(target, Unavailable::Refused.to_byte()),
            );
        }
        let now = Instant::now();
        // Held for the window even if the target has not registered yet: two
        // peers starting at the same moment should not depend on which one's
        // registration lands first.
        self.asked.insert((from, target), now);
        // Introduced only once both have asked (SPEC A.3).
        let mutual = self
            .asked
            .get(&(target, from))
            .is_some_and(|at| now.duration_since(*at) <= self.window);
        let Some(&other) = self.by_key.get(&target) else {
            return;
        };
        if !mutual {
            return;
        }
        // The addresses as they are now: a session that moved has been
        // validated at its new one (SPEC 5.8), and that is the one to give.
        let (Some(here), Some(there)) = (
            self.endpoint.peer_addr(peer),
            self.endpoint.peer_addr(other),
        ) else {
            return;
        };
        self.asked.remove(&(from, target));
        self.asked.remove(&(target, from));
        self.introduced.insert(pair(&from, &target), now);
        self.send(peer, &Control::Introduction(target, there));
        self.send(other, &Control::Introduction(from, here));
    }

    /// Refuses a relay to both sides of the pair: each is waiting on it, and
    /// the one that did not ask would otherwise hear only its own deadline.
    fn refuse_relay(&mut self, from: Key, target: Key, reason: Unavailable) {
        for (to, about) in [(from, target), (target, from)] {
            if let Some(&peer) = self.by_key.get(&to) {
                self.send(peer, &Control::Unavailable(about, reason.to_byte()));
            }
        }
    }

    fn relay(&mut self, peer: PeerId, from: Key, target: Key) {
        let key = pair(&from, &target);
        let recent = self
            .introduced
            .get(&key)
            .is_some_and(|at| at.elapsed() <= RELAY_WINDOW);
        let Some(&other) = self.by_key.get(&target) else {
            return self.send(
                peer,
                &Control::Unavailable(target, Unavailable::NotRegistered.to_byte()),
            );
        };
        // A pair not introduced recently has nobody waiting on the other
        // side, so only the asker hears; telling the other too would let
        // anyone send it a message per request.
        if !recent {
            return self.send(
                peer,
                &Control::Unavailable(target, Unavailable::NoRelay.to_byte()),
            );
        }
        if !(self.policy)(&from, &target) {
            return self.refuse_relay(from, target, Unavailable::NoRelay);
        }

        if !self.relays.contains_key(&key) {
            let ips = [self.clients.get(&peer), self.clients.get(&other)]
                .into_iter()
                .flatten()
                .map(|c| c.addr.ip())
                .collect::<HashSet<_>>();
            let crowded = ips.iter().any(|ip| {
                self.relays.values().filter(|a| a.ips.contains(ip)).count() >= MAX_RELAYS_PER_IP
            });
            let Ok(bound) = self.local_addr().map(|a| a.ip()) else {
                return self.refuse_relay(from, target, Unavailable::NoRelay);
            };
            // Advertised where clients can send. A wildcard is not such an
            // address, and nothing better is known without being told.
            let advertised = self.relay_ip.unwrap_or(bound);
            if self.relays.len() >= MAX_RELAYS || crowded || advertised.is_unspecified() {
                return self.refuse_relay(from, target, Unavailable::NoRelay);
            }
            let Ok(allocation) = Allocation::open(bound, advertised, ips) else {
                return self.refuse_relay(from, target, Unavailable::NoRelay);
            };
            self.relays.insert(key, allocation);
        }
        let allocation = &self.relays[&key];
        // Port 0 for the smaller key, port 1 for the other, whoever asked.
        let (first, second) = key;
        let offers = [
            (
                first,
                second,
                allocation.ports[0].advertised,
                allocation.ports[0].token,
            ),
            (
                second,
                first,
                allocation.ports[1].advertised,
                allocation.ports[1].token,
            ),
        ];
        for (to_key, other_key, addr, token) in offers {
            if let Some(&to) = self.by_key.get(&to_key) {
                self.send(to, &Control::RelayOffer(other_key, addr, token));
            }
        }
    }

    /// Releases what has run out: unanswered requests, old introductions,
    /// relays that have forwarded nothing for a while.
    fn expire(&mut self) {
        let now = Instant::now();
        let window = self.window;
        let mut expired = Vec::new();
        self.asked.retain(|&(from, target), at| {
            let live = now.duration_since(*at) <= window;
            if !live {
                expired.push((from, target));
            }
            live
        });
        for (from, target) in expired {
            if let Some(&peer) = self.by_key.get(&from) {
                // Never registered, or registered and did not ask.
                let reason = if self.by_key.contains_key(&target) {
                    Unavailable::NotAsked
                } else {
                    Unavailable::NotRegistered
                };
                self.send(peer, &Control::Unavailable(target, reason.to_byte()));
            }
        }
        self.introduced
            .retain(|_, at| now.duration_since(*at) <= RELAY_WINDOW);
        self.relays.retain(|_, a| !a.idle(now));
        self.budgets
            .retain(|_, b| now.duration_since(b.refilled) < Duration::from_secs(60));
    }
}

impl std::fmt::Debug for Rendezvous {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rendezvous")
            .field("clients", &self.clients.len())
            .field("relays", &self.relays.len())
            .finish_non_exhaustive()
    }
}

/// One side of a relay allocation.
struct Port {
    socket: UdpSocket,
    /// Where the socket is bound, which may be a wildcard.
    bound: SocketAddr,
    /// Where clients are told to send.
    advertised: SocketAddr,
    token: [u8; SECRET_LEN],
    /// The address its party proved it can receive at, once it has.
    party: Mutex<Option<SocketAddr>>,
    /// What a check's nonce is derived from, so a port keeps no record of
    /// the checks it has sent: there is no slot for a flood of forged hellos
    /// to keep overwriting while the real party's answer is on its way.
    secret: [u8; SECRET_LEN],
    opened: Instant,
    /// Set once a bind carrying the token in the clear has been seen. The
    /// token is then anybody's on the path, a keyed answer proves nothing,
    /// and the port keeps the first address it records for good.
    exposed: AtomicBool,
}

/// What a keyed answer carries: the first half of BLAKE2s over a label, the
/// port's token and the check's nonce. The token never crosses the wire this
/// way, so seeing an answer gives nobody what they need to make the next one.
/// BLAKE2 is not open to length extension, so a hash over the key and the
/// message is a MAC as it stands.
pub(crate) fn relay_answer(token: &[u8; SECRET_LEN], nonce: &[u8]) -> [u8; SECRET_LEN] {
    let digest = fectp_core::noise::hash(&[b"fectp relay answer", token, nonce]);
    let mut mac = [0u8; SECRET_LEN];
    mac.copy_from_slice(&digest[..SECRET_LEN]);
    mac
}

impl Port {
    /// The nonce a check to `to` carries in the ten-second period `epoch`.
    fn nonce(&self, to: SocketAddr, epoch: u64) -> [u8; SECRET_LEN] {
        let mut addr = Vec::with_capacity(19);
        put_addr(&mut addr, to);
        let digest = fectp_core::noise::hash(&[
            b"fectp relay check",
            &self.secret,
            &addr,
            &epoch.to_le_bytes(),
        ]);
        let mut nonce = [0u8; SECRET_LEN];
        nonce.copy_from_slice(&digest[..SECRET_LEN]);
        nonce
    }

    fn epoch(&self) -> u64 {
        self.opened.elapsed().as_secs() / 10
    }

    /// Whether `nonce` is one this port sent to `from`, this period or the
    /// last: an answer can straddle the boundary.
    fn sent(&self, from: SocketAddr, nonce: &[u8]) -> bool {
        let now = self.epoch();
        same(nonce, &self.nonce(from, now)) || (now > 0 && same(nonce, &self.nonce(from, now - 1)))
    }
}

/// Equality that takes as long whatever the bytes, for comparing a MAC.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Checks a port will send in a second, in all.
const CHECKS_PER_SECOND: u32 = 50;

/// Checks a port will send one address in a second.
const CHECKS_PER_ADDRESS: u32 = 2;

/// Two ports and the threads forwarding between them.
struct Allocation {
    ports: [Arc<Port>; 2],
    /// The client addresses it was made for, which is what its share of
    /// [`MAX_RELAYS_PER_IP`] is counted against.
    ips: HashSet<IpAddr>,
    last_forward: Arc<Mutex<Instant>>,
    stop: Arc<AtomicBool>,
}

impl Allocation {
    fn open(bound: IpAddr, advertised: IpAddr, ips: HashSet<IpAddr>) -> io::Result<Self> {
        let make = || -> io::Result<Arc<Port>> {
            let socket = UdpSocket::bind(SocketAddr::new(bound, 0))?;
            let local = socket.local_addr()?;
            let mut token = [0u8; SECRET_LEN];
            UnwrapErr(SysRng).fill_bytes(&mut token);
            Ok(Arc::new(Port {
                socket,
                bound: local,
                advertised: SocketAddr::new(advertised, local.port()),
                token,
                party: Mutex::new(None),
                secret: {
                    let mut secret = [0u8; SECRET_LEN];
                    UnwrapErr(SysRng).fill_bytes(&mut secret);
                    secret
                },
                opened: Instant::now(),
                exposed: AtomicBool::new(false),
            }))
        };
        let ports = [make()?, make()?];
        let last_forward = Arc::new(Mutex::new(Instant::now()));
        let stop = Arc::new(AtomicBool::new(false));
        let budget = Arc::new(Mutex::new((RELAY_BYTES_PER_SECOND as f64, Instant::now())));

        for side in 0..2 {
            let this = Arc::clone(&ports[side]);
            let other = Arc::clone(&ports[1 - side]);
            let stop = Arc::clone(&stop);
            let last_forward = Arc::clone(&last_forward);
            let budget = Arc::clone(&budget);
            thread::spawn(move || serve_port(&this, &other, &stop, &last_forward, &budget));
        }
        Ok(Self {
            ports,
            ips,
            last_forward,
            stop,
        })
    }

    fn idle(&self, now: Instant) -> bool {
        let last = *lock(&self.last_forward);
        now.duration_since(last) > RELAY_IDLE
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Each thread blocks in a read with no timeout (D80: a timed read on
        // Windows can lose the datagram it was waiting for). A datagram from
        // the port to itself wakes it to see `stop`.
        for port in &self.ports {
            // A wildcard cannot be sent to on every platform; the loopback
            // address of the same family reaches the same socket.
            let mut wake = port.bound;
            if wake.ip().is_unspecified() {
                wake.set_ip(match wake.ip() {
                    IpAddr::V4(_) => IpAddr::from([127, 0, 0, 1]),
                    IpAddr::V6(_) => IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
                });
            }
            let _ = port.socket.send_to(&[], wake);
        }
    }
}

/// One port's thread: proves its party's address, follows it when it moves,
/// and forwards.
fn serve_port(
    this: &Port,
    other: &Port,
    stop: &AtomicBool,
    last_forward: &Mutex<Instant>,
    budget: &Mutex<(f64, Instant)>,
) {
    let mut buf = vec![0u8; 65535];
    // Checks sent this second, in all and to each address. A hello or a bind
    // costs whoever sends it as much as the check it draws, but a forged
    // source address makes the check somebody else's: the total bounds how
    // much of that one port does, and the share per address keeps one
    // flooded address from spending it all.
    let mut second = Instant::now();
    let mut sent_to: HashMap<SocketAddr, u32> = HashMap::new();
    let mut check = |to: SocketAddr| {
        let now = Instant::now();
        if now.duration_since(second) >= Duration::from_secs(1) {
            second = now;
            sent_to.clear();
        }
        let total: u32 = sent_to.values().sum();
        let to_this = sent_to.entry(to).or_insert(0);
        if total >= CHECKS_PER_SECOND || *to_this >= CHECKS_PER_ADDRESS {
            return;
        }
        *to_this += 1;
        let mut datagram = vec![NOT_A_FRAME, CHECK];
        datagram.extend_from_slice(&this.nonce(to, this.epoch()));
        let _ = this.socket.send_to(&datagram, to);
    };

    loop {
        let got = this.socket.recv_from(&mut buf);
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok((n, from)) = got else {
            continue;
        };
        let datagram = &buf[..n];
        let party = *lock(&this.party);

        // Not a frame: the port's own conversation with its party, never
        // forwarded, whoever it is from.
        if datagram.first() == Some(&NOT_A_FRAME) {
            match datagram {
                // Proving an address, the first time or after a move.
                [NOT_A_FRAME, HELLO, rest @ ..] if rest.len() == SECRET_LEN => {
                    if !this.exposed.load(Ordering::Relaxed) {
                        check(from);
                    }
                }
                [NOT_A_FRAME, ANSWER, rest @ ..] if rest.len() == 2 * SECRET_LEN => {
                    let (nonce, mac) = rest.split_at(SECRET_LEN);
                    if !this.exposed.load(Ordering::Relaxed)
                        && this.sent(from, nonce)
                        && same(mac, &relay_answer(&this.token, nonce))
                    {
                        // The first address, or a new one for the same party:
                        // only the token's holder could have answered, and
                        // only at the address the check went to.
                        *lock(&this.party) = Some(from);
                    }
                }
                // Version 0.3.1's bind, with the token in the clear: still
                // honoured for a first address, but nothing keyed after it.
                [NOT_A_FRAME, BIND, token @ ..] if party.is_none() && same(token, &this.token) => {
                    this.exposed.store(true, Ordering::Relaxed);
                    check(from);
                }
                [NOT_A_FRAME, PROOF, nonce @ ..]
                    if party.is_none()
                        && this.exposed.load(Ordering::Relaxed)
                        && this.sent(from, nonce) =>
                {
                    *lock(&this.party) = Some(from);
                }
                _ => {}
            }
            continue;
        }

        // Anything else is forwarded only from the recorded address; from
        // anywhere else it is discarded, and not counted as activity.
        if party != Some(from) {
            continue;
        }
        let Some(to) = *lock(&other.party) else {
            continue;
        };
        // Bounded per allocation, both directions together.
        {
            let mut budget = lock(budget);
            let now = Instant::now();
            let refill = now.duration_since(budget.1).as_secs_f64() * RELAY_BYTES_PER_SECOND as f64;
            budget.0 = (budget.0 + refill).min(RELAY_BYTES_PER_SECOND as f64);
            budget.1 = now;
            if budget.0 < n as f64 {
                continue;
            }
            budget.0 -= n as f64;
        }
        if other.socket.send_to(datagram, to).is_ok() {
            *lock(last_forward) = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_round_trips() {
        let key = [7u8; 32];
        let v4: SocketAddr = "203.0.113.9:4500".parse().expect("addr");
        let v6: SocketAddr = "[2001:db8::1]:65000".parse().expect("addr");
        for message in [
            Control::Register,
            Control::Introduce(key),
            Control::Relay(key),
            Control::Observed(v4),
            Control::Observed(v6),
            Control::Introduction(key, v4),
            Control::Introduction(key, v6),
            Control::Unavailable(key, 3),
            Control::RelayOffer(key, v6, [9u8; SECRET_LEN]),
            Control::Join([3u8; 16], [4u8; 16]),
            Control::Leave([3u8; 16]),
            Control::Members([3u8; 16], Vec::new()),
            Control::Members([3u8; 16], vec![(key, [5u8; 16]), ([8u8; 32], [6u8; 16])]),
        ] {
            assert_eq!(Control::decode(&message.encode()), Some(message));
        }
    }

    #[test]
    fn a_body_of_the_wrong_length_or_an_unknown_kind_is_ignored() {
        let key = [7u8; 32];
        let good = Control::Introduction(key, "203.0.113.9:4500".parse().expect("addr")).encode();
        for cut in 0..good.len() {
            assert_eq!(Control::decode(&good[..cut]), None, "truncated to {cut}");
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Control::decode(&long), None);
        assert_eq!(Control::decode(&[0x7f]), None);
        assert_eq!(
            Control::decode(&[0x01, 0]),
            None,
            "register carries nothing"
        );
        let mut bad_family = good;
        bad_family[33] = 5;
        assert_eq!(Control::decode(&bad_family), None);
    }

    #[test]
    fn a_members_list_longer_than_a_group_may_be_is_ignored() {
        let full = vec![([1u8; 32], [2u8; 16]); MAX_GROUP_MEMBERS];
        let message = Control::Members([3u8; 16], full.clone()).encode();
        assert!(
            Control::decode(&message).is_some(),
            "the largest a group may be"
        );
        let mut over = full;
        over.push(([1u8; 32], [2u8; 16]));
        let message = Control::Members([3u8; 16], over).encode();
        assert_eq!(Control::decode(&message), None, "one more is not a group's");
        let mut ragged = Control::Members([3u8; 16], Vec::new()).encode();
        ragged.push(0);
        assert_eq!(Control::decode(&ragged), None, "a partial entry");
    }

    #[test]
    fn a_certificate_names_both_the_group_and_the_key() {
        let (a, b) = (group_key(&[1u8; 16]), group_key(&[2u8; 16]));
        let member = [7u8; 32];
        assert_ne!(member_mac(&a, &member), member_mac(&b, &member));
        assert_ne!(member_mac(&a, &member), member_mac(&a, &[8u8; 32]));
        assert_ne!(
            group_tag(&[1u8; 16])[..],
            group_key(&[1u8; 16])[..16],
            "the tag gives nothing of the key"
        );
    }

    /// A group is sent whole to every member whenever it changes, so its
    /// size bounds every message about it, and a client's groups bound how
    /// many such messages it can be the cause of. Tested here rather than over
    /// the wire: on loopback every client shares one address, and the
    /// per-address bounds on registering and asking stop them first.
    #[test]
    fn a_group_and_a_client_s_groups_are_bounded() {
        let mut rendezvous = Rendezvous::bind("127.0.0.1:0", Identity::generate()).expect("bind");
        let tag = [1u8; 16];
        for i in 0..=MAX_GROUP_MEMBERS as u64 {
            rendezvous.join(PeerId(i), [i as u8; 32], tag, [0u8; 16]);
        }
        assert_eq!(rendezvous.groups[&tag].len(), MAX_GROUP_MEMBERS);

        let busy = PeerId(1000);
        for g in 0..=MAX_GROUPS as u8 {
            rendezvous.join(busy, [0xAA; 32], [100 + g; 16], [0u8; 16]);
        }
        let joined = rendezvous
            .groups
            .values()
            .filter(|members| members.iter().any(|(p, _, _)| *p == busy))
            .count();
        assert_eq!(joined, MAX_GROUPS);

        // Joining a group it is already in replaces its entry, not adds one.
        rendezvous.join(busy, [0xAA; 32], [100; 16], [9u8; 16]);
        assert_eq!(rendezvous.groups[&[100u8; 16]].len(), 1);
    }

    #[test]
    fn exactly_one_of_two_keys_starts() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(starts(&a, &b));
        assert!(!starts(&b, &a));
        assert!(!starts(&a, &a), "nobody starts a handshake with itself");
    }
}

/// Introductions a client may have outstanding at once (SPEC A.3: a client
/// SHOULD bound how many it acts on).
pub const MAX_INTRODUCTIONS: usize = 16;

/// How long a client waits on one introduction, end to end, before reporting
/// it failed: the window for the other side to ask, then a direct attempt,
/// then a relayed one. Ninety seconds.
pub const INTRODUCTION_DEADLINE: Duration = Duration::from_secs(90);

/// Binds a client sends a relay port before giving up on it, and how far
/// apart.
pub(crate) const BINDS: u8 = 5;
pub(crate) const BIND_INTERVAL: Duration = Duration::from_millis(500);

/// How often a client proves its address to its relay port again while a
/// relayed session is up, so a NAT that gives it a new mapping is followed.
/// Well inside [`RELAY_IDLE`], and short of the half-minute some NATs forget
/// an idle mapping in.
pub const RELAY_REFRESH: Duration = Duration::from_secs(20);

/// The least time between two proofs a client sends one relay port, however
/// many retransmissions ask for one.
pub(crate) const REFRESH_FLOOR: Duration = Duration::from_secs(1);

/// Where one introduction a client asked for has got to.
#[derive(Debug)]
pub(crate) enum Stage {
    /// Asked; waiting for the other side to ask too.
    Asked,
    /// Told where the other is. The starting side has a handshake under way.
    Introduced {
        outbound: Option<PeerId>,
        relay_asked: bool,
    },
    /// Offered a relay port; proving this side's address to it, then, for
    /// the starting side, connecting through it.
    Relaying {
        port: SocketAddr,
        token: [u8; SECRET_LEN],
        /// Whether the port has checked this side's address at least once.
        checked: bool,
        /// Whether this side has fallen back to version 0.3.1's bind, which
        /// carries the token in the clear, for a port that never answered a
        /// hello.
        legacy: bool,
        binds: u8,
        next_bind: Instant,
        outbound: Option<PeerId>,
    },
}

/// One introduction a client asked for.
#[derive(Debug)]
pub(crate) struct Ask {
    pub since: Instant,
    pub stage: Stage,
}

/// A client's side of the rendezvous: who it is registered with, what it
/// asked for, which of its sessions run through a relay.
#[derive(Debug, Default)]
pub(crate) struct ClientState {
    pub rendezvous: Option<PeerId>,
    pub registered: bool,
    pub observed: Option<SocketAddr>,
    pub asks: HashMap<Key, Ask>,
    pub relayed: HashMap<PeerId, Link>,
    pub groups: HashMap<GroupTag, Group>,
}

/// A group this client is in.
#[derive(Debug)]
pub(crate) struct Group {
    /// What members' certificates are keyed with.
    pub key: [u8; 32],
    /// This client's own certificate, filed when it joins.
    pub mac: [u8; 16],
    /// Members whose certificates checked out, this client excepted.
    pub members: HashSet<Key>,
}

/// A relayed session's port, kept so this side can prove its address to it
/// again when its NAT moves it.
#[derive(Debug)]
pub(crate) struct Link {
    pub port: SocketAddr,
    pub token: [u8; SECRET_LEN],
    /// Recorded through the 0.3.1 bind: the port will not follow a move.
    pub legacy: bool,
    pub next_refresh: Instant,
    pub last_hello: Instant,
}

/// A hello: 0xF0, the kind, and sixteen random bytes, so it is the size of
/// the check it draws.
pub(crate) fn hello() -> Vec<u8> {
    let mut hello = vec![NOT_A_FRAME, HELLO];
    let mut pad = [0u8; SECRET_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut pad);
    hello.extend_from_slice(&pad);
    hello
}

/// The datagram answering a check with `nonce`, for a port with `token`.
pub(crate) fn answer(token: &[u8; SECRET_LEN], nonce: &[u8], legacy: bool) -> Vec<u8> {
    if legacy {
        let mut proof = vec![NOT_A_FRAME, PROOF];
        proof.extend_from_slice(nonce);
        return proof;
    }
    let mut answer = vec![NOT_A_FRAME, ANSWER];
    answer.extend_from_slice(nonce);
    answer.extend_from_slice(&relay_answer(token, nonce));
    answer
}
