//! The per-frame work that is the same whoever owns the socket.
//!
//! A client connection and one peer of a multi-client server run identical
//! coding, sealing, and reliability logic; only the transport around them
//! differs. This module holds that shared middle so the two cannot drift
//! apart.

use std::collections::VecDeque;

use fectp_core::codec::{CodecHeader, CODEC_HEADER_LEN};
use fectp_core::fragment::{
    fragments_needed, Fragment, FRAGMENT_LEN, MAX_FRAGMENTS, MAX_MESSAGE_LEN,
};
use fectp_core::frame::{FrameType, FLAG_COMPRESSED, HEADER_LEN};
use fectp_core::reliability::{
    Ack, DedupWindow, Due, MessageId, RetransmitQueue, MAX_IN_FLIGHT, MESSAGE_ID_LEN,
};
use fectp_core::session::{
    Opened, ResumptionTicket, Session, DATA_OVERHEAD, PATH_TOKEN_LEN, TICKET_ID_LEN,
};
use fectp_core::PublicKey;

use crate::compress::{self, PayloadType};
use crate::{Error, Result};

/// Messages a peer may have part-sent at once.
///
/// Each holds its payload until acknowledged, so this bounds what one peer can
/// make the sender keep.
pub const MAX_QUEUED: usize = 4;

/// A message being fed out one fragment at a time.
///
/// A payload larger than a frame cannot be handed to the kernel in one go: the
/// congestion window is measured in a handful of messages, so most of it has to
/// wait for acknowledgements. Keeping it here rather than blocking the caller
/// is what lets `send_reliable` accept any size and still return promptly.
pub(crate) struct Queued {
    message: u32,
    payload_type: PayloadType,
    data: Vec<u8>,
    per_fragment: usize,
    /// The datagram limit the message was cut for. Every fragment is sealed
    /// against it, however the session's limit moves afterwards: the
    /// receiver needs every fragment but the last to be the same length
    /// (SPEC §5.6), so a message in flight cannot be re-cut.
    limit: usize,
    count: u16,
    /// Next fragment to hand to the window.
    next: u16,
    /// Fragments sent but not yet acknowledged.
    outstanding: Vec<MessageId>,
    /// Set when a fragment was given up on, which loses the whole message.
    lost: bool,
}

/// What a pass over the outgoing queue finished.
pub(crate) struct Finished {
    /// Whether the peer acknowledged every fragment.
    pub delivered: bool,
}

/// A reliable message awaiting acknowledgement, kept so it can be resent.
pub(crate) struct Pending {
    pub id: MessageId,
    pub payload_type: PayloadType,
    pub data: Vec<u8>,
    /// Present when this is one piece of a larger message.
    ///
    /// A retransmission re-seals from scratch, so without this a resent
    /// fragment would go out looking like a whole message and be delivered as
    /// one.
    pub fragment: Option<Fragment>,
    /// The datagram limit this was first sealed against, and so the one every
    /// retransmission is sealed against too.
    ///
    /// Resealing at whatever the session's limit is *now* used to be safe
    /// only because that limit never moved. Once it can — path MTU discovery
    /// lowers it when large frames stop arriving — a frame first sealed at a
    /// higher limit no longer fits, `seal` refuses it, and the error leaves
    /// `Endpoint::poll` and stops service to every peer. Kept at its own size,
    /// a frame the path can no longer carry runs out of retries like any other
    /// lost message, and is reported as one.
    pub limit: usize,
}

/// Messages a receiver will reassemble at once.
///
/// Each one holds up to [`MAX_MESSAGE_LEN`] of half-finished work, so the two
/// bounds multiply: this is the memory a peer can make a receiver hold.
pub const MAX_REASSEMBLIES: usize = 4;

/// One message being put back together.
///
/// Every fragment but the last is the same length (SPEC §5.6), so the body can
/// be one buffer indexed by fragment number and only the tail needs its own.
/// That keeps reassembly to a single allocation per message rather than one
/// per fragment.
struct Partial {
    message: u32,
    count: u16,
    /// Length of a non-final fragment, learned from the first one that is not
    /// the tail. A message of one fragment never learns it and never needs to.
    stride: Option<usize>,
    /// Fragments `0..count-1`, each at `index * stride`.
    body: Vec<u8>,
    /// The final fragment, whose length is whatever is left over.
    tail: Vec<u8>,
    have: Vec<bool>,
    received: u16,
}

impl Partial {
    fn new(message: u32, count: u16) -> Self {
        Self {
            message,
            count,
            stride: None,
            body: Vec::new(),
            tail: Vec::new(),
            have: vec![false; count as usize],
            received: 0,
        }
    }

    /// Bytes currently held, for the memory bound.
    fn held(&self) -> usize {
        self.body.len() + self.tail.len()
    }

    /// Records one fragment, returning the whole message once it is complete.
    fn insert(&mut self, fragment: Fragment, data: &[u8]) -> Result<Option<Vec<u8>>> {
        let index = fragment.index as usize;
        if self.have[index] {
            // A retransmission the dedup window let through, or a duplicate
            // path. Either way the bytes are already here.
            return Ok(None);
        }

        if fragment.is_last() {
            self.tail = data.to_vec();
        } else {
            let stride = *self.stride.get_or_insert(data.len());
            if data.len() != stride {
                // SPEC §5.6 requires equal-length fragments before the last.
                // Without that a fragment's offset cannot be derived from its
                // index, so this is unplaceable rather than merely odd.
                return Err(Error::Protocol(fectp_core::Error::BadHeader));
            }
            let end = stride
                .checked_mul(self.count as usize - 1)
                .ok_or(Error::Protocol(fectp_core::Error::PayloadTooLarge))?;
            if end > MAX_MESSAGE_LEN {
                return Err(Error::Protocol(fectp_core::Error::PayloadTooLarge));
            }
            if self.body.len() < end {
                self.body.resize(end, 0);
            }
            self.body[index * stride..(index + 1) * stride].copy_from_slice(data);
        }

        self.have[index] = true;
        self.received += 1;
        if self.received != self.count {
            return Ok(None);
        }

        let mut whole = core::mem::take(&mut self.body);
        whole.extend_from_slice(&self.tail);
        Ok(Some(whole))
    }
}

/// Partial messages, bounded in both count and bytes.
///
/// A peer that starts many messages and finishes none would otherwise pin
/// memory indefinitely. Both limits are enforced here rather than trusted from
/// the descriptor, which is a peer's claim about what it intends to send.
pub(crate) struct Reassembly {
    partials: Vec<Partial>,
}

impl Reassembly {
    pub fn new() -> Self {
        Self {
            partials: Vec::new(),
        }
    }

    /// Folds one fragment in, returning the message once every piece has come.
    pub fn accept(&mut self, fragment: Fragment, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if fragment.count > MAX_FRAGMENTS {
            return Err(Error::Protocol(fectp_core::Error::BadHeader));
        }

        let slot = self
            .partials
            .iter()
            .position(|p| p.message == fragment.message);

        let slot = match slot {
            Some(slot) => {
                if self.partials[slot].count != fragment.count {
                    // The same message cannot have been cut two ways. One of
                    // the two is wrong and there is no way to tell which, so
                    // neither is trusted.
                    self.partials.remove(slot);
                    return Err(Error::Protocol(fectp_core::Error::BadHeader));
                }
                slot
            }
            None => {
                if self.partials.len() >= MAX_REASSEMBLIES {
                    // Drop the oldest rather than refuse the newest: a stalled
                    // message should not block every later one.
                    self.partials.remove(0);
                }
                self.partials
                    .push(Partial::new(fragment.message, fragment.count));
                self.partials.len() - 1
            }
        };

        match self.partials[slot].insert(fragment, data) {
            Ok(Some(whole)) => {
                self.partials.remove(slot);
                Ok(Some(whole))
            }
            Ok(None) => {
                if self.partials[slot].held() > MAX_MESSAGE_LEN {
                    self.partials.remove(slot);
                    return Err(Error::Protocol(fectp_core::Error::PayloadTooLarge));
                }
                Ok(None)
            }
            Err(e) => {
                self.partials.remove(slot);
                Err(e)
            }
        }
    }

    /// Messages currently half-assembled.
    pub fn in_progress(&self) -> usize {
        self.partials.len()
    }
}

/// What an inbound frame turned out to be.
pub(crate) enum Ingested {
    /// The frame did not authenticate: forged, replayed, or misdirected.
    ///
    /// Separate from [`Ingested::Nothing`] because some decisions turn on
    /// whether the sender held the key, and anyone at all can send bytes to a
    /// UDP port. Treating the two alike is how a caller ends up crediting an
    /// attacker for traffic it only had to address correctly.
    Rejected,
    /// Authenticated, with nothing for the application: an acknowledgement, a
    /// duplicate, or a frame handled entirely within the session layer.
    Nothing,
    /// Application data, at `frame[HEADER_LEN..][..len]`.
    Data {
        /// Plaintext length within the frame buffer.
        len: usize,
        /// Whether a codec header precedes it.
        compressed: bool,
    },
    /// A peer proved it can receive where a challenge was sent, echoing the
    /// token back.
    ///
    /// Which address that was is the caller's business — this layer never sees
    /// one — so the token is handed up for the caller to match against the
    /// probe it started.
    PathValidated([u8; PATH_TOKEN_LEN]),
    /// A fragmented message, complete and already decoded.
    ///
    /// Fragments are coded individually, so this has been through the codec
    /// already and does not live in the frame buffer — it was assembled from
    /// several.
    Message(Vec<u8>),
}

/// One peer's protocol state, independent of how bytes reach it.
pub(crate) struct Peer {
    pub session: Session,

    /// Sender side of the reliability layer.
    pub retransmit: RetransmitQueue,
    pub pending: Vec<Pending>,
    /// Receiver side: identifiers already delivered.
    pub dedup: DedupWindow,
    /// Reliable messages abandoned after exhausting their retries.
    ///
    /// Identifiers rather than a count, because a caller feeding a large
    /// message out fragment by fragment has to know *which* piece was given up
    /// to know that the message is beyond saving. Drained by `drive_queue`
    /// once it has read them, so this does not grow for a peer that keeps
    /// losing messages.
    pub abandoned: Vec<MessageId>,

    /// Messages abandoned that no queued job was waiting on.
    ///
    /// An `Endpoint` has no `flush` to ask, so it reports an abandoned message
    /// as an event — and a fragment of a queued message is already reported by
    /// that queue finishing, so counting it here too would tell the caller
    /// about one message once per fragment. This counts the rest: the single
    /// unfragmented sends, which had no report at all before. Drained by the
    /// endpoint as it raises the events.
    pub abandoned_unqueued: u32,

    /// How many messages have been abandoned since a caller last cleared this.
    ///
    /// Separate from the list above because the two are read by different
    /// things at different times. `drive_queue` consumes the identifiers as
    /// soon as it has matched them against the message being fragmented, and
    /// `Connection::flush` calls `drive_queue` before it looks — so a single
    /// unfragmented message that exhausted its retries was struck off the
    /// record before flush could report it, and flush returned success for a
    /// message that never arrived. A fragmented one survived only because its
    /// queue was not empty. A count is what flush actually needs, and unlike
    /// the list it costs nothing to keep until someone asks.
    pub abandoned_count: u32,

    /// Partly-arrived fragmented messages.
    pub reassembly: Reassembly,
    /// Identifier for the next fragmented message this side sends.
    pub next_message: u32,
    /// Messages being fed out fragment by fragment.
    pub queue: VecDeque<Queued>,

    /// Coding scratch space, grown on demand.
    pub primary: Vec<u8>,
    pub secondary: Vec<u8>,
    /// Whether coding is worth attempting for the next send.
    coding: CodingDecision,
}

/// Misses in a row before coding is assumed not to pay for this stream.
const CODING_MISS_LIMIT: u8 = 4;

/// Sends skipped after that, before trying once more.
///
/// Compression is attempted again periodically because a stream's content can
/// change — an opaque channel carrying encrypted blobs may later carry text.
///
/// The cycle is four attempts and then thirty-two skips, so **four sends in
/// thirty-six attempt** — about 11%, not the 3% this comment claimed by
/// dividing one by the interval and forgetting the attempts that precede each
/// run of skips. At the 2.9 µs an attempt costs on 1 KiB of incompressible
/// data, that is roughly 0.3 µs on every send.
const CODING_PROBE_INTERVAL: u8 = 32;

/// Whether coding is worth attempting, and what the last few attempts did.
///
/// Its own type because it is its own decision: three counters and two rules,
/// reachable without a session. An end-to-end test cannot guard the retry — a
/// payload too large to send raw is coded whatever this says, which `seal`
/// calls `must_try` — so the tests that do guard it live beside it here.
#[derive(Debug)]
struct CodingDecision {
    /// Consecutive coding attempts that did not shrink the payload.
    misses: u8,
    /// Sends still to be skipped before coding is attempted again.
    skips: u8,
    /// The shape the miss counter was accumulated for. A caller that changes
    /// shape is describing different data, which deserves a fresh attempt.
    shape: PayloadType,
}

impl CodingDecision {
    fn new() -> Self {
        Self {
            misses: 0,
            skips: 0,
            shape: PayloadType::Opaque,
        }
    }

    fn should_code(&mut self, payload_type: PayloadType) -> bool {
        if payload_type != self.shape {
            self.shape = payload_type;
            self.misses = 0;
            self.skips = 0;
            return true;
        }
        if self.skips > 0 {
            self.skips -= 1;
            return false;
        }
        true
    }

    fn record(&mut self, paid: bool) {
        if paid {
            self.misses = 0;
            self.skips = 0;
        } else if self.misses + 1 >= CODING_MISS_LIMIT {
            self.misses = 0;
            self.skips = CODING_PROBE_INTERVAL;
        } else {
            self.misses += 1;
        }
    }
}

impl Peer {
    pub fn new(session: Session, buffer_hint: usize) -> Self {
        Self {
            session,
            retransmit: RetransmitQueue::new(),
            pending: Vec::new(),
            dedup: DedupWindow::new(),
            abandoned: Vec::new(),
            abandoned_unqueued: 0,
            abandoned_count: 0,
            reassembly: Reassembly::new(),
            next_message: 0,
            queue: VecDeque::new(),
            primary: vec![0u8; buffer_hint],
            secondary: vec![0u8; buffer_hint],
            coding: CodingDecision::new(),
        }
    }

    /// Whether coding is worth attempting for this send.
    fn should_code(&mut self, payload_type: PayloadType) -> bool {
        self.coding.should_code(payload_type)
    }

    /// Folds one coding outcome into the decision for the next send.
    fn record_coding(&mut self, paid: bool) {
        self.coding.record(paid)
    }

    /// The peer's authenticated static public key.
    pub fn remote_static(&self) -> &PublicKey {
        self.session.remote_static()
    }

    /// Largest uncompressed payload that fits in one frame.
    pub fn max_payload(&self, datagram_limit: usize) -> usize {
        self.session
            .max_payload()
            .min(datagram_limit.saturating_sub(DATA_OVERHEAD))
    }

    /// Largest payload that fits once the optional plaintext parts are paid
    /// for.
    ///
    /// `max_payload` counts neither the message identifier nor the fragment
    /// descriptor, because an unreliable whole message carries neither. Every
    /// other combination has less room, and the difference has to come off
    /// here rather than surface later as a buffer that would not fit.
    pub fn payload_room(&self, datagram_limit: usize, reliable: bool, fragmented: bool) -> usize {
        let mut room = self.max_payload(datagram_limit);
        if reliable {
            room = room.saturating_sub(MESSAGE_ID_LEN);
        }
        if fragmented {
            room = room.saturating_sub(FRAGMENT_LEN);
        }
        room
    }

    /// Largest slice of a fragmented message that fits in one frame.
    pub fn max_fragment_payload(&self, datagram_limit: usize) -> usize {
        self.payload_room(datagram_limit, true, true)
    }

    /// Codes if it pays, then seals into `tx`, returning the frame length.
    ///
    /// The size limit applies to what actually goes on the wire, so a payload
    /// too large in its raw form may still be sent if it codes down far enough.
    pub fn seal(
        &mut self,
        data: &[u8],
        payload_type: PayloadType,
        message_id: Option<MessageId>,
        fragment: Option<Fragment>,
        datagram_limit: usize,
        tx: &mut [u8],
    ) -> Result<usize> {
        let limit = self.payload_room(datagram_limit, message_id.is_some(), fragment.is_some());
        let peer_caps = self.session.peer_capabilities();

        let mut primary = core::mem::take(&mut self.primary);
        let mut secondary = core::mem::take(&mut self.secondary);

        // Coding costs a couple of microseconds per send whether or not it
        // pays, which on a protocol whose whole claim is latency is worth not
        // spending on a stream that has already shown it cannot be shrunk.
        // Skipping is always safe: an uncompressed frame is a valid frame, and
        // the receiver is told which it got by a flag.
        //
        // The exception is a payload too large to send raw. There, coding is
        // the only thing that can get it under the limit, so it is always
        // attempted regardless of what the stream has done so far.
        let must_try = data.len() > limit;
        let coded = if self.should_code(payload_type) || must_try {
            let attempt = compress::encode_payload(
                data,
                payload_type,
                peer_caps,
                &mut primary,
                &mut secondary,
            );
            if !must_try {
                self.record_coding(attempt.is_some());
            }
            attempt
        } else {
            None
        };

        let result = match coded {
            Some((header, len)) if CODEC_HEADER_LEN + len <= limit => {
                let total = CODEC_HEADER_LEN + len;
                if secondary.len() < total {
                    secondary.resize(total, 0);
                }
                header
                    .encode(&mut secondary)
                    .map_err(Error::Protocol)
                    .and_then(|()| {
                        secondary[CODEC_HEADER_LEN..total].copy_from_slice(&primary[..len]);
                        match (message_id, fragment) {
                            (Some(id), Some(f)) => self.session.seal_fragment(
                                &secondary[..total],
                                id,
                                f,
                                FLAG_COMPRESSED,
                                tx,
                            ),
                            (Some(id), None) => self.session.seal_reliable(
                                &secondary[..total],
                                id,
                                FLAG_COMPRESSED,
                                tx,
                            ),
                            (None, _) => {
                                self.session.seal(&secondary[..total], FLAG_COMPRESSED, tx)
                            }
                        }
                        .map_err(Error::Protocol)
                    })
            }
            _ if data.len() > limit => Err(Error::PayloadTooLarge {
                len: data.len(),
                limit,
            }),
            _ => match (message_id, fragment) {
                (Some(id), Some(f)) => self.session.seal_fragment(data, id, f, 0, tx),
                (Some(id), None) => self.session.seal_reliable(data, id, 0, tx),
                (None, _) => self.session.seal(data, 0, tx),
            }
            .map_err(Error::Protocol),
        };

        self.primary = primary;
        self.secondary = secondary;
        result
    }

    /// Splits `data` across frames and queues it.
    ///
    /// Returns without sending anything; [`drive_queue`](Self::drive_queue)
    /// does that as the congestion window allows.
    pub fn queue_message(
        &mut self,
        data: &[u8],
        payload_type: PayloadType,
        datagram_limit: usize,
    ) -> Result<()> {
        if !self.session.peer_capabilities().supports_reliable() {
            return Err(Error::ReliabilityUnsupported);
        }
        if self.queue.len() >= MAX_QUEUED {
            return Err(Error::Protocol(fectp_core::Error::WindowFull));
        }

        let per_fragment = self.max_fragment_payload(datagram_limit);
        let count = fragments_needed(data.len(), per_fragment).ok_or(Error::PayloadTooLarge {
            len: data.len(),
            limit: MAX_MESSAGE_LEN,
        })?;

        let message = self.next_message;
        self.next_message = self.next_message.wrapping_add(1);
        self.queue.push_back(Queued {
            message,
            payload_type,
            data: data.to_vec(),
            per_fragment,
            limit: datagram_limit,
            count,
            next: 0,
            outstanding: Vec::new(),
            lost: false,
        });
        Ok(())
    }

    /// Feeds queued fragments into whatever send window is free.
    ///
    /// Returns the outcome of a message that finished during this pass, if one
    /// did. Only the front message is fed, so a stalled one does not let a
    /// later one overtake it and confuse which fragments belong to what.
    pub fn drive_queue<F>(
        &mut self,
        now_ms: u64,
        tx: &mut [u8],
        mut send: F,
    ) -> Result<Option<Finished>>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        // Drained whether or not anything is queued: these identifiers are of
        // no use to anything else, and leaving them would grow for the life of
        // a peer that loses messages. What a caller needs to *hear* about an
        // abandoned message is `abandoned_count`, which is not touched here.
        let lost = core::mem::take(&mut self.abandoned);
        if self.queue.is_empty() {
            return Ok(None);
        }

        {
            let job = self.queue.front_mut().expect("checked");
            // Anything given up on takes the whole message with it: the
            // receiver cannot use the fragments that did arrive.
            if !lost.is_empty() {
                if job.outstanding.iter().any(|f| lost.contains(f)) {
                    job.lost = true;
                }
                job.outstanding.retain(|f| !lost.contains(f));
            }
        }

        loop {
            let job = self.queue.front().expect("checked");
            if job.lost || job.next >= job.count {
                break;
            }
            let id = match self.retransmit.register(now_ms) {
                Ok(id) => id,
                // The window is full. Whatever frees it — an acknowledgement,
                // or a retransmission giving up — brings us back here.
                Err(fectp_core::Error::WindowFull) => break,
                Err(e) => return Err(Error::Protocol(e)),
            };

            let job = self.queue.front().expect("checked");
            let start = job.next as usize * job.per_fragment;
            let end = (start + job.per_fragment).min(job.data.len());
            let chunk = job.data[start..end].to_vec();
            let payload_type = job.payload_type;
            let limit = job.limit;
            let fragment = Fragment {
                message: job.message,
                index: job.next,
                count: job.count,
            };

            let n = self.seal(&chunk, payload_type, Some(id), Some(fragment), limit, tx)?;
            send(&tx[..n])?;
            self.pending.push(Pending {
                id,
                payload_type,
                data: chunk,
                fragment: Some(fragment),
                limit,
            });

            let job = self.queue.front_mut().expect("checked");
            job.outstanding.push(id);
            job.next += 1;
        }

        // A fragment leaves `pending` when it is acknowledged; the abandoned
        // ones were taken out above, so what is left is still in flight.
        let pending = &self.pending;
        let job = self.queue.front_mut().expect("checked");
        job.outstanding
            .retain(|f| pending.iter().any(|p| p.id == *f));

        let done = job.lost || (job.next == job.count && job.outstanding.is_empty());
        if !done {
            return Ok(None);
        }
        let delivered = !job.lost;
        self.queue.pop_front();
        Ok(Some(Finished { delivered }))
    }

    /// Whether anything is still waiting to be fed out.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Authenticates a frame and works out what it means.
    ///
    /// When the frame is a reliable message, an acknowledgement is written to
    /// `ack` and its length returned in `ack_len`; the caller sends it. That
    /// keeps this function free of any transport.
    ///
    /// `now_ms` is supplied rather than read, matching the core reliability
    /// layer: an acknowledgement arriving here is what produces a round-trip
    /// sample, so a wrong timestamp would corrupt the retransmission estimate.
    /// Builds a challenge asking the peer to prove it can receive somewhere.
    ///
    /// The token is generated by the caller, which is also the only place that
    /// knows which address is being probed.
    pub fn challenge(&mut self, token: &[u8; PATH_TOKEN_LEN], out: &mut [u8]) -> Result<usize> {
        Ok(self.session.seal_path_challenge(token, out)?)
    }

    /// Seals a path MTU probe of exactly `size` bytes.
    pub fn probe(
        &mut self,
        token: &[u8; PATH_TOKEN_LEN],
        size: usize,
        out: &mut [u8],
    ) -> Result<usize> {
        Ok(self.session.seal_path_probe(token, size, out)?)
    }

    /// Discards what was measured about the path this session used to be on.
    pub fn forget_path(&mut self) {
        self.retransmit.forget_path();
    }

    pub fn ingest(
        &mut self,
        frame: &mut [u8],
        now_ms: u64,
        ack: &mut [u8],
        ack_len: &mut usize,
    ) -> Result<Ingested> {
        *ack_len = 0;

        let opened: Opened = match self.session.open(frame) {
            Ok(v) => v,
            // Forged, replayed, or misdirected. Anyone can send bytes to a UDP
            // port; treating that as an error would hand an off-path attacker
            // a denial of service. It is still reported as distinct from a
            // frame that authenticated and carried nothing.
            Err(_) => return Ok(Ingested::Rejected),
        };

        // A challenge is answered where it arrived from, which is the whole
        // of what it proves. `ack` is the caller's reply buffer and every
        // caller already sends it back to the source, so both front ends
        // answer without knowing this frame type exists.
        if opened.header.frame_type == FrameType::PathChallenge {
            if opened.len != PATH_TOKEN_LEN {
                return Ok(Ingested::Nothing);
            }
            let mut token = [0u8; PATH_TOKEN_LEN];
            token.copy_from_slice(&frame[HEADER_LEN..HEADER_LEN + PATH_TOKEN_LEN]);
            *ack_len = self.session.seal_path_response(&token, ack)?;
            return Ok(Ingested::Nothing);
        }

        if opened.header.frame_type == FrameType::PathResponse {
            if opened.len != PATH_TOKEN_LEN {
                return Ok(Ingested::Nothing);
            }
            let mut token = [0u8; PATH_TOKEN_LEN];
            token.copy_from_slice(&frame[HEADER_LEN..HEADER_LEN + PATH_TOKEN_LEN]);
            return Ok(Ingested::PathValidated(token));
        }

        if opened.header.frame_type == FrameType::Ack {
            if let Ok(parsed) = Ack::decode(&frame[HEADER_LEN..HEADER_LEN + opened.len]) {
                self.apply_ack(&parsed, now_ms);
            }
            return Ok(Ingested::Nothing);
        }

        if let Some(id) = opened.message_id {
            // Acknowledge first, duplicates included: the peer is resending
            // precisely because it has not heard from us.
            let is_new = self.dedup.accept(id);
            let reply = self.dedup.to_ack();
            *ack_len = self.session.seal_ack(&reply, ack)?;
            if !is_new {
                return Ok(Ingested::Nothing);
            }
        }

        let compressed = opened.header.is_compressed();

        // A fragment is only part of a message, so it cannot be handed up as
        // one. Coding is per-fragment, so it is undone here before the pieces
        // are joined.
        if let Some(fragment) = opened.fragment {
            let body = &frame[HEADER_LEN..HEADER_LEN + opened.len];
            let mut piece = vec![0u8; decoded_capacity(body, compressed)];
            let mut scratch = core::mem::take(&mut self.secondary);
            let written = deliver(body, compressed, &mut scratch, &mut piece);
            self.secondary = scratch;
            // A payload this peer coded in a way we cannot reverse is that
            // peer's problem, not a reason to stop serving everyone else —
            // the same rule the unfragmented path applies, which this used to
            // contradict by propagating instead. An `Endpoint` returns
            // whatever `ingest` returns, so one frame from any peer that had
            // completed a handshake ended the poll loop for every peer.
            let Ok(written) = written else {
                return Ok(Ingested::Nothing);
            };
            piece.truncate(written);

            return match self.reassembly.accept(fragment, &piece) {
                Ok(Some(whole)) => Ok(Ingested::Message(whole)),
                Ok(None) => Ok(Ingested::Nothing),
                // A descriptor that cannot be reconciled with what has already
                // arrived. The partial is dropped; treating it as a connection
                // error would let one bad frame end a session.
                Err(_) => Ok(Ingested::Nothing),
            };
        }

        Ok(Ingested::Data {
            len: opened.len,
            compressed,
        })
    }

    /// Applies an acknowledgement, dropping the messages it covers.
    pub fn apply_ack(&mut self, ack: &Ack, now_ms: u64) {
        let mut acked = [0 as MessageId; MAX_IN_FLIGHT];
        let count = self.retransmit.on_ack(ack, now_ms, &mut acked);
        for id in acked.into_iter().take(count) {
            self.pending.retain(|p| p.id != id);
        }
    }

    /// Collects the messages due for retransmission, resealing each into
    /// `tx` and handing it to `send`.
    pub fn drive_retransmits<F>(&mut self, now_ms: u64, tx: &mut [u8], mut send: F) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let mut due = [Due::Retransmit(0); MAX_IN_FLIGHT];
        let count = self.retransmit.poll(now_ms, &mut due);

        for item in due.into_iter().take(count) {
            match item {
                Due::Retransmit(id) => {
                    let Some(index) = self.pending.iter().position(|p| p.id == id) else {
                        continue;
                    };
                    // Re-seal rather than resend the bytes: the frame needs a
                    // fresh sequence number, because that is the AEAD nonce.
                    // The message identifier inside stays the same, which is
                    // how the peer recognises the duplicate.
                    let data = core::mem::take(&mut self.pending[index].data);
                    let payload_type = self.pending[index].payload_type;
                    let fragment = self.pending[index].fragment;
                    let limit = self.pending[index].limit;
                    let sealed = self.seal(&data, payload_type, Some(id), fragment, limit, tx);
                    self.pending[index].data = data;
                    send(&tx[..sealed?])?;
                }
                Due::GaveUp(id) => {
                    self.pending.retain(|p| p.id != id);
                    // Checked before the identifier reaches the queue, which
                    // consumes it: a fragment belongs to a job that reports
                    // the whole message itself.
                    if !self.queue.iter().any(|job| job.outstanding.contains(&id)) {
                        self.abandoned_unqueued = self.abandoned_unqueued.saturating_add(1);
                    }
                    self.abandoned.push(id);
                    self.abandoned_count = self.abandoned_count.saturating_add(1);
                }
            }
        }
        Ok(())
    }
}

/// How large a buffer `deliver` needs for this frame.
///
/// A coded frame states its decoded length in the codec header, so this is
/// exact. Guessing a multiple of the coded size instead — the obvious shortcut
/// — fails on exactly the payloads compression helps most with, and the
/// failure looks like a lost message rather than a bug.
pub(crate) fn decoded_capacity(body: &[u8], compressed: bool) -> usize {
    if !compressed {
        return body.len();
    }
    match CodecHeader::decode(body) {
        Ok(header) => usize::from(header.original_len),
        // Malformed; `deliver` will reject it, and a small buffer is enough
        // for it to do so.
        Err(_) => body.len(),
    }
}

/// Copies a plaintext out of a frame buffer, decoding it if it was coded.
pub(crate) fn deliver(
    body: &[u8],
    compressed: bool,
    scratch: &mut Vec<u8>,
    out: &mut [u8],
) -> Result<usize> {
    if compressed {
        return compress::decode_payload(body, scratch, out);
    }
    if out.len() < body.len() {
        return Err(Error::PayloadTooLarge {
            len: body.len(),
            limit: out.len(),
        });
    }
    out[..body.len()].copy_from_slice(body);
    Ok(body.len())
}

/// How many resumption tickets a server remembers.
///
/// Bounded, oldest evicted first: an unbounded store would let any peer that
/// completes handshakes grow the server's memory without limit. Eviction
/// simply costs the affected peer a full handshake.
pub const MAX_TICKETS: usize = 256;

/// How long a resumption ticket stays redeemable.
///
/// A ticket is key material and it is single use, but until it is used it is
/// enough on its own to impersonate the peer it was issued to. Bounding the
/// count is not bounding that: a responder that sees one peer keeps its ticket
/// until 256 more arrive, which on a quiet device is for ever, so a ticket
/// captured today would still work next year.
///
/// An hour is short enough that a stolen ticket is worth little and long enough
/// for the case resumption exists for — a device that reboots and reconnects.
/// Anything longer asleep pays for a full handshake instead, which is a
/// hundred milliseconds on a microcontroller rather than a failure.
///
/// [`Endpoint::set_ticket_lifetime`](crate::Endpoint::set_ticket_lifetime)
/// overrides it.
pub const TICKET_LIFETIME: std::time::Duration = std::time::Duration::from_secs(3600);

/// Resumption tickets a server will honour.
pub(crate) struct TicketStore {
    by_id: std::collections::HashMap<[u8; TICKET_ID_LEN], Held>,
    order: std::collections::VecDeque<[u8; TICKET_ID_LEN]>,
    lifetime: std::time::Duration,
}

/// A ticket and when it was issued.
struct Held {
    ticket: ResumptionTicket,
    peer: PublicKey,
    issued: std::time::Instant,
}

impl Default for TicketStore {
    fn default() -> Self {
        Self {
            by_id: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            lifetime: TICKET_LIFETIME,
        }
    }
}

impl TicketStore {
    /// Sets how long a ticket stays redeemable.
    pub fn set_lifetime(&mut self, lifetime: std::time::Duration) {
        self.lifetime = lifetime;
    }

    pub fn insert(&mut self, ticket: ResumptionTicket, peer: PublicKey) {
        let id = *ticket.id();
        let held = Held {
            ticket,
            peer,
            issued: std::time::Instant::now(),
        };
        if self.by_id.insert(id, held).is_none() {
            self.order.push_back(id);
        }
        // Expired ones first: they are dead weight, and dropping them here
        // means a quiet responder does not hold a stolen ticket alive simply
        // because nothing else arrived to push it out.
        self.prune();
        while self.order.len() > MAX_TICKETS {
            if let Some(oldest) = self.order.pop_front() {
                self.by_id.remove(&oldest);
            }
        }
    }

    /// Drops every ticket past its lifetime.
    fn prune(&mut self) {
        let lifetime = self.lifetime;
        let by_id = &mut self.by_id;
        self.order.retain(|id| match by_id.get(id) {
            Some(held) if held.issued.elapsed() < lifetime => true,
            _ => {
                by_id.remove(id);
                false
            }
        });
    }

    /// Takes a ticket, removing it.
    ///
    /// Tickets are single use. Letting one be redeemed twice would let an
    /// attacker replay a captured resumption request.
    pub fn take(&mut self, id: &[u8; TICKET_ID_LEN]) -> Option<(ResumptionTicket, PublicKey)> {
        let held = self.by_id.remove(id)?;
        self.order.retain(|queued| queued != id);
        // Removed either way. An expired ticket is spent as surely as a
        // redeemed one, and leaving it would let a caller retry until the
        // clock happened to suit.
        if held.issued.elapsed() >= self.lifetime {
            return None;
        }
        Some((held.ticket, held.peer))
    }

    /// How many tickets are outstanding.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
}

#[cfg(test)]
mod reassembly_tests {
    //! Fragment reassembly, driven through orderings nobody wrote by hand.
    //!
    //! Named as a gap by D34 and again by D35: it is behaviour over time, so
    //! the layout cross-check does not reach it and the retransmit model does
    //! not either. It is also where attacker-chosen indices meet buffer
    //! arithmetic, which is the combination worth being careful about.
    //!
    //! In-crate because `Reassembly` is `pub(crate)`: an integration test would
    //! have to go through a socket and could not choose the arrival order,
    //! which is the whole subject.

    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    /// Splits `data` the way a sender must: equal fragments, a possibly shorter
    /// last one (SPEC §5.6).
    fn fragment(message: u32, data: &[u8], stride: usize) -> Vec<(Fragment, Vec<u8>)> {
        let count = data.len().div_ceil(stride).max(1);
        (0..count)
            .map(|i| {
                let at = i * stride;
                let end = (at + stride).min(data.len());
                (
                    Fragment {
                        message,
                        index: i as u16,
                        count: count as u16,
                    },
                    data[at..end].to_vec(),
                )
            })
            .collect()
    }

    /// A shuffle driven by a seed, so a failing case can be replayed.
    fn shuffle<T>(items: &mut [T], seed: u64) {
        let mut state = seed | 1;
        for i in (1..items.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            items.swap(i, (state % (i as u64 + 1)) as usize);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        /// Order does not matter, and neither does duplication.
        ///
        /// Both are ordinary here: datagrams reorder, and every fragment is
        /// reliable, so a retransmission arrives as a duplicate.
        #[test]
        fn a_message_survives_any_order_and_any_duplication(
            len in 1usize..2000,
            stride in 1usize..300,
            seed in any::<u64>(),
            duplicates in 0usize..4,
        ) {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let mut pieces = fragment(1, &data, stride);
            shuffle(&mut pieces, seed);

            // Duplicates go *before* the last arrival, never after it. The
            // layer holds no memory of a message it has finished — see
            // `a_duplicate_after_completion_starts_the_message_again` — and it
            // does not need one, because the dedup window runs first and a
            // repeated fragment never gets this far.
            let last = pieces.pop().expect("at least one fragment");
            for n in 0..duplicates {
                if pieces.is_empty() {
                    break;
                }
                let at = (seed as usize).wrapping_add(n) % pieces.len();
                let dup = pieces[at].clone();
                pieces.insert(at, dup);
            }
            pieces.push(last);

            let mut reassembly = Reassembly::new();
            let mut delivered = 0;
            for (fragment, bytes) in pieces {
                if let Ok(Some(whole)) = reassembly.accept(fragment, &bytes) {
                    delivered += 1;
                    prop_assert_eq!(&whole, &data, "reassembled to the wrong bytes");
                }
            }
            prop_assert_eq!(delivered, 1, "a message must be delivered exactly once");
            prop_assert_eq!(reassembly.in_progress(), 0, "nothing left half-built");
        }

        /// Several messages at once, their fragments interleaved.
        #[test]
        fn interleaved_messages_do_not_contaminate_each_other(
            lengths in prop::collection::vec(1usize..600, 1..4),
            stride in 1usize..200,
            seed in any::<u64>(),
        ) {
            let messages: Vec<Vec<u8>> = lengths
                .iter()
                .enumerate()
                .map(|(m, len)| (0..*len).map(|i| ((i + m * 97) % 251) as u8).collect())
                .collect();

            let mut all: Vec<(usize, Fragment, Vec<u8>)> = Vec::new();
            for (m, data) in messages.iter().enumerate() {
                for (f, bytes) in fragment(m as u32, data, stride) {
                    all.push((m, f, bytes));
                }
            }
            shuffle(&mut all, seed);

            let mut reassembly = Reassembly::new();
            let mut seen: HashSet<usize> = HashSet::new();
            for (m, f, bytes) in all {
                if let Ok(Some(whole)) = reassembly.accept(f, &bytes) {
                    prop_assert_eq!(
                        &whole,
                        &messages[m],
                        "message {} came back carrying another message's bytes",
                        m
                    );
                    prop_assert!(seen.insert(m), "message {} was delivered twice", m);
                }
            }
            prop_assert_eq!(seen.len(), messages.len(), "not every message arrived");
        }

        /// More half-built messages than there is room for.
        ///
        /// The bound is what stops a peer parking memory by starting messages
        /// it never finishes. Exceeding it must cost the oldest, never the
        /// correctness of what remains.
        #[test]
        fn exceeding_the_bound_drops_rather_than_corrupts(
            extra in 1usize..6,
            stride in 8usize..64,
        ) {
            let mut reassembly = Reassembly::new();
            let total = MAX_REASSEMBLIES + extra;

            let mut started = Vec::new();
            for m in 0..total {
                let bytes: Vec<u8> = (0..stride * 3).map(|i| ((i + m) % 251) as u8).collect();
                let pieces = fragment(m as u32, &bytes, stride);
                prop_assert!(pieces.len() > 1, "this needs a genuinely split message");
                let _ = reassembly.accept(pieces[0].0, &pieces[0].1);
                started.push((bytes, pieces));
            }
            prop_assert!(
                reassembly.in_progress() <= MAX_REASSEMBLIES,
                "{} half-built against a bound of {}",
                reassembly.in_progress(),
                MAX_REASSEMBLIES
            );

            // Eviction may lose a message. It may not garble one.
            let (bytes, pieces) = started.last().expect("at least one");
            for (f, chunk) in pieces.iter().skip(1) {
                if let Ok(Some(whole)) = reassembly.accept(*f, chunk) {
                    prop_assert_eq!(&whole, bytes, "the surviving message was corrupted");
                }
            }
        }
    }

    /// The layer keeps no memory of a message it has finished.
    ///
    /// A fragment of a completed message starts it again, and completing it a
    /// second time delivers it a second time. That is not a defect here and it
    /// is not defence in depth either — it is a contract, and it holds because
    /// `ingest` consults the dedup window *before* reaching reassembly: a
    /// repeated fragment carries the message identifier it carried the first
    /// time, is recognised there, and returns `Ingested::Nothing`.
    ///
    /// Written down because the first version of the property test above fed
    /// duplicates straight in, saw a message delivered twice, and looked like a
    /// bug. Remembering finished messages would mean unbounded state chosen by
    /// the peer, which is the thing every other bound here exists to avoid.
    #[test]
    fn a_duplicate_after_completion_starts_the_message_again() {
        let mut reassembly = Reassembly::new();
        let only = Fragment {
            message: 1,
            index: 0,
            count: 1,
        };

        let first = reassembly.accept(only, b"whole").expect("accept");
        assert_eq!(first.as_deref(), Some(&b"whole"[..]));
        assert_eq!(reassembly.in_progress(), 0, "and it is no longer held");

        let again = reassembly.accept(only, b"whole").expect("accept");
        assert_eq!(
            again.as_deref(),
            Some(&b"whole"[..]),
            "nothing here remembers the message just delivered; the dedup \
             window is what stops this arriving"
        );
    }

    /// A message that claims two shapes is refused, not guessed at.
    #[test]
    fn a_count_that_changes_mid_message_is_refused() {
        let mut reassembly = Reassembly::new();
        let first = Fragment {
            message: 9,
            index: 0,
            count: 4,
        };
        assert!(reassembly.accept(first, &[1, 2, 3, 4]).is_ok());

        let contradiction = Fragment {
            message: 9,
            index: 1,
            count: 7,
        };
        assert!(
            reassembly.accept(contradiction, &[5, 6, 7, 8]).is_err(),
            "the same message cannot have been cut two ways"
        );
        assert_eq!(
            reassembly.in_progress(),
            0,
            "and neither version is kept, because nothing says which is the lie"
        );
    }

    /// SPEC §5.6: every fragment but the last is the same length.
    ///
    /// Without that a fragment's offset cannot be derived from its index, so an
    /// odd length is unplaceable rather than merely unusual.
    #[test]
    fn unequal_fragments_before_the_last_are_refused() {
        let mut reassembly = Reassembly::new();
        let at = |index| Fragment {
            message: 3,
            index,
            count: 3,
        };
        assert!(reassembly.accept(at(0), &[0u8; 100]).is_ok());
        assert!(
            reassembly.accept(at(1), &[0u8; 60]).is_err(),
            "a short fragment that is not the last cannot be placed"
        );
    }
}

/// One peer's bad frame must not be everybody's problem.
///
/// In-crate because it needs `Peer::ingest` directly: the frame is one a
/// cooperating peer never sends, so there is no way to produce it through
/// `Connection`, and going through a socket would only test that `poll`
/// returns what `ingest` gave it.
#[cfg(test)]
mod hostile_fragment {
    use super::*;
    use fectp_core::codec::{CodecHeader, Entropy, Transform};
    use fectp_core::frame::{FLAG_COMPRESSED, FLAG_FRAGMENT};
    use fectp_core::keys::Keypair;
    use fectp_core::session::{Capabilities, Initiator, Responder, Session};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    fn connect() -> (Session, Session) {
        let server_kp = Keypair::from_secret([0xA1; 32]);
        let server_public = *server_kp.public();
        let caps = Capabilities::minimal(4096);
        let mut initiator = Initiator::new(
            Keypair::from_secret([0xB2; 32]),
            server_public,
            0x5EED_0002,
            caps,
        )
        .expect("initiator");
        let mut responder = Responder::new(server_kp, caps);

        let mut wire = [0u8; 4096];
        let mut scratch = [0u8; 4096];
        let n = initiator
            .write_init(&mut UnwrapErr(SysRng), b"", &mut wire)
            .expect("init");
        responder.read_init(&wire[..n], &mut scratch).expect("read");
        let (server, n) = responder
            .write_response(&mut UnwrapErr(SysRng), b"", &mut wire)
            .expect("response");
        let (client, _) = initiator
            .read_response(&wire[..n], &mut scratch)
            .expect("read response");
        (client, server)
    }

    #[test]
    fn a_fragment_that_cannot_be_decoded_is_dropped_not_raised() {
        // A frame claiming both a fragment descriptor and a codec header, whose
        // codec header cannot be reversed: `Transform::None` refuses when the
        // body length disagrees with `original_len`.
        //
        // The non-fragment path drops such a payload with a comment saying it
        // is "that peer's problem, not a reason to stop serving everyone
        // else". The fragment path used to propagate it instead, and an
        // `Endpoint` returns whatever `ingest` returns — so one datagram from
        // any peer that had completed a handshake ended the poll loop for
        // every peer, and every loop in this repository exits on `Err`.
        let (mut client, server) = connect();

        let mut plaintext = Vec::new();
        // A fragment descriptor: message 1, one fragment, index 0.
        let mut descriptor = [0u8; FRAGMENT_LEN];
        Fragment {
            message: 1,
            index: 0,
            count: 1,
        }
        .encode(&mut descriptor)
        .expect("descriptor");
        plaintext.extend_from_slice(&descriptor);
        // A codec header promising five bytes, followed by three.
        let mut header = [0u8; CODEC_HEADER_LEN];
        CodecHeader {
            transform: Transform::None,
            param: 0,
            entropy: Entropy::None,
            original_len: 5,
        }
        .encode(&mut header)
        .expect("codec header");
        plaintext.extend_from_slice(&header);
        plaintext.extend_from_slice(&[0u8; 3]);

        let mut wire = vec![0u8; 512];
        let n = client
            .seal(&plaintext, FLAG_FRAGMENT | FLAG_COMPRESSED, &mut wire)
            .expect("seal");

        let mut peer = Peer::new(server, 1200);
        let mut ack = vec![0u8; 512];
        let mut ack_len = 0;
        let ingested = peer.ingest(&mut wire[..n], 0, &mut ack, &mut ack_len);

        assert!(
            matches!(ingested, Ok(Ingested::Nothing)),
            "a fragment nobody can decode must be dropped like any other \
             unusable payload, not returned as an error"
        );
    }
}

#[cfg(test)]
mod coding_heuristic {
    //! The sender-side decision about whether coding is worth attempting.
    //!
    //! Not observable end to end, which is the point: a receiver gets the same
    //! bytes whether or not the sender bothered, and `end_to_end.rs` says so.
    //! That also means an end-to-end test cannot guard it — one there claimed
    //! to and did not, because a payload too large to send raw is coded
    //! whatever this decides. So it is guarded here, where the decision is.

    use super::*;

    /// The decision, with no session behind it.
    fn fresh() -> CodingDecision {
        CodingDecision::new()
    }

    #[test]
    fn coding_is_attempted_until_it_stops_paying() {
        let mut peer = fresh();
        for i in 0..CODING_MISS_LIMIT {
            assert!(
                peer.should_code(PayloadType::Opaque),
                "attempt {i} should still be tried; nothing has given up yet"
            );
            peer.record(false);
        }
        assert!(
            !peer.should_code(PayloadType::Opaque),
            "after {CODING_MISS_LIMIT} misses in a row coding should be skipped"
        );
    }

    #[test]
    fn coding_is_retried_after_the_probe_interval_rather_than_abandoned() {
        let mut peer = fresh();
        for _ in 0..CODING_MISS_LIMIT {
            peer.should_code(PayloadType::Opaque);
            peer.record(false);
        }

        // The skip is a countdown, not a switch. Spend it.
        let mut skipped = 0;
        while !peer.should_code(PayloadType::Opaque) {
            skipped += 1;
            assert!(
                skipped <= CODING_PROBE_INTERVAL,
                "coding was skipped {skipped} times against an interval of \
                 {CODING_PROBE_INTERVAL}, so it is being abandoned rather than \
                 probed — a stream whose content becomes compressible would \
                 never find out"
            );
        }
        assert_eq!(
            skipped, CODING_PROBE_INTERVAL,
            "the probe should come exactly one interval after giving up"
        );
    }

    #[test]
    fn a_payoff_clears_the_count_so_the_next_run_of_misses_starts_again() {
        let mut peer = fresh();

        // One short of giving up, then a payoff.
        for _ in 0..(CODING_MISS_LIMIT - 1) {
            peer.should_code(PayloadType::Opaque);
            peer.record(false);
        }
        peer.record(true);

        // The count has to start over, so one more miss must not be enough.
        // Asserting only that coding continues after the payoff is weaker than
        // it reads, and was: with the reset removed, a run of payoffs never
        // reaches the give-up branch at all, so nothing is skipped and the
        // test passes while the property is gone.
        peer.should_code(PayloadType::Opaque);
        peer.record(false);
        assert!(
            peer.should_code(PayloadType::Opaque),
            "one miss after a payoff gave up, so the payoff did not clear the \
             count and a stream that coded well once is one miss from being \
             skipped"
        );

        // And a full run still gives up, so the reset did not disable it.
        for _ in 0..CODING_MISS_LIMIT {
            peer.should_code(PayloadType::Opaque);
            peer.record(false);
        }
        assert!(
            !peer.should_code(PayloadType::Opaque),
            "a full run of misses after a payoff should still give up"
        );
    }

    #[test]
    fn changing_shape_starts_the_decision_again() {
        let mut peer = fresh();
        for _ in 0..CODING_MISS_LIMIT {
            peer.should_code(PayloadType::Opaque);
            peer.record(false);
        }
        assert!(!peer.should_code(PayloadType::Opaque), "given up on Opaque");
        assert!(
            peer.should_code(PayloadType::I16 { channels: 2 }),
            "a different shape is a different stream and what the last one did \
             says nothing about it"
        );
    }
}
