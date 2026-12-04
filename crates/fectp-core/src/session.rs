//! Capability negotiation, the handshake driver, and the established session.

use rand_core::{CryptoRng, RngCore};

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::fragment::{Fragment, FRAGMENT_LEN};
#[cfg(feature = "post-quantum")]
use crate::frame::VERSION_2;
use crate::frame::{
    is_supported_version, FrameType, Header, FLAG_FRAGMENT, FLAG_PADDED, FLAG_RELIABLE, HEADER_LEN,
    VERSION,
};
#[cfg(feature = "post-quantum")]
use crate::kem::{self, KemSeed};
use crate::keys::{Keypair, PublicKey, StaticKey};
use crate::noise::{
    hash, CipherState, HandshakeState, ResumeHandshake, MSG1_OVERHEAD, MSG1_PAYLOAD_OFFSET,
    MSG2_OVERHEAD, MSG2_PAYLOAD_OFFSET, PSK_LEN, RESUME_MSG_OVERHEAD, RESUME_PAYLOAD_OFFSET,
    TAGLEN,
};
use crate::reliability::{Ack, MessageId, ACK_BLOCK_LEN, MESSAGE_ID_LEN};

/// Size of the capability block that prefixes every handshake payload.
pub const CAPS_LEN: usize = 8;

/// Capability flag: this peer can decompress Zstandard payloads.
pub const CAP_ZSTD: u8 = 0b0000_0001;

/// Capability flag: this peer implements the reliability layer.
pub const CAP_RELIABLE: u8 = 0b0000_0010;

/// Capability flag: this peer answers a path MTU probe, a `PathChallenge`
/// padded to the size being tested (SPEC §5.8.7).
///
/// A peer that does not set it refuses a padded challenge, silently, which is
/// indistinguishable from the path losing it; so a probe is only ever sent to
/// a peer that says it will answer. Every version-1 peer before this bit
/// existed ignores it, as reserved capability bits are required to be.
pub const CAP_PMTU_PROBE: u8 = 0b0000_0100;

/// What a peer can do, exchanged inside the encrypted handshake payload.
///
/// This is the fix for the interoperability gap in the original design. The
/// per-frame compression flag says whether *this* frame is compressed, but a
/// sender also has to know whether the receiver can decompress at all: a
/// microcontroller has no room for a Zstandard decoder, so a server must never
/// compress towards it. Advertising capabilities here rather than in the
/// header means an attacker cannot force a downgrade, because the block is
/// encrypted and authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Bitwise OR of the `CAP_*` flags.
    pub flags: u8,
    /// Largest frame this peer is willing to receive, in bytes.
    ///
    /// Set by available RAM on constrained targets, not by the path MTU.
    pub max_frame_size: u16,
    /// Bitwise OR of the `CODEC_*` bits this peer can decode.
    ///
    /// A sender must never use a codec the receiver has not advertised: the
    /// receiver would have no way to reverse it. The core's transforms need no
    /// allocator, so even a constrained peer can advertise
    /// [`CODECS_CORE`](crate::codec::CODECS_CORE) while omitting
    /// [`CODEC_ZSTD`](crate::codec::CODEC_ZSTD).
    pub codecs: u16,
}

impl Capabilities {
    /// Capabilities of a constrained peer: small frames, core transforms only.
    pub const fn minimal(max_frame_size: u16) -> Self {
        Self {
            flags: 0,
            max_frame_size,
            codecs: crate::codec::CODECS_CORE,
        }
    }

    /// Whether this peer can decompress Zstandard payloads.
    pub fn accepts_compression(&self) -> bool {
        self.flags & CAP_ZSTD != 0
    }

    /// Whether this peer implements the reliability layer.
    ///
    /// A sender must check this before sending reliably: a peer that never
    /// acknowledges would have every message retransmitted until it was
    /// abandoned.
    pub fn supports_reliable(&self) -> bool {
        self.flags & CAP_RELIABLE != 0
    }

    /// Whether this peer answers path MTU probes.
    pub fn supports_pmtu_probe(&self) -> bool {
        self.flags & CAP_PMTU_PROBE != 0
    }

    /// Whether this peer advertised every bit in `codecs`.
    pub fn supports_codecs(&self, codecs: u16) -> bool {
        self.codecs & codecs == codecs
    }

    /// Serialises into the first [`CAPS_LEN`] bytes of `out`.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        self.encode(out)
    }

    /// Parses a capability block.
    pub fn decode_from(input: &[u8]) -> Result<Self> {
        Self::decode(input)
    }

    fn encode(&self, out: &mut [u8]) -> Result<()> {
        if out.len() < CAPS_LEN {
            return Err(Error::BufferTooSmall);
        }
        out[0] = self.flags;
        out[1] = 0;
        out[2..4].copy_from_slice(&self.max_frame_size.to_le_bytes());
        out[4..6].copy_from_slice(&self.codecs.to_le_bytes());
        out[6..CAPS_LEN].fill(0);
        Ok(())
    }

    fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < CAPS_LEN {
            return Err(Error::MessageTooShort);
        }
        let mut size = [0u8; 2];
        size.copy_from_slice(&input[2..4]);
        let mut codecs = [0u8; 2];
        codecs.copy_from_slice(&input[4..6]);
        Ok(Self {
            flags: input[0],
            max_frame_size: u16::from_le_bytes(size),
            codecs: u16::from_le_bytes(codecs),
        })
    }
}

/// Tracks which sequence numbers have already been accepted.
///
/// A datagram transport reorders and duplicates, so a strictly increasing
/// counter is not usable. This is the standard sliding bitmap: `highest` is
/// the newest accepted sequence number and `bitmap` records the 64 slots
/// below it.
#[derive(Debug, Clone, Copy)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
    started: bool,
}

/// Number of sequence numbers below the newest that remain acceptable.
pub const REPLAY_WINDOW: u64 = 64;

impl ReplayWindow {
    /// Creates an empty window.
    pub const fn new() -> Self {
        Self {
            highest: 0,
            bitmap: 0,
            started: false,
        }
    }

    /// Checks `seq` without recording it.
    ///
    /// Called before authentication so that obviously stale frames cost
    /// nothing. The window is only *updated* after the frame authenticates,
    /// so a forged sequence number cannot poison it.
    pub fn check(&self, seq: u64) -> Result<()> {
        if !self.started {
            return Ok(());
        }
        if seq > self.highest {
            return Ok(());
        }
        let diff = self.highest - seq;
        if diff >= REPLAY_WINDOW {
            return Err(Error::Replay);
        }
        if self.bitmap & (1u64 << diff) != 0 {
            return Err(Error::Replay);
        }
        Ok(())
    }

    /// Records `seq` as accepted. Call only after the frame authenticates.
    pub fn commit(&mut self, seq: u64) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= REPLAY_WINDOW {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < REPLAY_WINDOW {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes a data frame adds on top of its payload: header plus AEAD tag.
pub const DATA_OVERHEAD: usize = HEADER_LEN + TAGLEN;

/// Frames encrypted under one key before it is replaced.
///
/// A session's key is not replaced because ChaCha20-Poly1305 needs it to be —
/// it is safe far past this — but to bound what one key is worth. An attacker
/// who takes a key off a device holds only the traffic since the last
/// replacement; everything before it was encrypted under keys that no longer
/// exist anywhere. That is the concrete threat for a fleet of microcontrollers,
/// where extracting a key means having the device in hand.
///
/// 65,536 frames is about 78 MB at the default frame ceiling. A sensor sending
/// ten frames a second replaces its key roughly every two hours; a stream
/// saturating a gigabit link does it a few times a second, and each replacement
/// is one ChaCha20 block.
pub const REKEY_INTERVAL: u64 = 1 << 16;

/// A receiver keeps the current key and one before it, which is enough only
/// because a frame cannot pass the replay window while being more than one
/// generation behind. Enforced here rather than asserted in a test: if these
/// two ever invert, reordering would start losing frames the specification
/// says must open, and the crate should not build.
const _: () = assert!(
    REPLAY_WINDOW < REKEY_INTERVAL,
    "the replay window must be narrower than a key's lifetime"
);

/// Generations a receiver will derive forward on the strength of one frame.
///
/// A frame's generation is read from its sequence number, which is in the
/// clear, so anyone can claim any generation. This bounds the derivation that
/// claim can buy — and the claim buys nothing else, because no state changes
/// until the frame authenticates.
///
/// One generation ahead means the peer sent 65,536 frames that all went
/// missing. Four is generous for a real path and cheap for a forged one.
const MAX_REKEY_LOOKAHEAD: u64 = 4;

/// Which key in the chain a frame belongs to.
///
/// Both sides compute this from the same sequence number, so they cannot
/// disagree about it and nothing has to be signalled or agreed.
const fn generation_of(sequence: u64) -> u64 {
    sequence / REKEY_INTERVAL
}

/// Bytes of unpredictable token in a path challenge.
///
/// The token only has to be unguessable for the lifetime of one probe, which
/// is a few round trips. Eight bytes of it costs 38 bytes on the wire in each
/// direction and leaves an attacker guessing one value in 2^64 within that
/// window.
pub const PATH_TOKEN_LEN: usize = 8;

/// Bytes a path challenge or response occupies on the wire.
pub const PATH_FRAME_LEN: usize = DATA_OVERHEAD + PATH_TOKEN_LEN;

/// Boundary that padded plaintexts are rounded up to.
pub const PAD_BLOCK: usize = 64;

/// Bytes of length prefix inside a padded plaintext.
const LEN_PREFIX: usize = 2;

/// The smallest frame [`Session::seal_path_probe`] can build: a challenge
/// with its token behind a length prefix and nothing after it.
pub const MIN_PROBE_LEN: usize = PATH_FRAME_LEN + LEN_PREFIX;

/// How a frame's plaintext is padded.
#[derive(Clone, Copy)]
enum Padding {
    /// Not at all.
    None,
    /// Up to the next [`PAD_BLOCK`] boundary, to hide the payload's length.
    Block,
    /// To exactly this many bytes of plaintext, to make the frame a size.
    Exact(usize),
}

/// What [`Session::open`] recovered from a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The frame's parsed header.
    pub header: Header,
    /// Plaintext length. The plaintext occupies `frame[HEADER_LEN..][..len]`.
    pub len: usize,
    /// The reliable message identifier, when the frame carried one.
    pub message_id: Option<MessageId>,
    /// Where this frame sits in a larger message, when it is a fragment.
    pub fragment: Option<Fragment>,
}

/// An established FECTP session.
///
/// Holds only the two transport ciphers and the sequencing state; it owns no
/// buffers, so the caller controls all memory.
pub struct Session {
    send: CipherState,
    recv: CipherState,
    /// The key one generation behind [`Session::recv`].
    ///
    /// Kept only so that frames reordered across a boundary still open. Two
    /// generations back is gone, which is the point.
    recv_prev: Option<CipherState>,
    /// Which key in the chain each direction is on.
    send_generation: u64,
    recv_generation: u64,
    session_id: u32,
    send_seq: u64,
    replay: ReplayWindow,
    peer_caps: Capabilities,
    remote_static: PublicKey,
    padding: bool,
    resumption_key: [u8; PSK_LEN],
    /// The protocol version the handshake ran, which every frame carries.
    version: u8,
}

impl Drop for Session {
    fn drop(&mut self) {
        // The transport ciphers wipe themselves; this is the one piece of key
        // material the session holds in the clear, kept so that
        // `resumption_ticket` can be asked at any point in the session's life.
        self.resumption_key.zeroize();
    }
}

impl Session {
    fn new(
        send: CipherState,
        recv: CipherState,
        session_id: u32,
        peer_caps: Capabilities,
        remote_static: PublicKey,
        resumption_key: [u8; PSK_LEN],
        version: u8,
    ) -> Self {
        Self {
            version,
            send,
            recv,
            session_id,
            recv_prev: None,
            send_generation: 0,
            recv_generation: 0,
            send_seq: 0,
            replay: ReplayWindow::new(),
            peer_caps,
            remote_static,
            padding: false,
            resumption_key,
        }
    }

    /// The ticket that lets a later connection skip most of the handshake.
    ///
    /// Both peers derive the same value. Persisting it — to flash on a
    /// constrained device — is what turns a four-Diffie-Hellman reconnect into
    /// a one-Diffie-Hellman one.
    pub fn resumption_ticket(&self) -> ResumptionTicket {
        ResumptionTicket {
            version: self.version,
            ..ResumptionTicket::from_key(self.resumption_key)
        }
    }

    /// The protocol version this session's handshake ran.
    ///
    /// [`VERSION_2`](crate::frame::VERSION_2) means its keys depend on
    /// ML-KEM-768 as well as X25519 — directly, or through the ticket of a
    /// session that did.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Enables or disables length-masking padding on outgoing frames.
    ///
    /// With padding on, each plaintext is length-prefixed and rounded up to a
    /// [`PAD_BLOCK`]-byte boundary, so the frame size reveals only which
    /// 64-byte bucket the payload fell into rather than its exact length. The
    /// receiver follows the per-frame flag, so this can be changed at any time
    /// and need not match on both sides.
    ///
    /// It is off by default because the cost is severe for the small messages
    /// this protocol is built around: a 10-byte payload becomes a 64-byte one.
    /// Turn it on when payload lengths are themselves sensitive.
    ///
    /// This narrows length leakage; it does not by itself defeat CRIME- or
    /// BREACH-style attacks. Those work by having the attacker influence
    /// plaintext that is compressed together with a secret, and observing the
    /// *change* in compressed size across many probes. Rounding to 64 bytes
    /// raises the number of probes needed but does not remove the signal. The
    /// actual defence is not to compress attacker-influenced data together
    /// with secrets; see the notes in `docs/DECISIONS.md`.
    pub fn set_padding(&mut self, enabled: bool) {
        self.padding = enabled;
    }

    /// Whether outgoing frames are padded.
    pub fn padding(&self) -> bool {
        self.padding
    }

    /// The peer's advertised capabilities.
    ///
    /// Consult this before compressing: a peer without [`CAP_ZSTD`] cannot
    /// decode a compressed frame.
    pub fn peer_capabilities(&self) -> Capabilities {
        self.peer_caps
    }

    /// The peer's authenticated static public key.
    pub fn remote_static(&self) -> &PublicKey {
        &self.remote_static
    }

    /// This session's identifier, as it appears in frame headers.
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// Largest payload that fits in one frame given the peer's frame limit.
    pub fn max_payload(&self) -> usize {
        (self.peer_caps.max_frame_size as usize).saturating_sub(DATA_OVERHEAD)
    }

    /// Encrypts `payload` into a complete data frame in `out`.
    ///
    /// `out` must be at least `payload.len() + DATA_OVERHEAD` bytes. Returns
    /// the frame length. `flags` carries per-frame markers such as
    /// [`FLAG_COMPRESSED`](crate::frame::FLAG_COMPRESSED); the caller sets it
    /// after deciding, against [`peer_capabilities`](Self::peer_capabilities),
    /// whether compression is permitted and worthwhile.
    ///
    /// The whole header is the AEAD's associated data, so a modified header
    /// fails authentication rather than being silently accepted.
    pub fn seal(&mut self, payload: &[u8], flags: u8, out: &mut [u8]) -> Result<usize> {
        self.seal_frame(FrameType::Data, payload, None, None, flags, out)
    }

    /// Encrypts `payload` as a reliable data frame carrying `message_id`.
    ///
    /// The identifier travels inside the encrypted plaintext, not the header.
    /// It has to: a retransmission cannot reuse the frame sequence number,
    /// because that is the AEAD nonce, so the receiver could not otherwise
    /// recognise a resent message.
    pub fn seal_reliable(
        &mut self,
        payload: &[u8],
        message_id: MessageId,
        flags: u8,
        out: &mut [u8],
    ) -> Result<usize> {
        self.seal_frame(FrameType::Data, payload, Some(message_id), None, flags, out)
    }

    /// Encrypts one fragment of a larger message.
    ///
    /// Every fragment is a reliable message in its own right, so a lost piece
    /// is retransmitted alone rather than costing the whole message. The
    /// descriptor says which larger message it belongs to and where.
    pub fn seal_fragment(
        &mut self,
        payload: &[u8],
        message_id: MessageId,
        fragment: Fragment,
        flags: u8,
        out: &mut [u8],
    ) -> Result<usize> {
        self.seal_frame(
            FrameType::Data,
            payload,
            Some(message_id),
            Some(fragment),
            flags,
            out,
        )
    }

    /// Encrypts an acknowledgement frame.
    ///
    /// Acknowledgements are never themselves acknowledged. Each one reports the
    /// whole receive window, so a lost acknowledgement is repaired by the next
    /// one rather than by retransmitting it.
    pub fn seal_ack(&mut self, ack: &Ack, out: &mut [u8]) -> Result<usize> {
        let mut block = [0u8; ACK_BLOCK_LEN];
        ack.encode(&mut block)?;
        self.seal_frame(FrameType::Ack, &block, None, None, 0, out)
    }

    /// Encrypts a challenge asking the peer to prove it can receive where this
    /// is being sent.
    ///
    /// The token is the caller's to choose and to remember; this layer knows
    /// nothing about addresses and does not decide when a path is in doubt.
    pub fn seal_path_challenge(
        &mut self,
        token: &[u8; PATH_TOKEN_LEN],
        out: &mut [u8],
    ) -> Result<usize> {
        // Never padded. The payload is a fixed-length random token, so there
        // is no length here for padding to hide — and a challenge and its
        // response being the same size in both directions is what keeps the
        // exchange from amplifying.
        self.seal_frame_padded(
            FrameType::PathChallenge,
            token,
            None,
            None,
            0,
            Padding::None,
            out,
        )
    }

    /// Encrypts a challenge padded so the whole frame is `frame_len` bytes:
    /// a path MTU probe (SPEC §5.8.7).
    ///
    /// An answer proves a frame of that size crossed the path. Send one only
    /// to a peer whose capabilities include [`CAP_PMTU_PROBE`]; any other
    /// refuses it without a word. The answer is an ordinary 38-byte
    /// [`PathResponse`](FrameType::PathResponse), smaller than the probe, so
    /// the exchange cannot amplify.
    ///
    /// `frame_len` must be at least [`MIN_PROBE_LEN`].
    pub fn seal_path_probe(
        &mut self,
        token: &[u8; PATH_TOKEN_LEN],
        frame_len: usize,
        out: &mut [u8],
    ) -> Result<usize> {
        if frame_len < MIN_PROBE_LEN {
            return Err(Error::MessageTooShort);
        }
        self.seal_frame_padded(
            FrameType::PathChallenge,
            token,
            None,
            None,
            0,
            Padding::Exact(frame_len - DATA_OVERHEAD),
            out,
        )
    }

    /// Encrypts the answer to a challenge, echoing its token back.
    pub fn seal_path_response(
        &mut self,
        token: &[u8; PATH_TOKEN_LEN],
        out: &mut [u8],
    ) -> Result<usize> {
        self.seal_frame_padded(
            FrameType::PathResponse,
            token,
            None,
            None,
            0,
            Padding::None,
            out,
        )
    }

    /// Builds any outgoing frame.
    ///
    /// The plaintext is assembled as `[pad_len]? [message_id]? [fragment]?
    /// payload [zeros]?`, each part present only when its header flag is set.
    /// Padding is outermost because it hides the total length, so its length
    /// field covers everything inside it.
    fn seal_frame(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
        message_id: Option<MessageId>,
        fragment: Option<Fragment>,
        flags: u8,
        out: &mut [u8],
    ) -> Result<usize> {
        let padding = if self.padding {
            Padding::Block
        } else {
            Padding::None
        };
        self.seal_frame_padded(
            frame_type, payload, message_id, fragment, flags, padding, out,
        )
    }

    /// As [`Session::seal_frame`], with padding stated rather than inherited.
    #[allow(clippy::too_many_arguments)]
    fn seal_frame_padded(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
        message_id: Option<MessageId>,
        fragment: Option<Fragment>,
        flags: u8,
        padding: Padding,
        out: &mut [u8],
    ) -> Result<usize> {
        if self.send_seq == u64::MAX {
            return Err(Error::NonceExhausted);
        }

        // The sequence number this frame will carry decides its key, so the
        // receiver reaches the same conclusion from the header alone.
        let generation = generation_of(self.send_seq);
        while self.send_generation < generation {
            // The old key is dropped here, and `CipherState` zeroizes on drop.
            self.send = self.send.rekeyed()?;
            self.send_generation += 1;
        }

        let mut flags = flags;
        let id_len = if message_id.is_some() {
            flags |= FLAG_RELIABLE;
            MESSAGE_ID_LEN
        } else {
            0
        };
        let fragment_len = if fragment.is_some() {
            flags |= FLAG_FRAGMENT;
            FRAGMENT_LEN
        } else {
            0
        };
        let inner_len = id_len
            .checked_add(fragment_len)
            .and_then(|n| n.checked_add(payload.len()))
            .ok_or(Error::PayloadTooLarge)?;

        // With padding on, the plaintext is rounded up to a block boundary so
        // the frame size no longer reveals the exact payload length; for a
        // probe, it is made exactly the size asked for.
        let padded = !matches!(padding, Padding::None);
        if padded {
            if inner_len > u16::MAX as usize {
                return Err(Error::PayloadTooLarge);
            }
            flags |= FLAG_PADDED;
        }
        let plaintext_len = match padding {
            Padding::None => inner_len,
            Padding::Block => LEN_PREFIX
                .checked_add(inner_len)
                .ok_or(Error::PayloadTooLarge)?
                .next_multiple_of(PAD_BLOCK),
            Padding::Exact(n) => {
                if n < LEN_PREFIX + inner_len {
                    return Err(Error::PayloadTooLarge);
                }
                n
            }
        };

        let total = plaintext_len
            .checked_add(DATA_OVERHEAD)
            .ok_or(Error::PayloadTooLarge)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }

        let mut header = Header::versioned(frame_type, self.session_id, self.version);
        header.flags = flags;
        header.sequence = self.send_seq;
        header.encode(out)?;

        let (hdr, body) = out[..total].split_at_mut(HEADER_LEN);
        let mut at = 0;
        if padded {
            body[..LEN_PREFIX].copy_from_slice(&(inner_len as u16).to_le_bytes());
            at = LEN_PREFIX;
        }
        if let Some(id) = message_id {
            body[at..at + MESSAGE_ID_LEN].copy_from_slice(&id.to_le_bytes());
            at += MESSAGE_ID_LEN;
        }
        if let Some(fragment) = fragment {
            fragment.encode(&mut body[at..])?;
            at += FRAGMENT_LEN;
        }
        body[at..at + payload.len()].copy_from_slice(payload);
        body[at + payload.len()..plaintext_len].fill(0);

        self.send
            .encrypt_at(hdr, self.send_seq, body, plaintext_len)?;
        self.send_seq += 1;
        Ok(total)
    }

    /// Authenticates and decrypts a data frame in place.
    ///
    /// On success the plaintext occupies `frame[HEADER_LEN..][..len]` and the
    /// parsed header is returned alongside `len`.
    pub fn open(&mut self, frame: &mut [u8]) -> Result<Opened> {
        let header = Header::decode(frame)?;
        if !matches!(
            header.frame_type,
            FrameType::Data
                | FrameType::Close
                | FrameType::Ack
                | FrameType::PathChallenge
                | FrameType::PathResponse
        ) {
            return Err(Error::BadHeader);
        }
        if header.session_id != self.session_id || header.version != self.version {
            return Err(Error::BadHeader);
        }
        if frame.len() < HEADER_LEN + TAGLEN {
            return Err(Error::MessageTooShort);
        }
        // Cheap pre-filter; the window is only updated once the frame proves
        // authentic, so a forged sequence number cannot advance it.
        self.replay.check(header.sequence)?;

        // Which key opens this frame follows from its sequence number. The
        // number is in the clear, so a forged frame can name any generation —
        // and must be able to buy nothing with the claim. A key that has to be
        // derived is derived into a local, used to check the frame, and only
        // adopted below once the tag has verified.
        let generation = generation_of(header.sequence);
        let ahead = generation.saturating_sub(self.recv_generation);
        if ahead > MAX_REKEY_LOOKAHEAD {
            return Err(Error::SequenceTooFarAhead);
        }
        let candidate = if ahead > 0 {
            Some(self.recv.rekeyed_by(ahead)?)
        } else {
            None
        };
        let cipher = match &candidate {
            Some(next) => next,
            None if generation == self.recv_generation => &self.recv,
            // One generation back is kept for frames reordered across a
            // boundary. Anything older was encrypted under a key that no
            // longer exists here.
            None if generation + 1 == self.recv_generation => {
                self.recv_prev.as_ref().ok_or(Error::Decrypt)?
            }
            None => return Err(Error::Decrypt),
        };

        let (hdr, body) = frame.split_at_mut(HEADER_LEN);
        let pt_len = cipher.decrypt_at(hdr, header.sequence, body)?;

        // Peel the prefixes in the order they were written, then shift the
        // payload down so callers always find it at `HEADER_LEN`, whatever the
        // sender wrapped it in.
        let mut at = 0;
        let mut len = pt_len;

        if header.flags & FLAG_PADDED != 0 {
            if pt_len < LEN_PREFIX {
                return Err(Error::BadHeader);
            }
            let mut raw = [0u8; LEN_PREFIX];
            raw.copy_from_slice(&body[..LEN_PREFIX]);
            let inner = usize::from(u16::from_le_bytes(raw));
            if LEN_PREFIX + inner > pt_len {
                return Err(Error::BadHeader);
            }
            at = LEN_PREFIX;
            len = inner;
        }

        let message_id = if header.flags & FLAG_RELIABLE != 0 {
            if len < MESSAGE_ID_LEN {
                return Err(Error::BadHeader);
            }
            let mut raw = [0u8; MESSAGE_ID_LEN];
            raw.copy_from_slice(&body[at..at + MESSAGE_ID_LEN]);
            at += MESSAGE_ID_LEN;
            len -= MESSAGE_ID_LEN;
            Some(MessageId::from_le_bytes(raw))
        } else {
            None
        };

        let fragment = if header.flags & FLAG_FRAGMENT != 0 {
            if len < FRAGMENT_LEN {
                return Err(Error::BadHeader);
            }
            let parsed = Fragment::decode(&body[at..at + FRAGMENT_LEN])?;
            at += FRAGMENT_LEN;
            len -= FRAGMENT_LEN;
            Some(parsed)
        } else {
            None
        };

        if at > 0 {
            body.copy_within(at..at + len, 0);
        }

        // A challenge is a fixed-length token and nothing else. Anything
        // wrapped around it — a message identifier, a fragment descriptor, a
        // codec header — is not a challenge, and accepting one would mean the
        // two sides disagree about what was just proved. Padding is the one
        // exception, and only on a challenge: a path MTU probe is a challenge
        // padded to the size being tested (SPEC §5.8.7). The token inside is
        // still exactly eight bytes, which the length prefix states. A
        // response is never padded: it is the small half of the exchange, and
        // padding it would let a probe ask for an amplified answer.
        let allowed = match header.frame_type {
            FrameType::PathChallenge => FLAG_PADDED,
            _ => 0,
        };
        if matches!(
            header.frame_type,
            FrameType::PathChallenge | FrameType::PathResponse
        ) && (len != PATH_TOKEN_LEN
            || message_id.is_some()
            || fragment.is_some()
            || header.flags & !allowed != 0)
        {
            return Err(Error::BadHeader);
        }

        // Authenticated. Now, and only now, the session moves on.
        if let Some(next) = candidate {
            self.recv_prev = if ahead == 1 {
                Some(core::mem::replace(&mut self.recv, next))
            } else {
                // More than one generation was skipped, so the key for the
                // generation just behind this one was never derived. Better to
                // hold none than to hold one that is not what it claims.
                self.recv = next;
                None
            };
            self.recv_generation = generation;
        }

        self.replay.commit(header.sequence);
        Ok(Opened {
            header,
            len,
            message_id,
            fragment,
        })
    }

    /// Parses the acknowledgement carried by an `Ack` frame.
    ///
    /// `plaintext` is what [`open`](Self::open) exposed at `HEADER_LEN`.
    pub fn parse_ack(plaintext: &[u8]) -> Result<Ack> {
        Ack::decode(plaintext)
    }
}

/// Bytes that a message-1 frame adds on top of its application payload.
///
/// Free rather than only associated: `Initiator` became generic over its
/// long-term key so that a secure element could hold one, and
/// `Initiator::OVERHEAD` then cannot infer the parameter it does not depend
/// on. `Initiator::<Keypair>::OVERHEAD` also works and says the same thing.
pub const INITIATOR_OVERHEAD: usize = HEADER_LEN + MSG1_OVERHEAD + CAPS_LEN;

/// Bytes that a message-2 frame adds on top of its application payload.
///
/// Free for the same reason as [`INITIATOR_OVERHEAD`].
pub const RESPONDER_OVERHEAD: usize = HEADER_LEN + MSG2_OVERHEAD + CAPS_LEN;

/// Length of the commitment a version-2 `HandshakeInit` makes to its
/// `KemKey`.
pub const KEM_COMMIT_LEN: usize = 32;

/// Length of an ML-KEM-768 encapsulation key.
pub const KEM_EK_LEN: usize = 1184;

/// Length of an ML-KEM-768 ciphertext.
pub const KEM_CT_LEN: usize = 1088;

/// Bytes a version-2 message-1 frame adds on top of its application payload:
/// version 1's, plus the commitment to the `KemKey`.
pub const INITIATOR_PQ_OVERHEAD: usize = INITIATOR_OVERHEAD + KEM_COMMIT_LEN;

/// Bytes a version-2 message-2 frame adds on top of its application payload:
/// version 1's, plus the ML-KEM ciphertext.
pub const RESPONDER_PQ_OVERHEAD: usize = RESPONDER_OVERHEAD + KEM_CT_LEN;

/// Length of a `KemKey` frame, which is always exactly this.
pub const KEM_KEY_FRAME_LEN: usize = HEADER_LEN + KEM_EK_LEN;

/// The initiator half of the framed handshake.
///
/// Generic over the long-term key, defaulting to an in-memory
/// [`Keypair`] so that existing callers write `Initiator`
/// and mean what they always did. A secure element is the other case; see
/// [`StaticKey`].
pub struct Initiator<S: StaticKey = Keypair> {
    hs: HandshakeState<S>,
    session_id: u32,
    caps: Capabilities,
    version: u8,
    /// The ephemeral ML-KEM key pair, from `write_init` on, in version 2.
    #[cfg(feature = "post-quantum")]
    kem: Option<KemSeed>,
}

impl<S: StaticKey> Initiator<S> {
    /// Prepares an initiator that will connect to `remote_static`.
    ///
    /// `session_id` should be drawn at random; it demultiplexes sessions that
    /// share one socket.
    pub fn new(
        static_key: S,
        remote_static: PublicKey,
        session_id: u32,
        caps: Capabilities,
    ) -> Result<Self> {
        // The message-1 header is the Noise prologue, so both peers bind the
        // version, frame type, and session id into the transcript. Tampering
        // with those bytes makes the handshake fail to authenticate.
        let mut prologue = [0u8; HEADER_LEN];
        Header::new(FrameType::HandshakeInit, session_id).encode(&mut prologue)?;
        Ok(Self {
            hs: HandshakeState::initiator(static_key, remote_static, &prologue),
            session_id,
            caps,
            version: VERSION,
            #[cfg(feature = "post-quantum")]
            kem: None,
        })
    }

    /// Prepares a version-2 initiator: the handshake also runs ML-KEM-768, so
    /// a recording of the session cannot be opened by solving X25519 alone.
    ///
    /// The first flight is two frames — [`write_init`](Self::write_init) and
    /// then [`write_kem_key`](Self::write_kem_key) — and both are sent, and
    /// resent, together. A version-1 responder ignores them; there is no
    /// fallback, because one an attacker could trigger by dropping frames
    /// would be a downgrade.
    #[cfg(feature = "post-quantum")]
    pub fn post_quantum(
        static_key: S,
        remote_static: PublicKey,
        session_id: u32,
        caps: Capabilities,
    ) -> Result<Self> {
        let mut prologue = [0u8; HEADER_LEN];
        Header::versioned(FrameType::HandshakeInit, session_id, VERSION_2).encode(&mut prologue)?;
        Ok(Self {
            hs: HandshakeState::initiator_psk2(static_key, remote_static, &prologue),
            session_id,
            caps,
            version: VERSION_2,
            kem: None,
        })
    }

    /// The protocol version this initiator speaks.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Bytes this initiator's message-1 frame adds on top of its application
    /// payload: [`INITIATOR_OVERHEAD`] or [`INITIATOR_PQ_OVERHEAD`].
    pub fn overhead(&self) -> usize {
        if !cfg!(feature = "post-quantum") || self.version == VERSION {
            INITIATOR_OVERHEAD
        } else {
            INITIATOR_PQ_OVERHEAD
        }
    }

    /// The long-term key this initiator was built with.
    ///
    /// For a caller holding a secure element rather than a `Keypair`: the
    /// handshake owns the key for its duration, and this is how to reach the
    /// device for anything else it offers — a call count, a health check, an
    /// unlock. Read-only, because the handshake is using it.
    pub fn static_key(&self) -> &S {
        self.hs.static_key()
    }

    /// Bytes that a message-1 frame adds on top of its application payload.
    ///
    /// Same value as [`INITIATOR_OVERHEAD`], which is what to reach for when
    /// the key type is not already named: this one needs it spelled out.
    pub const OVERHEAD: usize = INITIATOR_OVERHEAD;

    /// Writes the message-1 frame, carrying `app_payload` as 0-RTT data.
    ///
    /// `out` must be at least `Self::OVERHEAD + app_payload.len()` bytes.
    ///
    /// The 0-RTT payload is encrypted, but it is protected only by the
    /// responder's static key: it lacks forward secrecy and can be replayed by
    /// an attacker who captures the frame. Send only data that is safe to
    /// replay, or nothing at all.
    ///
    /// In version 2 that is still true, and one thing more: ML-KEM has not
    /// run yet when this frame is sealed, so its 0-RTT payload is protected
    /// by X25519 alone and a recording of it is not safe from a quantum
    /// computer. Data that must be should wait for the session, or go as
    /// 0-RTT data in a resumption from a version-2 ticket.
    pub fn write_init<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        app_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let extra = self.overhead() - INITIATOR_OVERHEAD;
        let payload_len = (CAPS_LEN + extra)
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        let total = self
            .overhead()
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }

        Header::versioned(FrameType::HandshakeInit, self.session_id, self.version).encode(out)?;
        let noise = &mut out[HEADER_LEN..total];

        // Assemble the payload directly where the handshake expects it, so no
        // staging buffer or allocation is needed.
        let payload = &mut noise[MSG1_PAYLOAD_OFFSET..MSG1_PAYLOAD_OFFSET + payload_len];
        self.caps.encode(payload)?;
        #[cfg(feature = "post-quantum")]
        if self.version == VERSION_2 {
            // Writing message 1 twice is refused below; refusing it here,
            // before a key pair is drawn, keeps the one the commitment names.
            if self.kem.is_some() {
                return Err(Error::HandshakeState);
            }
            let seed = KemSeed::generate(rng);
            payload[CAPS_LEN..CAPS_LEN + KEM_COMMIT_LEN].copy_from_slice(&seed.commitment());
            self.kem = Some(seed);
        }
        payload[CAPS_LEN + extra..].copy_from_slice(app_payload);

        let n = self.hs.write_message_1_in_place(rng, payload_len, noise)?;
        Ok(HEADER_LEN + n)
    }

    /// Writes the `KemKey` frame that follows a version-2 message 1.
    ///
    /// `out` must be at least [`KEM_KEY_FRAME_LEN`] bytes; the frame is always
    /// exactly that. Call after [`write_init`](Self::write_init), and send the
    /// two together. The same bytes come out every time, so a retransmission
    /// may call this again or resend what it got.
    #[cfg(feature = "post-quantum")]
    pub fn write_kem_key(&self, out: &mut [u8]) -> Result<usize> {
        let seed = self.kem.as_ref().ok_or(Error::HandshakeState)?;
        if out.len() < KEM_KEY_FRAME_LEN {
            return Err(Error::BufferTooSmall);
        }
        Header::versioned(FrameType::KemKey, self.session_id, VERSION_2).encode(out)?;
        seed.write_encapsulation_key(&mut out[HEADER_LEN..KEM_KEY_FRAME_LEN])?;
        Ok(KEM_KEY_FRAME_LEN)
    }

    /// Consumes the message-2 frame and produces the established session.
    ///
    /// Any application payload the responder sent is written to `out`, and its
    /// length is returned alongside the session.
    pub fn read_response(mut self, frame: &[u8], out: &mut [u8]) -> Result<(Session, usize)> {
        let header = Header::decode(frame)?;
        if header.frame_type != FrameType::HandshakeResponse
            || header.session_id != self.session_id
            || header.version != self.version
        {
            return Err(Error::BadHeader);
        }

        // In version 2 the ML-KEM ciphertext comes first, in the clear; what
        // it decapsulates to is the `psk` the Noise message needs.
        #[allow(unused_mut)]
        let mut noise_at = HEADER_LEN;
        #[cfg(feature = "post-quantum")]
        if self.version == VERSION_2 {
            if frame.len() < HEADER_LEN + KEM_CT_LEN {
                return Err(Error::MessageTooShort);
            }
            let seed = self.kem.as_ref().ok_or(Error::HandshakeState)?;
            let psk = zeroize::Zeroizing::new(
                seed.decapsulate(&frame[HEADER_LEN..HEADER_LEN + KEM_CT_LEN])?,
            );
            self.hs.set_psk(&psk)?;
            noise_at += KEM_CT_LEN;
        }

        // Decrypt into `out`, then split off the capability block.
        let pt_len = self.hs.read_message_2(&frame[noise_at..], out)?;
        if pt_len < CAPS_LEN {
            return Err(Error::MessageTooShort);
        }
        let peer_caps = Capabilities::decode(&out[..CAPS_LEN])?;
        let app_len = pt_len - CAPS_LEN;
        out.copy_within(CAPS_LEN..pt_len, 0);

        let remote_static = *self.hs.remote_static().ok_or(Error::HandshakeState)?;
        let resumption_key = self.hs.resumption_key();
        let (send, recv) = self.hs.split()?;
        Ok((
            Session::new(
                send,
                recv,
                self.session_id,
                peer_caps,
                remote_static,
                resumption_key,
                self.version,
            ),
            app_len,
        ))
    }
}

/// The responder half of the framed handshake.
///
/// Generic over the long-term key on the same terms as
/// [`Initiator`]: the default is an in-memory [`Keypair`]
/// and the other case is a secure element.
pub struct Responder<S: StaticKey = Keypair> {
    /// Taken when message 1 arrives; the handshake needs the header of that
    /// message as its prologue, so it cannot be built any earlier.
    static_key: Option<S>,
    hs: Option<HandshakeState<S>>,
    static_public: PublicKey,
    session_id: u32,
    caps: Capabilities,
    peer_caps: Option<Capabilities>,
    /// Set by `read_init` from the header it read.
    version: u8,
    /// What message 1 committed the `KemKey` to be, in version 2.
    #[cfg(feature = "post-quantum")]
    kem_commit: Option<crate::noise::Hash>,
}

impl<S: StaticKey> Responder<S> {
    /// Prepares a responder holding `static_key`.
    pub fn new(static_key: S, caps: Capabilities) -> Self {
        let static_public = static_key.public();
        Self {
            static_key: Some(static_key),
            hs: None,
            static_public,
            session_id: 0,
            caps,
            peer_caps: None,
            version: VERSION,
            #[cfg(feature = "post-quantum")]
            kem_commit: None,
        }
    }

    /// The protocol version of the message 1 this responder read.
    ///
    /// [`VERSION`](crate::frame::VERSION) until [`read_init`](Self::read_init)
    /// has succeeded. A version-2 session is finished by
    /// `write_response_with_kem_key`, once the `KemKey` frame has arrived,
    /// and not by [`write_response`](Self::write_response).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Bytes this responder's message-2 frame adds on top of its application
    /// payload: [`RESPONDER_OVERHEAD`] or [`RESPONDER_PQ_OVERHEAD`].
    pub fn overhead(&self) -> usize {
        if !cfg!(feature = "post-quantum") || self.version == VERSION {
            RESPONDER_OVERHEAD
        } else {
            RESPONDER_PQ_OVERHEAD
        }
    }

    /// Bytes that a message-2 frame adds on top of its application payload.
    ///
    /// Same value as [`RESPONDER_OVERHEAD`]; see the note there.
    pub const OVERHEAD: usize = RESPONDER_OVERHEAD;

    /// Consumes a message-1 frame, writing any 0-RTT payload into `out`.
    ///
    /// Returns the 0-RTT payload length.
    ///
    /// Reads either version: the header says which, and the frame decides,
    /// not this responder. A responder that must refuse version 1 checks
    /// [`version`](Self::version) afterwards and drops the handshake.
    pub fn read_init(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize> {
        let header = Header::decode(frame)?;
        if header.frame_type != FrameType::HandshakeInit {
            return Err(Error::BadHeader);
        }
        let static_key = self.static_key.take().ok_or(Error::HandshakeState)?;

        // The received header is the prologue, binding version, frame type,
        // and session id into the transcript.
        #[cfg(feature = "post-quantum")]
        let pq = header.version == VERSION_2;
        #[cfg(not(feature = "post-quantum"))]
        let pq = false;
        #[cfg(feature = "post-quantum")]
        let mut hs = if pq {
            HandshakeState::responder_psk2(static_key, &frame[..HEADER_LEN])
        } else {
            HandshakeState::responder(static_key, &frame[..HEADER_LEN])
        };
        #[cfg(not(feature = "post-quantum"))]
        let mut hs = HandshakeState::responder(static_key, &frame[..HEADER_LEN]);
        let pt_len = hs.read_message_1(&frame[HEADER_LEN..], out)?;
        let prefix = if pq {
            CAPS_LEN + KEM_COMMIT_LEN
        } else {
            CAPS_LEN
        };
        if pt_len < prefix {
            return Err(Error::MessageTooShort);
        }

        self.peer_caps = Some(Capabilities::decode(&out[..CAPS_LEN])?);
        #[cfg(feature = "post-quantum")]
        if pq {
            let mut commit = [0u8; KEM_COMMIT_LEN];
            commit.copy_from_slice(&out[CAPS_LEN..prefix]);
            self.kem_commit = Some(commit);
        }
        self.session_id = header.session_id;
        self.version = header.version;
        self.hs = Some(hs);

        let app_len = pt_len - prefix;
        out.copy_within(prefix..pt_len, 0);
        Ok(app_len)
    }

    /// Whether `frame` is the `KemKey` this version-2 handshake is waiting
    /// for: the right type, version, session and length, and an encapsulation
    /// key matching the commitment message 1 made.
    ///
    /// Cheap — one hash — and changes nothing, so a responder can ask it of
    /// every candidate frame and keep waiting on `false`. The real key may
    /// still be on its way behind a forged or stale one.
    #[cfg(feature = "post-quantum")]
    pub fn accepts_kem_key(&self, frame: &[u8]) -> bool {
        let Some(commit) = self.kem_commit else {
            return false;
        };
        let Ok(header) = Header::decode(frame) else {
            return false;
        };
        header.frame_type == FrameType::KemKey
            && header.version == VERSION_2
            && header.session_id == self.session_id
            && frame.len() == KEM_KEY_FRAME_LEN
            && kem::commitment(&frame[HEADER_LEN..]) == commit
    }

    /// The initiator's authenticated static key, known after `read_init`.
    pub fn remote_static(&self) -> Option<&PublicKey> {
        self.hs.as_ref().and_then(|hs| hs.remote_static())
    }

    /// The session identifier of the message 1 this responder read.
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// This responder's own static public key, which initiators must know.
    pub fn static_public(&self) -> &PublicKey {
        &self.static_public
    }

    /// Writes the message-2 frame and produces the established session.
    ///
    /// Version 1 only. A version-2 handshake has nothing to answer until its
    /// `KemKey` arrives, and this refuses it with [`Error::HandshakeState`];
    /// `write_response_with_kem_key` is the version-2 call.
    pub fn write_response<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        app_payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Session, usize)> {
        if self.version != VERSION {
            return Err(Error::HandshakeState);
        }
        self.finish(rng, app_payload, out, |_, _, _| Ok(()))
    }

    /// Writes a version-2 message-2 frame, answering `kem_key_frame`, and
    /// produces the established session.
    ///
    /// Check the frame with [`accepts_kem_key`](Self::accepts_kem_key) first:
    /// this consumes the responder, and a frame it refuses ends the
    /// handshake. One that passes that check and fails here carried an
    /// encapsulation key FIPS 203 rejects — [`Error::BadHeader`] — which the
    /// initiator committed to, so no retransmission would bring a better one.
    ///
    /// `out` must be at least [`RESPONDER_PQ_OVERHEAD`] plus the payload; the
    /// whole frame has to fit in one datagram, which leaves room for about 42
    /// bytes of application data at the usual 1,200-byte limit.
    #[cfg(feature = "post-quantum")]
    pub fn write_response_with_kem_key<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        kem_key_frame: &[u8],
        app_payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Session, usize)> {
        if self.version != VERSION_2 || !self.accepts_kem_key(kem_key_frame) {
            return Err(Error::HandshakeState);
        }
        let ek = &kem_key_frame[HEADER_LEN..];
        self.finish(rng, app_payload, out, |rng, ct, hs| {
            let psk = zeroize::Zeroizing::new(kem::encapsulate(rng, ek, ct)?);
            hs.set_psk(&psk)
        })
    }

    /// Writes message 2 in either version. `kem` fills the ciphertext and
    /// supplies the `psk` in version 2, and is not called in version 1.
    fn finish<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        app_payload: &[u8],
        out: &mut [u8],
        kem: impl FnOnce(&mut R, &mut [u8], &mut HandshakeState<S>) -> Result<()>,
    ) -> Result<(Session, usize)> {
        let overhead = self.overhead();
        let peer_caps = self.peer_caps.ok_or(Error::HandshakeState)?;
        let mut hs = self.hs.ok_or(Error::HandshakeState)?;
        let payload_len = CAPS_LEN
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        let total = overhead
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }

        Header::versioned(FrameType::HandshakeResponse, self.session_id, self.version)
            .encode(out)?;
        let ct_len = overhead - RESPONDER_OVERHEAD;
        if ct_len > 0 {
            kem(rng, &mut out[HEADER_LEN..HEADER_LEN + ct_len], &mut hs)?;
        }
        let noise = &mut out[HEADER_LEN + ct_len..total];

        let payload = &mut noise[MSG2_PAYLOAD_OFFSET..MSG2_PAYLOAD_OFFSET + payload_len];
        self.caps.encode(payload)?;
        payload[CAPS_LEN..].copy_from_slice(app_payload);

        let n = hs.write_message_2_in_place(rng, payload_len, noise)?;

        let remote_static = *hs.remote_static().ok_or(Error::HandshakeState)?;
        let resumption_key = hs.resumption_key();
        let (send, recv) = hs.split()?;
        Ok((
            Session::new(
                send,
                recv,
                self.session_id,
                peer_caps,
                remote_static,
                resumption_key,
                self.version,
            ),
            HEADER_LEN + ct_len + n,
        ))
    }
}

/// Domain separator for turning a configured secret into a pre-shared key.
const PSK_LABEL: &[u8] = b"fectp/1 psk";

/// Derives a long-lived pre-shared key from a configured secret.
///
/// The secret may be any length — a passphrase, a device serial, bytes burned
/// in at manufacture. Hashing it with a domain separator gives a uniform
/// 32-byte key that is independent of any resumption key, so the two cannot be
/// confused even though both drive the same handshake pattern.
///
/// The result is a [`ResumptionTicket`] because pre-shared-key mode and
/// resumption are the same handshake; only the provenance of the key differs.
/// A resumption ticket is spent when redeemed, while a configured key is not.
pub fn preshared_key(secret: &[u8]) -> ResumptionTicket {
    ResumptionTicket::from_key(hash(&[PSK_LABEL, secret]))
}

/// Length of the identifier a responder uses to find a stored ticket.
pub const TICKET_ID_LEN: usize = 8;

/// Domain separator for the ticket identifier.
const TICKET_ID_LABEL: &[u8] = b"fectp/1 ticket-id";

/// A resumption ticket: a shared key plus the identifier that names it.
///
/// The identifier is derived from the key rather than assigned, so the two
/// cannot drift apart and a responder needs no separate index. It travels in
/// the clear — a responder has to know which key to try before it can decrypt
/// anything — but it is one-way derived, so it discloses nothing about the key
/// and is bound into the transcript by the prologue.
#[derive(Clone, PartialEq, Eq)]
pub struct ResumptionTicket {
    id: [u8; TICKET_ID_LEN],
    key: [u8; PSK_LEN],
    /// The version of the session that issued it, which a resumption with it
    /// must speak. Not secret, and not part of the key.
    version: u8,
}

/// Wipes the key when the ticket goes.
///
/// `Copy` was removed to make this possible, and it was the wrong derive for
/// this type regardless: a `Copy` secret is duplicated by every assignment,
/// silently, leaving copies nothing will ever wipe. SPEC 7 item 15 names
/// resumption keys and configured pre-shared keys; a responder holds up to
/// `MAX_TICKETS` of these and a pre-shared-key endpoint holds its configured
/// key in one.
impl Drop for ResumptionTicket {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ResumptionTicket {
    /// Derives a version-1 ticket from a resumption key.
    pub fn from_key(key: [u8; PSK_LEN]) -> Self {
        let digest = hash(&[TICKET_ID_LABEL, &key]);
        let mut id = [0u8; TICKET_ID_LEN];
        id.copy_from_slice(&digest[..TICKET_ID_LEN]);
        Self {
            id,
            key,
            version: VERSION,
        }
    }

    /// Rebuilds a ticket that was stored with its version.
    ///
    /// A ticket from a version-2 session has to be stored with its
    /// [`version`](Self::version) as well as its key: rebuilt with
    /// [`from_key`](Self::from_key) it would ask for a version-1 resumption,
    /// which the responder holding the version-2 original refuses, and the
    /// peer would fall back to a full handshake.
    ///
    /// Fails with [`Error::UnsupportedVersion`] for a version this build does
    /// not speak.
    pub fn from_key_and_version(key: [u8; PSK_LEN], version: u8) -> Result<Self> {
        if !is_supported_version(version) {
            return Err(Error::UnsupportedVersion);
        }
        Ok(Self {
            version,
            ..Self::from_key(key)
        })
    }

    /// The protocol version a resumption with this ticket speaks.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The public identifier, sent in the clear so the peer can find the key.
    pub fn id(&self) -> &[u8; TICKET_ID_LEN] {
        &self.id
    }

    /// The secret key. Treat it like any other long-term key material.
    pub fn key(&self) -> &[u8; PSK_LEN] {
        &self.key
    }
}

impl core::fmt::Debug for ResumptionTicket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResumptionTicket")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The initiator half of a resumption handshake.
pub struct ResumeInitiator {
    hs: ResumeHandshake,
    session_id: u32,
    ticket: ResumptionTicket,
    caps: Capabilities,
    remote_static: PublicKey,
}

impl ResumeInitiator {
    /// Bytes a resumption message-1 frame adds on top of its payload.
    pub const OVERHEAD: usize = HEADER_LEN + TICKET_ID_LEN + RESUME_MSG_OVERHEAD + CAPS_LEN;

    /// Prepares a resumption using `ticket`.
    ///
    /// `remote_static` is remembered only so the resumed session can report
    /// the peer's identity; it takes no part in the handshake, which is
    /// authenticated entirely by the ticket.
    pub fn new(
        ticket: ResumptionTicket,
        remote_static: PublicKey,
        session_id: u32,
        caps: Capabilities,
    ) -> Result<Self> {
        // The prologue covers both the header and the cleartext ticket
        // identifier, so tampering with either breaks authentication.
        let mut prologue = [0u8; HEADER_LEN + TICKET_ID_LEN];
        Header::versioned(FrameType::ResumeInit, session_id, ticket.version())
            .encode(&mut prologue)?;
        prologue[HEADER_LEN..].copy_from_slice(ticket.id());
        Ok(Self {
            hs: ResumeHandshake::initiator(ticket.key(), &prologue),
            session_id,
            ticket,
            caps,
            remote_static,
        })
    }

    /// Writes the resumption request, carrying `app_payload` as 0-RTT data.
    pub fn write_init<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        app_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let payload_len = CAPS_LEN
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        let total = Self::OVERHEAD
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }

        Header::versioned(
            FrameType::ResumeInit,
            self.session_id,
            self.ticket.version(),
        )
        .encode(out)?;
        out[HEADER_LEN..HEADER_LEN + TICKET_ID_LEN].copy_from_slice(self.ticket.id());

        let noise = &mut out[HEADER_LEN + TICKET_ID_LEN..total];
        let payload = &mut noise[RESUME_PAYLOAD_OFFSET..RESUME_PAYLOAD_OFFSET + payload_len];
        self.caps.encode(payload)?;
        payload[CAPS_LEN..].copy_from_slice(app_payload);

        let n = self.hs.write_message_1(rng, payload_len, noise)?;
        Ok(HEADER_LEN + TICKET_ID_LEN + n)
    }

    /// Consumes the response and produces the resumed session.
    pub fn read_response(mut self, frame: &[u8], out: &mut [u8]) -> Result<(Session, usize)> {
        let header = Header::decode(frame)?;
        if header.frame_type != FrameType::ResumeResponse
            || header.session_id != self.session_id
            || header.version != self.ticket.version()
        {
            return Err(Error::BadHeader);
        }

        let pt_len = self.hs.read_message_2(&frame[HEADER_LEN..], out)?;
        if pt_len < CAPS_LEN {
            return Err(Error::MessageTooShort);
        }
        let peer_caps = Capabilities::decode(&out[..CAPS_LEN])?;
        let app_len = pt_len - CAPS_LEN;
        out.copy_within(CAPS_LEN..pt_len, 0);

        // A fresh key for next time. Tickets are single use, so reusing this
        // one would fail; the session must carry its replacement.
        let next_key = self.hs.next_resumption_key();
        let version = self.ticket.version();
        let (send, recv) = self.hs.split()?;
        Ok((
            Session::new(
                send,
                recv,
                self.session_id,
                peer_caps,
                self.remote_static,
                next_key,
                version,
            ),
            app_len,
        ))
    }
}

/// The responder half of a resumption handshake.
pub struct ResumeResponder {
    hs: Option<ResumeHandshake>,
    session_id: u32,
    caps: Capabilities,
    peer_caps: Option<Capabilities>,
    remote_static: PublicKey,
    version: u8,
}

impl ResumeResponder {
    /// Bytes a resumption message-2 frame adds on top of its payload.
    pub const OVERHEAD: usize = HEADER_LEN + RESUME_MSG_OVERHEAD + CAPS_LEN;

    /// Reads the ticket identifier a resumption request names.
    ///
    /// A responder calls this first, looks the identifier up in its own store,
    /// and only then has a key to attempt the handshake with.
    pub fn ticket_id(frame: &[u8]) -> Result<[u8; TICKET_ID_LEN]> {
        let header = Header::decode(frame)?;
        if header.frame_type != FrameType::ResumeInit {
            return Err(Error::BadHeader);
        }
        if frame.len() < HEADER_LEN + TICKET_ID_LEN {
            return Err(Error::MessageTooShort);
        }
        let mut id = [0u8; TICKET_ID_LEN];
        id.copy_from_slice(&frame[HEADER_LEN..HEADER_LEN + TICKET_ID_LEN]);
        Ok(id)
    }

    /// Prepares a responder holding a looked-up ticket.
    pub fn new(caps: Capabilities, remote_static: PublicKey) -> Self {
        Self {
            hs: None,
            session_id: 0,
            caps,
            peer_caps: None,
            remote_static,
            version: VERSION,
        }
    }

    /// Consumes a resumption request, writing any 0-RTT payload into `out`.
    ///
    /// `ticket` must be the one named by [`ticket_id`](Self::ticket_id).
    /// Failure here means the ticket was stale or the frame forged; a responder
    /// should discard the frame and let the peer fall back to a full handshake.
    pub fn read_init(
        &mut self,
        ticket: &ResumptionTicket,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let header = Header::decode(frame)?;
        // A ticket is redeemed only in the version of the session that issued
        // it. A version-1 ticket redeemed in version 2 would make a session
        // that says it is post-quantum and is not.
        if header.frame_type != FrameType::ResumeInit || header.version != ticket.version() {
            return Err(Error::BadHeader);
        }
        if frame.len() < HEADER_LEN + TICKET_ID_LEN {
            return Err(Error::MessageTooShort);
        }

        let prologue = &frame[..HEADER_LEN + TICKET_ID_LEN];
        let mut hs = ResumeHandshake::responder(ticket.key(), prologue);
        let pt_len = hs.read_message_1(&frame[HEADER_LEN + TICKET_ID_LEN..], out)?;
        if pt_len < CAPS_LEN {
            return Err(Error::MessageTooShort);
        }

        self.peer_caps = Some(Capabilities::decode(&out[..CAPS_LEN])?);
        self.session_id = header.session_id;
        self.version = header.version;
        self.hs = Some(hs);

        let app_len = pt_len - CAPS_LEN;
        out.copy_within(CAPS_LEN..pt_len, 0);
        Ok(app_len)
    }

    /// Writes the response and produces the resumed session.
    pub fn write_response<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        app_payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Session, usize)> {
        let peer_caps = self.peer_caps.ok_or(Error::HandshakeState)?;
        let mut hs = self.hs.ok_or(Error::HandshakeState)?;
        let payload_len = CAPS_LEN
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        let total = Self::OVERHEAD
            .checked_add(app_payload.len())
            .ok_or(Error::PayloadTooLarge)?;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }

        Header::versioned(FrameType::ResumeResponse, self.session_id, self.version).encode(out)?;
        let noise = &mut out[HEADER_LEN..total];
        let payload = &mut noise[RESUME_PAYLOAD_OFFSET..RESUME_PAYLOAD_OFFSET + payload_len];
        self.caps.encode(payload)?;
        payload[CAPS_LEN..].copy_from_slice(app_payload);

        let n = hs.write_message_2(rng, payload_len, noise)?;
        let next_key = hs.next_resumption_key();
        let (send, recv) = hs.split()?;
        Ok((
            Session::new(
                send,
                recv,
                self.session_id,
                peer_caps,
                self.remote_static,
                next_key,
                self.version,
            ),
            HEADER_LEN + n,
        ))
    }
}

#[cfg(test)]
mod hostile_peer {
    //! Frames a peer could send but this implementation never would.
    //!
    //! `open` has a branch for each way a plaintext can contradict its own
    //! flags — a padded frame too short to hold its length prefix, a length
    //! that exceeds the plaintext, a `RELIABLE` flag with no room for an
    //! identifier. SPEC §5.3 makes rejecting them a MUST.
    //!
    //! None of those branches was reachable from a test. `seal_frame` writes
    //! the truth, and altering a sealed frame afterwards fails the AEAD long
    //! before anything looks at the length. Only a peer holding the session key
    //! can produce one, which is precisely the threat model that matters here:
    //! an authenticated peer is bounded by who it is, not by what it sends.
    //!
    //! So this module is in the source file rather than beside the other tests,
    //! because reaching those branches means encrypting a plaintext of our own
    //! choosing with the session's own cipher.

    use super::*;
    use crate::keys::Keypair;
    use rand_core::OsRng;

    const SERVER_SECRET: [u8; 32] = [0xA1; 32];
    const CLIENT_SECRET: [u8; 32] = [0xB2; 32];

    #[test]
    fn a_path_challenge_round_trips() {
        let (mut client, mut server) = connect();
        let token = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        let mut wire = [0u8; 256];
        let n = server
            .seal_path_challenge(&token, &mut wire)
            .expect("seal challenge");
        assert_eq!(n, PATH_FRAME_LEN, "SPEC 5.8.2: header, tag, and 8 bytes");

        let opened = client.open(&mut wire[..n]).expect("open challenge");
        assert_eq!(opened.header.frame_type, FrameType::PathChallenge);
        assert_eq!(opened.header.flags, 0, "SPEC 5.8.2: no flags");
        assert_eq!(&wire[HEADER_LEN..HEADER_LEN + PATH_TOKEN_LEN], &token);

        let mut back = [0u8; 256];
        let n = client
            .seal_path_response(&token, &mut back)
            .expect("seal response");
        assert_eq!(n, PATH_FRAME_LEN, "a response is the size of a challenge");
        let opened = server.open(&mut back[..n]).expect("open response");
        assert_eq!(opened.header.frame_type, FrameType::PathResponse);
        assert_eq!(
            &back[HEADER_LEN..HEADER_LEN + PATH_TOKEN_LEN],
            &token,
            "the token must come back unchanged"
        );
    }

    #[test]
    fn a_padded_session_still_sends_bare_challenges() {
        // Padding is a session-wide setting, and a challenge carries a
        // fixed-length random token: there is no length to hide, and the
        // exchange being the same size in both directions is what keeps it
        // from amplifying.
        let (mut client, mut server) = connect();
        client.set_padding(true);
        server.set_padding(true);

        // The control. Without this the test would pass just as well against a
        // session whose padding was never switched on.
        let mut wire = [0u8; 256];
        let data = server.seal(b"eight!!!", 0, &mut wire).expect("seal data");
        assert!(
            data > DATA_OVERHEAD + 8,
            "padding is not actually on: an 8-byte payload sealed to {data} bytes"
        );

        let mut wire = [0u8; 256];
        let n = server
            .seal_path_challenge(&[0x42; PATH_TOKEN_LEN], &mut wire)
            .expect("seal challenge");
        assert_eq!(n, PATH_FRAME_LEN, "a challenge is never padded");
        client.open(&mut wire[..n]).expect("a peer accepts it");
    }

    #[test]
    fn a_challenge_wearing_extra_flags_is_refused() {
        // A challenge is a token and nothing else. One arriving with a message
        // identifier or a codec header is not a challenge, and accepting it
        // would leave the two sides disagreeing about what was just proved.
        let (mut client, mut server) = connect();
        let mut wire = [0u8; 256];
        let n = server
            .seal_path_challenge(&[0x42; PATH_TOKEN_LEN], &mut wire)
            .expect("seal challenge");

        // The control: untouched, it opens.
        let mut copy = wire;
        client.open(&mut copy[..n]).expect("the honest frame opens");

        for flag in [FLAG_RELIABLE, FLAG_FRAGMENT, FLAG_PADDED, 0x01] {
            let (mut client, mut server) = connect();
            let mut wire = [0u8; 256];
            let n = server
                .seal_path_challenge(&[0x42; PATH_TOKEN_LEN], &mut wire)
                .expect("seal challenge");
            wire[1] = flag;
            assert!(
                client.open(&mut wire[..n]).is_err(),
                "a challenge flagged {flag:#04x} must be refused"
            );
        }
    }

    #[test]
    fn a_probe_is_exactly_the_size_asked_for_and_opens_to_its_token() {
        let token = [0x42; PATH_TOKEN_LEN];
        for size in [MIN_PROBE_LEN, MIN_PROBE_LEN + 1, 1200, 1280, 1472, 9000] {
            let (mut client, mut server) = connect();
            let mut wire = [0u8; 9000];
            let n = server
                .seal_path_probe(&token, size, &mut wire)
                .expect("seal probe");
            assert_eq!(n, size, "a probe asked to be {size} bytes");
            let opened = client.open(&mut wire[..n]).expect("a probe opens");
            assert_eq!(opened.header.frame_type, FrameType::PathChallenge);
            assert_eq!(opened.len, PATH_TOKEN_LEN);
            assert_eq!(&wire[HEADER_LEN..HEADER_LEN + PATH_TOKEN_LEN], &token);
        }
    }

    #[test]
    fn a_probe_smaller_than_a_challenge_can_carry_is_refused() {
        let (_, mut server) = connect();
        let mut wire = [0u8; 256];
        assert_eq!(
            server.seal_path_probe(&[0x42; PATH_TOKEN_LEN], MIN_PROBE_LEN - 1, &mut wire),
            Err(Error::MessageTooShort)
        );
    }

    #[test]
    fn padding_is_accepted_on_a_challenge_and_nowhere_else_on_the_path_frames() {
        let token = [0x42; PATH_TOKEN_LEN];

        // A padded response. Accepting it would let a 38-byte challenge be
        // answered with something larger, which is amplification.
        let (mut client, mut server) = connect();
        let mut wire = [0u8; 256];
        let n = server
            .seal_frame_padded(
                FrameType::PathResponse,
                &token,
                None,
                None,
                0,
                Padding::Exact(200),
                &mut wire,
            )
            .expect("seal");
        assert_eq!(
            client.open(&mut wire[..n]).map(|_| ()),
            Err(Error::BadHeader),
            "a padded response must be refused"
        );

        // A padded challenge whose token is not eight bytes. The padding
        // exception is for size, not for a different payload.
        for wrong in [7usize, 9] {
            let (mut client, mut server) = connect();
            let payload = &[0x42u8; 9][..wrong];
            let n = server
                .seal_frame_padded(
                    FrameType::PathChallenge,
                    payload,
                    None,
                    None,
                    0,
                    Padding::Exact(200),
                    &mut wire,
                )
                .expect("seal");
            assert_eq!(
                client.open(&mut wire[..n]).map(|_| ()),
                Err(Error::BadHeader),
                "a padded challenge carrying {wrong} bytes must be refused"
            );
        }

        // The control: the same construction with an eight-byte token opens.
        let (mut client, mut server) = connect();
        let n = server
            .seal_frame_padded(
                FrameType::PathChallenge,
                &token,
                None,
                None,
                0,
                Padding::Exact(200),
                &mut wire,
            )
            .expect("seal");
        client.open(&mut wire[..n]).expect("an honest probe opens");
    }

    /// Drives `frames` frames from `a` to `b`, checking each one arrives.
    fn carry(a: &mut Session, b: &mut Session, frames: u64) {
        let mut wire = [0u8; 128];
        for i in 0..frames {
            let payload = (i as u32).to_le_bytes();
            let n = a.seal(&payload, 0, &mut wire).expect("seal");
            let opened = b.open(&mut wire[..n]).expect("open");
            assert_eq!(
                &wire[HEADER_LEN..HEADER_LEN + opened.len],
                &payload,
                "frame {i} did not survive the trip"
            );
        }
    }

    #[test]
    fn a_session_crosses_a_rekey_boundary() {
        let (mut client, mut server) = connect();
        // Past the first boundary and a little way into the next generation,
        // so the crossing is inside the run rather than at the end of it.
        carry(&mut client, &mut server, REKEY_INTERVAL + 64);
    }

    #[test]
    fn frames_reordered_across_a_boundary_still_open() {
        let (mut client, mut server) = connect();
        carry(&mut client, &mut server, REKEY_INTERVAL - 1);

        // The last frame of one generation, held back.
        let mut held = [0u8; 128];
        let held_len = client.seal(b"before", 0, &mut held).expect("seal");

        // The first frames of the next generation overtake it.
        let mut wire = [0u8; 128];
        let n = client.seal(b"after", 0, &mut wire).expect("seal");
        let opened = server
            .open(&mut wire[..n])
            .expect("the new generation opens");
        assert_eq!(&wire[HEADER_LEN..HEADER_LEN + opened.len], b"after");

        // And the straggler still opens, under the key kept for exactly this.
        let opened = server
            .open(&mut held[..held_len])
            .expect("a frame reordered across the boundary must still open");
        assert_eq!(&held[HEADER_LEN..HEADER_LEN + opened.len], b"before");
    }

    #[test]
    fn a_frame_claiming_a_distant_generation_is_refused() {
        // The generation is read from the sequence number, which is in the
        // clear, so anyone can claim any generation. Deriving forward to reach
        // it must be bounded, or a datagram buys unbounded work.
        let (mut client, mut server) = connect();
        let mut wire = [0u8; 128];
        let n = client.seal(b"hello", 0, &mut wire).expect("seal");

        // The control: untouched, it opens.
        let mut honest = wire;
        server
            .open(&mut honest[..n])
            .expect("the honest frame opens");

        let (mut client, mut server) = connect();
        let n = client.seal(b"hello", 0, &mut wire).expect("seal");
        let far = (MAX_REKEY_LOOKAHEAD + 1) * REKEY_INTERVAL;
        wire[6..14].copy_from_slice(&far.to_le_bytes());

        // The *reason* matters, not the outcome. Such a frame fails to open
        // whether or not the bound exists — it was sealed under another key —
        // so asserting only that it is refused tests nothing. What the bound
        // prevents is the work of walking there, and the way to see that is
        // that the walk never starts.
        assert_eq!(
            server.open(&mut wire[..n]),
            Err(Error::SequenceTooFarAhead),
            "a frame more than {MAX_REKEY_LOOKAHEAD} generations ahead must be \
             refused before any key is derived for it"
        );
    }

    #[test]
    fn a_generation_may_be_skipped_entirely() {
        // The other half of the bound: within it, a jump is legitimate and
        // must work. Losing 65,536 frames in a row is not a reason to end a
        // session, and a receiver that could only ever advance one generation
        // at a time would never recover from it.
        let (mut client, mut server) = connect();
        carry(&mut client, &mut server, 1);

        // The sender runs on alone, far enough to change key twice.
        let mut wire = [0u8; 128];
        for _ in 0..2 * REKEY_INTERVAL {
            client.seal(b"lost", 0, &mut wire).expect("seal");
        }

        let n = client.seal(b"found", 0, &mut wire).expect("seal");
        let opened = server
            .open(&mut wire[..n])
            .expect("a receiver must catch up across a skipped generation");
        assert_eq!(&wire[HEADER_LEN..HEADER_LEN + opened.len], b"found");
    }

    #[test]
    fn a_forged_frame_naming_a_future_generation_changes_nothing() {
        // The security property of deriving the key from the sequence number:
        // the claim is free to make, so it must buy nothing. A receiver that
        // adopted the derived key before checking the tag would throw away the
        // key actually in use, and a stranger could end any session it could
        // name.
        let (mut client, mut server) = connect();
        let mut wire = [0u8; 128];
        let n = client.seal(b"first", 0, &mut wire).expect("seal");
        let opened = server.open(&mut wire[..n]).expect("open");
        assert_eq!(&wire[HEADER_LEN..HEADER_LEN + opened.len], b"first");

        // A frame that names a future generation and authenticates as nothing.
        let mut forged = [0u8; 128];
        forged[..HEADER_LEN].copy_from_slice(&wire[..HEADER_LEN]);
        forged[6..14].copy_from_slice(&(2 * REKEY_INTERVAL).to_le_bytes());
        assert!(
            server.open(&mut forged[..n]).is_err(),
            "a forged frame must not open"
        );

        // The session is untouched by it.
        let n = client.seal(b"second", 0, &mut wire).expect("seal");
        let opened = server
            .open(&mut wire[..n])
            .expect("a forged frame must not disturb the session");
        assert_eq!(&wire[HEADER_LEN..HEADER_LEN + opened.len], b"second");
    }

    #[test]
    fn the_key_chain_moves_forward() {
        // Each link differs from the last, and from the one before it: a chain
        // rather than a fixed point. Without this a "rekey" could be the
        // identity and every test above would still pass.
        let mut state = CipherState::new();
        state.initialize_key([0x2A; 32]);

        let first = state.rekeyed().expect("rekey");
        let second = first.rekeyed().expect("rekey");

        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 64];
        let ad = [0u8; 0];
        state.encrypt_at(&ad, 7, &mut a, 32).expect("encrypt");
        first.encrypt_at(&ad, 7, &mut b, 32).expect("encrypt");
        second.encrypt_at(&ad, 7, &mut c, 32).expect("encrypt");

        assert_ne!(a, b, "the first link must differ from the key it came from");
        assert_ne!(b, c, "the second link must differ from the first");
        assert_ne!(a, c, "and must not return to where it started");

        // And it is a function, not a source of randomness: the same key
        // derives the same next key, or the two sides would diverge.
        let again = state.rekeyed().expect("rekey");
        let mut d = [0u8; 64];
        again.encrypt_at(&ad, 7, &mut d, 32).expect("encrypt");
        assert_eq!(b, d, "deriving twice from one key must give one answer");
    }

    fn connect() -> (Session, Session) {
        let server_kp = Keypair::from_secret(SERVER_SECRET);
        let server_public = *server_kp.public();
        let caps = Capabilities::minimal(4096);

        let mut initiator = Initiator::new(
            Keypair::from_secret(CLIENT_SECRET),
            server_public,
            0x5EED_0001,
            caps,
        )
        .expect("initiator");
        let mut responder = Responder::new(server_kp, caps);

        let mut wire = [0u8; 4096];
        let mut scratch = [0u8; 4096];
        let n = initiator
            .write_init(&mut OsRng, b"", &mut wire)
            .expect("init");
        responder
            .read_init(&wire[..n], &mut scratch)
            .expect("read init");
        let (server, n) = responder
            .write_response(&mut OsRng, b"", &mut wire)
            .expect("response");
        let (client, _) = initiator
            .read_response(&wire[..n], &mut scratch)
            .expect("read response");
        (client, server)
    }

    /// Seals `plaintext` verbatim under `flags`, however little sense it makes.
    ///
    /// The same steps as `seal_frame` with the part that keeps the prefixes
    /// honest removed. Everything else — header, associated data, nonce — is
    /// exactly what a real frame carries, so what the receiver rejects is the
    /// contradiction and not some artefact of how this was built.
    fn seal_verbatim(session: &mut Session, flags: u8, plaintext: &[u8], out: &mut [u8]) -> usize {
        let total = plaintext.len() + DATA_OVERHEAD;
        assert!(out.len() >= total, "test buffer too small");

        let mut header = Header::new(FrameType::Data, session.session_id);
        header.flags = flags;
        header.sequence = session.send_seq;
        header.encode(out).expect("encode");

        let (hdr, body) = out[..total].split_at_mut(HEADER_LEN);
        body[..plaintext.len()].copy_from_slice(plaintext);
        session
            .send
            .encrypt_at(hdr, session.send_seq, body, plaintext.len())
            .expect("encrypt");
        session.send_seq += 1;
        total
    }

    /// The control, and it is not optional.
    ///
    /// Every test below asserts that `open` refuses something. If this harness
    /// produced frames that were merely broken, they would all pass and none of
    /// them would be about the length checks at all.
    #[test]
    fn the_harness_produces_frames_that_open_accepts() {
        let (mut client, mut server) = connect();
        let mut frame = [0u8; 512];

        // Unpadded, unreliable: the plaintext is the payload.
        let n = seal_verbatim(&mut client, 0, b"an honest frame", &mut frame);
        let opened = server
            .open(&mut frame[..n])
            .expect("a truthful frame must open");
        assert_eq!(opened.len, b"an honest frame".len());
        assert_eq!(
            &frame[HEADER_LEN..HEADER_LEN + opened.len],
            b"an honest frame"
        );

        // Padded, with a length prefix that tells the truth. Fixed arrays
        // throughout: this crate allocates nothing, and a test that needed a
        // `Vec` would be testing something the target cannot run.
        let payload = b"padded honestly";
        let mut plaintext = [0u8; PAD_BLOCK];
        plaintext[..LEN_PREFIX].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        plaintext[LEN_PREFIX..LEN_PREFIX + payload.len()].copy_from_slice(payload);
        let n = seal_verbatim(&mut client, FLAG_PADDED, &plaintext, &mut frame);
        let opened = server
            .open(&mut frame[..n])
            .expect("a truthful padded frame must open");
        assert_eq!(opened.len, payload.len());
        assert_eq!(&frame[HEADER_LEN..HEADER_LEN + opened.len], payload);
    }

    /// SPEC §5.3: "A receiver MUST reject a padded frame ... whose `length`
    /// field exceeds the available plaintext."
    #[test]
    fn a_length_prefix_that_exceeds_the_plaintext_is_refused() {
        for claimed in [
            PAD_BLOCK as u16,     // exactly the plaintext, leaving no room for the prefix
            PAD_BLOCK as u16 - 1, // one byte too many
            u16::MAX,             // as far past as the field can say
        ] {
            let (mut client, mut server) = connect();
            let mut plaintext = [0u8; PAD_BLOCK];
            plaintext[..LEN_PREFIX].copy_from_slice(&claimed.to_le_bytes());

            let mut frame = [0u8; 512];
            let n = seal_verbatim(&mut client, FLAG_PADDED, &plaintext, &mut frame);
            assert!(
                server.open(&mut frame[..n]).is_err(),
                "a length of {claimed} in a {PAD_BLOCK}-byte plaintext must be refused"
            );
        }
    }

    /// SPEC §5.3: "A receiver MUST reject a padded frame whose plaintext is
    /// shorter than 2 bytes."
    #[test]
    fn a_padded_frame_with_no_room_for_its_length_is_refused() {
        for short in [0usize, 1] {
            let (mut client, mut server) = connect();
            let mut frame = [0u8; 512];
            let zeros = [0u8; LEN_PREFIX];
            let n = seal_verbatim(&mut client, FLAG_PADDED, &zeros[..short], &mut frame);
            assert!(
                server.open(&mut frame[..n]).is_err(),
                "a padded plaintext of {short} bytes cannot hold a length prefix"
            );
        }
    }

    /// A flag claiming a prefix the plaintext is too small to contain.
    ///
    /// Each is a subtraction in `open` that would go negative. Removing the
    /// check panics the debug build on the subtraction itself; in release it
    /// wraps to an enormous length and panics a few lines later in
    /// `copy_within` instead. Either way an authenticated peer ends the process
    /// — and one loop serves every peer, so that is everybody's outage.
    #[test]
    fn a_prefix_flag_without_room_for_the_prefix_is_refused() {
        let cases: &[(u8, usize, &str)] = &[
            (FLAG_RELIABLE, MESSAGE_ID_LEN - 1, "an identifier"),
            (FLAG_RELIABLE, 0, "an identifier"),
            (
                FLAG_RELIABLE | FLAG_FRAGMENT,
                MESSAGE_ID_LEN,
                "a descriptor",
            ),
            (
                FLAG_RELIABLE | FLAG_FRAGMENT,
                MESSAGE_ID_LEN + FRAGMENT_LEN - 1,
                "a descriptor",
            ),
        ];

        for (flags, len, what) in cases {
            let (mut client, mut server) = connect();
            let mut frame = [0u8; 512];
            let zeros = [0u8; MESSAGE_ID_LEN + FRAGMENT_LEN];
            let n = seal_verbatim(&mut client, *flags, &zeros[..*len], &mut frame);
            assert!(
                server.open(&mut frame[..n]).is_err(),
                "flags {flags:#04x} with {len} bytes of plaintext has no room for {what}"
            );
        }
    }

    /// The prefixes are cumulative, and the padded length has to leave room for
    /// all of them.
    ///
    /// A length that is honest about the plaintext but still too small for what
    /// the other flags promise: the arithmetic runs out one prefix later than
    /// the checks above, which is a different branch.
    #[test]
    fn a_padded_length_too_small_for_the_other_prefixes_is_refused() {
        for inner in [
            0usize,
            1,
            MESSAGE_ID_LEN - 1,
            MESSAGE_ID_LEN + FRAGMENT_LEN - 1,
        ] {
            let (mut client, mut server) = connect();
            let mut plaintext = [0u8; PAD_BLOCK];
            plaintext[..LEN_PREFIX].copy_from_slice(&(inner as u16).to_le_bytes());

            let mut frame = [0u8; 512];
            let n = seal_verbatim(
                &mut client,
                FLAG_PADDED | FLAG_RELIABLE | FLAG_FRAGMENT,
                &plaintext,
                &mut frame,
            );
            assert!(
                server.open(&mut frame[..n]).is_err(),
                "an inner length of {inner} cannot hold an identifier and a descriptor"
            );
        }
    }

    /// A descriptor that decodes but could not be coherent.
    ///
    /// `open` decodes rather than trusts, so reassembly never sees an index
    /// past the end of the message it claims to belong to. Reached here through
    /// a hand-built plaintext, because `seal_fragment` will encode whatever it
    /// is given and the check is on the way back in.
    #[test]
    fn an_incoherent_descriptor_inside_a_valid_frame_is_refused() {
        for (index, count) in [(0u16, 0u16), (4, 4), (0, 4097)] {
            let (mut client, mut server) = connect();

            let mut plaintext = [0u8; MESSAGE_ID_LEN + FRAGMENT_LEN + 4];
            plaintext[..MESSAGE_ID_LEN].copy_from_slice(&7u32.to_le_bytes());
            let at = MESSAGE_ID_LEN;
            plaintext[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            plaintext[at + 4..at + 6].copy_from_slice(&index.to_le_bytes());
            plaintext[at + 6..at + 8].copy_from_slice(&count.to_le_bytes());

            let mut frame = [0u8; 512];
            let n = seal_verbatim(
                &mut client,
                FLAG_RELIABLE | FLAG_FRAGMENT,
                &plaintext,
                &mut frame,
            );
            assert!(
                server.open(&mut frame[..n]).is_err(),
                "index {index} of {count} must be refused on the way in"
            );
        }
    }
}
