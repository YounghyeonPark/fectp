# FECTP implementation decisions

This records where the implementation deviates from `project_description.md`,
and why. Each entry states the original position, the problem with it, and what
was done instead.

The governing constraints, agreed before implementation:

- **Goal**: fast encrypted transport. The caller sends bytes through an API and
  should experience something close to sending raw packets.
- **Reach**: one codebase from a 32-bit microcontroller to a server.
- **Language**: Rust, `no_std` core. Memory-safety risk in a pre-authentication
  network parser is the deciding factor, and it is worse on an MCU, which has
  no ASLR, no NX, no MMU, and no easy patch path.
- **Floor**: 32-bit MCU. 8/16-bit targets were considered and dropped; see D7.
- **Lossless only**: every codec reproduces its input byte for byte. Lossy
  coding is a non-goal, so where compression is bounded by the data's own
  entropy the bound is accepted rather than worked around. Enforced by
  `every_transform_reproduces_its_input_exactly` in
  `crates/fectp-core/tests/codec.rs`.

---

## D1 — BLAKE2b replaced by BLAKE2s

**Original**: `Noise_IK_25519_ChaChaPoly_BLAKE2b`.

**Problem**: BLAKE2b operates on 64-bit words and loses a large constant factor
on 32-bit microcontrollers. BLAKE2s is the variant designed for 32-bit words.

This is not a per-profile choice. Both peers must use the same hash for the
handshake transcript to agree, so a server on BLAKE2b could never talk to an
MCU on BLAKE2s. The suite has to be fixed protocol-wide.

**Decision**: the suite is `Noise_IK_25519_ChaChaPoly_BLAKE2s` everywhere.
Verified byte-compatible with the `snow` implementation in
`crates/fectp-core/tests/interop.rs`.

## D2 — Zstandard is a negotiated capability, not a mandatory stage

**Original**: compression is stage 1 of a fixed 5-stage pipeline, with a
1-byte header flag choosing the path per payload.

**Problem**: the flag says whether *this frame* is compressed. It does not say
whether the *receiver* can decompress. A Zstandard decoder does not fit on the
smallest supported targets, so a server that compresses toward an MCU produces
a frame the MCU can never decode. The original design has no way to prevent
this, which breaks the stated goal of one protocol across all environments.

**Decision**: peers exchange a capability block during the handshake
(`Capabilities` in `session.rs`). A sender consults
`Session::peer_capabilities()` before compressing.

The capability block travels **inside the encrypted handshake payload**, not in
the header. Putting negotiable parameters in a cleartext header would allow an
attacker to force a downgrade by rewriting bytes. Encrypted, the worst an
attacker can do by tampering is cause a decryption failure.

## D3 — Compression bypass is size-aware, not just type-aware

**Original**: bypass is chosen by payload type — text/JSON compressed,
JPEG/MP4/ZIP bypassed.

**Problem**: incomplete. The original document itself notes Zstandard struggles
below 64 KiB, yet the mapping would compress a 200-byte JSON message. At that
size there is too little context to find redundancy, and any saving is swamped
by the frame's own overhead. The API this protocol exposes carries mostly small
messages, so this is the common case, not an edge case.

**Decision**: four checks in order (`crates/fectp/src/compress.rs`):

1. Can the peer decompress at all? (D2)
2. Is the payload at least `MIN_COMPRESS_SIZE` (1024 bytes)?
3. Does it already look compressed? (magic-number check, as originally
   specified)
4. Did compression actually shrink it? If not, send the original.

Check 4 means a wrong guess costs CPU but never bytes.

## D4 — QUIC is an optional backend, not the base layer

**Original**: stage 3 is "integration with RFC 9000 (QUIC)".

**Problem**: two independent objections.

*Reach*: QUIC cannot run on the smallest supported targets. A full QUIC stack
needs on the order of 100 KB of flash and tens of KB of RAM per connection.
Making it the base layer excludes every constrained device.

*Latency*: QUIC already performs its own TLS 1.3 handshake and its own AEAD.
Layering Noise on top means two serial handshakes and two encryption passes.
The double AEAD costs little in absolute latency, but the extra handshake round
trip is exactly the cost this project exists to avoid.

**Decision**: the core is defined over a datagram `Transport` trait. Plain UDP
is the base backend, because it is the only one every profile shares. QUIC
becomes an optional backend behind the same trait for platforms that want its
congestion control and migration. This also let the transport-layer question
stay open without blocking the core.

## D5 — The frame header carries no negotiable state

**Original**: a 1-byte flag field selects processing behaviour.

**Decision**: the header carries routing and framing only — version, frame
type, session id, sequence number, and per-frame markers describing what the
sender already did (compressed, padded). Anything negotiable lives in the
encrypted handshake payload.

The entire header is the AEAD's associated data, so any modification is a
decryption failure. `every_header_byte_is_authenticated` in
`tests/session.rs` flips every bit of every header byte and asserts each one is
caught.

For handshake frames, message 1's header is used as the Noise prologue, which
binds it into the transcript on both sides.

## D6 — Length-masking padding is implemented but off by default

**Original**: "64-byte block alignment padding" applied unconditionally, framed
as mitigating CRIME and BREACH.

**Two corrections.**

*It cannot be unconditional.* Padding a 10-byte message to 64 bytes is a 6x
expansion. For a protocol whose purpose is low-latency small messages, forcing
that on every frame is the wrong default.

*It does not mitigate CRIME/BREACH.* Those attacks work by having the attacker
influence plaintext that is compressed **together with** a secret, then
observing how the compressed size changes across many probes. Rounding to 64
bytes coarsens the signal and raises the probe count; it does not remove the
signal. The real defence is not to compress attacker-influenced data in the
same context as secrets. FECTP compresses each message independently, with no
shared dictionary across messages, which is what actually limits the exposure —
that property, not the padding, is what should be relied on.

**Decision**: implemented as `Session::set_padding()`, off by default. When on,
the plaintext becomes `u16 length | payload | zeros`, rounded to a 64-byte
boundary. The receiver follows the per-frame flag, so the two directions are
independent and either side may change mid-session. Padding narrows length
leakage from 1 byte to 64 bytes; the documentation says exactly that and no
more.

## D7 — Minimum target is a 32-bit MCU

**Original**: no stated floor.

**Considered**: 8/16-bit (AVR, MSP430). Rejected on two grounds.

*Performance*: X25519 on an 8-bit AVR at 16 MHz takes roughly a second per
scalar multiplication. The IK initiator performs four DH operations, so the
handshake would take several seconds. A device with 2 KB of SRAM also cannot
hold a full-MTU frame buffer. The protocol's defining goal is not achievable
there.

*Toolchain*: Rust's AVR support is nightly-only with known LLVM code-generation
bugs, and MSP430 is tier 3. Supporting those targets means C, which means
giving up memory safety in the pre-authentication parser — on precisely the
class of device where a memory-safety bug is least contained.

**Decision**: 32-bit MCU, at least ~32 KiB RAM. Verified by building
`fectp-core` for `thumbv7em-none-eabihf`.

## D8 — Structural mitigations for parser risk

Beyond choosing Rust:

- `#![forbid(unsafe_code)]` in the core.
- The header is **fixed-size with no variable-length fields**, so parsing an
  attacker-controlled frame involves no length arithmetic before
  authentication.
- Undefined flag bits and unknown versions are rejected rather than ignored.
- The core performs **no heap allocation** and owns no buffers; every operation
  writes into a caller-provided slice.
- Error variants carry no payload, so a rejection reason cannot leak to an
  attacker.
- `curve25519-dalek` uses `fiat-crypto`, whose field arithmetic is formally
  verified.

## D9 — Replay window, because datagrams reorder

Not addressed in the original document, but forced by D4: a datagram transport
drops, duplicates, and reorders, so an implicit monotonic nonce counter is not
usable.

**Decision**: the sequence number travels in the (authenticated) header and
serves as the AEAD nonce. A 64-entry sliding bitmap tracks which sequence
numbers have been accepted. The window is checked before decryption as a cheap
filter but **only updated after the frame authenticates**, so a forged sequence
number cannot advance it and lock out legitimate traffic.

## D10 — Forged frames are dropped, not surfaced as errors

Anyone can send bytes to a UDP port. `Connection::recv` silently discards
frames that fail to authenticate, replay a sequence number, or belong to
another session, and keeps waiting. Surfacing them as application errors would
hand an off-path attacker a denial of service.

## D11 — Typed payload codecs

**Original**: one generic compressor for everything, selected by payload type
only to decide *whether* to compress.

**Problem**: a general-purpose compressor sees only bytes. Multi-channel `i16`
sensor data is the clearest case — in an interleaved buffer, consecutive bytes
come from different channels, which have no reason to resemble each other, so
byte-oriented matching finds almost nothing. Measured on a 4-channel, 512-sample
block of slowly varying `i16`:

| | wire bytes | ratio |
|---|---|---|
| Zstandard on the raw bytes | 4096 | **1.00x** — no saving at all |
| Declared as `i16 x4`, transform then Zstandard | 2055 | **1.99x** |
| Same block delta-coded as if it were one channel | 4092 | 1.00x |

The third row is the point: the win comes from knowing the *channel layout*,
not from delta coding alone.

**Decision**: a codec *registry* rather than a fixed set of codecs. The caller
declares a payload's shape on every send (`Connection::send`) and that selects
a transform.
Adding a new data type later means writing one transform and registering it —
see [`ADDING-A-CODEC.md`](ADDING-A-CODEC.md). Shapes implemented today: Shapes implemented:
interleaved `i16`/`i32` (de-interleave, delta, zigzag, varint) and fixed-size
elements (byte transposition, which is what works for `f32`/`f64` arrays and
fixed-layout records).

Three properties make this safe to expose on a simple API:

- **A wrong declaration costs compression, never correctness.** The payload
  still round-trips.
- **Transforms are negotiated.** `Capabilities.codecs` advertises what a peer
  can reverse; a transform the receiver does not have is never used.
- **Coding is skipped whenever it does not pay.** The codec header counts
  against the saving, and the original bytes are sent if the coded form is not
  smaller.

### Transform and entropy stage are separate

A codec is a transform (pure integer rearrangement) optionally followed by
Zstandard. The transforms need no allocator and no tables, so they live in the
`no_std` core, and **a peer with no room for a Zstandard decoder still gets real
compression** — measured at 1.99x on the block above with no entropy stage at
all. On a full profile the two compose.

### Why there is no cross-message prediction

The obvious extension — first frame plus residuals, as a video codec does — was
considered and deliberately not built. Every codec here works within a single
message.

For actual video the answer is to use a real codec (H.264/AV1) and let FECTP
bypass the result. Most of a real codec's advantage comes from being lossy,
which this protocol is not, so trying to compete inside FECTP is the wrong
trade twice over — naive frame differencing also has no motion compensation,
and sensor noise fills the residual.

That leaves one case where lossless temporal differencing genuinely works:
fixed-camera scientific imaging with a static background, where only a small
fraction of pixels change between frames and the residual really is sparse.
Since lossy coding is off the table, this is *the* case worth revisiting, not
one exception among several.

But cross-message state carries two costs that have to be paid first:

1. **Loss amplification.** One dropped datagram corrupts every message after
   it, on a transport that drops datagrams by design. This needs periodic
   keyframes and reliable delivery of reference messages — which means the
   reliability layer has to exist first.
2. **Compression side channel.** D6 notes that compressing each message
   independently is what actually limits CRIME/BREACH exposure. Sharing a
   compression context across messages removes that defence: attacker-influenced
   data compressed alongside a secret is precisely the CRIME condition. A
   predictive codec would need strict context separation per logical stream.

### Known limitation of the current transform

Varint granularity makes the win a step function. A delta that fits in 7 bits
costs one byte; anything larger costs two, which for `i16` input is no saving
at all. Measured across signal speeds:

| sample-to-sample change | ratio |
|---|---|
| slow | 2.00x |
| medium | 1.44x |
| fast | 1.03x |

Bit-packing — coding a block of deltas at the minimum width they all fit in,
as dedicated time-series codecs do — would turn that step into a curve. It is
the obvious next improvement, not a limit of the approach.

And there is a floor nothing can cross: noise. A 16-bit sample with three bits
of sensor noise carries at least thirteen bits of entropy, and lossless coding
cannot go below it. Crossing it would mean discarding low bits, which is ruled
out — see the lossless-only constraint above. Bit-packing is therefore the
main remaining lossless lever, which is what raises its priority.

## D12 — Reliability is per message, and unordered

**Original**: not addressed. The five-stage pipeline assumes delivery happens.

**Decision**: `Connection::send_reliable` retransmits until acknowledged;
`send` stays fire and forget. Reliability is chosen per message, and both kinds
share one session.

Three points where the obvious design would have been wrong:

**Delivery is unordered.** Guaranteeing order means holding an arrived message
back until its predecessors turn up — head-of-line blocking, the cost this
protocol exists to avoid. An application needing order can sequence its own
payloads; one that does not should not pay for it. Acknowledgements are
therefore selective rather than cumulative, so one gap does not stall
everything behind it.

**A retransmission cannot reuse the frame sequence number**, because that is
the AEAD nonce. So a resent message goes out under a fresh sequence number,
which means the receiver cannot recognise it from the header — the replay
window sees a perfectly good new frame. Reliable messages therefore carry a
`message_id` inside the encrypted plaintext, and the receiver deduplicates on
that. A receiver must acknowledge duplicates too: the sender is resending
precisely because it has not heard back.

**The core reads no clock.** Every entry point in `reliability.rs` takes
`now_ms` from the caller. That keeps the module usable on a microcontroller
with no clock abstraction, and it makes the retransmission tests deterministic
and instant — a test that slept could not probe the exact millisecond a
deadline falls on.

Timeouts follow RFC 6298 with Karn's algorithm (no round-trip sample from a
retransmitted message, whose acknowledgement is ambiguous). The initial timeout
is 200 ms rather than TCP's one second: a second of silence after a dropped
datagram would undo the point of the protocol. The window is capped at 32
outstanding messages, which bounds memory without an allocator and doubles as
crude flow control.

## D13 — Resumption uses a second Noise pattern

**Original**: not addressed.

**Problem**: the `IK` handshake performs four Diffie-Hellman operations per
peer. On a 32-bit microcontroller that is on the order of a hundred
milliseconds, and a device that reboots pays it again every time. It is the
single largest latency cost the protocol has on constrained hardware — larger
than everything the original document's compression discussion addresses, by
orders of magnitude.

**Considered**: caching the static-static (`ss`) Diffie-Hellman, which is
constant for a given peer pair. That is safe and needs no protocol change, but
saves only one operation of four.

**Decision**: a second handshake, `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`,
authenticated by a ticket the previous session established. It performs **one**
Diffie-Hellman instead of four.

Three properties made this the right trade:

**Forward secrecy is retained.** Both peers still contribute fresh ephemerals,
and `ee` mixes them. An attacker who later steals a stored ticket cannot
decrypt a recorded resumed session without an ephemeral private key, and those
are discarded. This is why `NNpsk0` was chosen over a pattern with no
Diffie-Hellman at all, which would have been faster still and much weaker.

**Identity stays bound**, transitively: the ticket comes from an authenticated
`IK` handshake, the same way TLS 1.3 resumption works. The resumed session
still reports the peer's public key even though it performed no static-key
agreement.

**Tickets are single use.** Each handshake, full or resumed, issues the next
ticket, and a responder removes one when redeemed. Without that, a captured
resumption request could be replayed. The cost is that a lost response strands
the client, which then falls back to a full handshake — one wasted round trip,
not a failure.

The ticket identifier is derived from the key (`BLAKE2s("fectp/1 ticket-id" ||
key)[0..8]`) rather than assigned, so the two cannot drift apart and the
responder needs no separate index. It travels in the clear because a responder
must know which key to try before decrypting anything; being a one-way function
of the key, it discloses nothing, and the prologue binds it into the transcript.

The resumption key itself is domain-separated from the transport keys —
`HKDF(ck, "fectp/1 resumption", 2)` against `Split`'s empty input — so
recovering one tells an attacker nothing about the other.

**The subtle part**: in a pre-shared-key pattern the Noise specification
requires that ephemeral public keys be mixed into the chaining key as well as
the transcript. Omitting that `MixKey` yields an implementation that is
self-consistent and interoperates with nothing. The cross-implementation tests
against `snow` cover the resumption pattern in both roles for exactly this
reason.

## D14 — Many peers share one socket, through an event loop

**Original**: not addressed.

**Problem**: the obvious design gives each accepted peer its own `Connection`
holding a clone of the listening socket, filtering out datagrams from other
addresses. That works for exactly one peer. With two, each connection reads
datagrams meant for the other and discards them — traffic vanishes silently,
which is the worst way for it to fail.

**Considered**: a thread and socket per peer. Rejected — a stack and a kernel
object per peer is a strange price for a protocol whose whole argument is
efficiency, and it would need locking around the shared ticket store anyway.

**Decision**: `Endpoint` owns the socket and routes. The frame header already
carries `session_id` for precisely this. `poll` returns an `Event`; one thread,
no locks, no per-peer socket.

**Sessions are keyed on `(address, session_id)`, not the identifier alone.**
The initiator chooses that identifier, and two initiators can choose the same
one — with 32 bits and random selection, a collision is not a remote
possibility at scale. The pair cannot collide. The cost is that a peer changing
address loses its session, so address migration is not supported; a moved peer
resumes instead, which is cheap.

`PeerId` handles are never reused. A handle for a departed peer stops
resolving rather than silently addressing whoever took its place.

> **Amended by [D47](#d47--a-session-follows-its-peer-but-only-after-being-shown).**
> The collision argument holds and the pair is still the primary key. What was
> wrong was the sentence that followed from it — that a peer changing address
> must lose its session. The identifier is now also indexed alone and consulted
> only when an address is unknown, where the AEAD tag settles any collision.

`Listener`, the single-peer type this replaced, was subsequently removed: it
duplicated `Endpoint`, worked in only one mode, and carried a trap — while
servicing a connection it was not in `accept()`, so a second connection, a
reconnect included, was silently dropped. An API that needs a warning label is
usually one that should not exist.

### One implementation, two front ends

`Connection` and a `Endpoint` peer run identical sealing, coding, and
reliability logic. Having written it twice, the duplication was removed into
`pipeline::Peer`, which both use. Two copies of security-relevant code drift,
and reliability code drifts silently: a divergence would show up as a rare
retransmission bug, not a compile error.

`Peer` holds no transport. It writes acknowledgements into a caller-supplied
buffer and reports how many bytes to send, so the same code serves an owned
UDP socket and a shared routed one. Like the core reliability layer, it takes
`now_ms` as a parameter rather than reading a clock.

## D15 — Three security modes, chosen and never negotiated

**Original**: one mode, public-key only.

**Problem**: public-key mode requires distributing the responder's key out of
band before anything works. For an instrument wired to its host, or a lab
network, that is a deployment procedure invented to solve a threat that is not
present. The friction was real.

**The reframing that mattered**: the cost is *key distribution*, not
encryption. Encrypting a 1200-byte frame takes about a microsecond, against
~100 ms for one IK handshake on a microcontroller and an unbounded amount of
human effort to get a key to a field site. Turning encryption off would save
the microsecond and leave the actual problem untouched.

> **Superseded in part by [D46](#d46--the-mode-that-was-not-encrypted-is-gone).**
> Plaintext mode was removed. Everything below about the two encrypted modes
> and about modes not being negotiable still holds; the third row does not.

**Decision**: three modes, differing in what must be shared beforehand.

| | pre-shared | encrypted | handshake |
|---|---|---|---|
| Public key | responder's public key | yes | `IK`, 4 DH |
| Pre-shared key | one secret | yes | `NNpsk0`, 1 DH |
| Plaintext | nothing | no | capability exchange |

**Pre-shared-key mode carries the weight.** It removes public-key distribution
entirely — both sides configure one secret — while keeping encryption and
forward secrecy, and it cost no new cryptography: it is `NNpsk0`, already built
and already validated against `snow` for resumption. Only the provenance of the
key differs, and one rule follows from that: a configured key is long-lived and
must not be consumed on redemption, where an earned resumption ticket must be.

**Plaintext mode is deliberately narrow.** Two defensible uses: a physically
trusted link, and development, where a readable capture beats confidentiality.
It is documented as *not* the answer to awkward key distribution, because
reaching for it on those grounds gives up authentication to solve a problem
pre-shared keys solve without.

### The property that makes this safe

**Modes are chosen at construction and never appear on the wire as a choice.**
The encrypted and plaintext framings use disjoint frame types, so a peer in one
mode receiving the other's opening frame sees a type it does not accept. There
is no mode field to rewrite and no negotiation to influence — an attacker
cannot talk two encrypted peers down to plaintext, because neither ever
considers it.

A server likewise runs one mode. One that accepted several would let the
client, or anyone impersonating it, pick the weakest on offer.

`tests/modes.rs` asserts the crossings fail: a public-key client against a
pre-shared-key server, and a wrong secret. It also checks that codecs and
reliable delivery behave identically in both, which is the point of sharing one
implementation beneath them.

*As written, this paragraph named four crossings and a `Link` abstraction. Two
of the crossings and the abstraction went with the plaintext mode
([D46](#d46--the-mode-that-was-not-encrypted-is-gone)); the banner above scoped
its supersession to the table and left this standing, which is how a paragraph
survives the thing it describes.*

## D16 — One socket, both directions

**Original**: the document calls FECTP a peer-to-peer protocol; the
implementation had grown a `Server` that only accepted, and a `Connection` that
only dialled.

**Problem**: a node that wanted both had to hold two sockets — a bound one for
inbound, an ephemeral one per outbound connection. On a LAN that is merely
untidy. Behind a NAT it does not work: **a NAT maps a local port**, so a node
dialling out from one port cannot be reached on the mapping that traffic
created if it listens on another. One socket is the precondition for hole
punching, and therefore for internet peer-to-peer at all.

**Decision**: `Server` became `Endpoint`, and gained `connect`. It binds one
socket and uses it for both directions.

The naming mattered more than it looks. "Server" suggested a property of the
node; the asymmetry is only ever a property of a *connection* — who spoke
first. After `Split` the two sides hold mirror-image cipher states and every
operation is available to both, which `tests/peer_to_peer.rs` asserts by having
the responder send reliably and typed to the initiator.

### `connect` does not block

It sends the opening frame and returns a `PeerId`; the handshake completes when
the reply arrives, as `Event::Connected { initiated: true }`. A blocking dial
would stall an event loop that is also serving other peers, which is precisely
the situation an endpoint is in.

The consequence is that a handshake needs its own retransmission — a lost
opening frame would otherwise strand the attempt silently. Four attempts with
linear backoff, then `Event::ConnectFailed`. Silence is reported rather than
waited on.

### What a forged reply can do

A reply is matched on (source address, session id) and then fed to the pending
handshake, which consumes it. If it fails to authenticate the attempt ends with
`ConnectFailed` rather than being retried, because the handshake state is gone
either way.

Reaching that deliberately means guessing a random 32-bit session identifier
*and* spoofing the peer's source address, and the cost of success is one failed
connection the caller can retry. That is an acceptable trade against holding
half-open handshake state for anyone who sends a plausible-looking datagram.

### Still missing for internet peer-to-peer

One socket is necessary but not sufficient. Peer discovery, STUN-style address
reflection, and the hole-punching handshake itself are all absent; what exists
is the property they depend on.

*Since [D86](#d86--rendezvous-and-relay-both-sides-must-ask)*: address
reflection and hole punching exist, through a rendezvous, with a relay for the
NATs that cannot be punched through. *Since
[D88](#d88--peers-find-each-other-by-a-secret-the-rendezvous-never-sees)*: so does
learning which key to ask for, among peers that share a secret.

---

## Known gaps

These are unimplemented, not overlooked.

| Gap | Consequence | Notes |
|---|---|---|
| **Ordering** | Reliable delivery is unordered by design (D12). | Not a gap so much as a decision; an application needing order sequences its own payloads. Measured against a same-delay control, reordering costs nothing (BENCHMARKS.md §10). |
| **Resumption after a long sleep** | A ticket expires after an hour by default, so a device that sleeps longer pays for a full handshake. | Deliberate ([D43](#d43--a-ticket-stops-being-worth-stealing)); `set_ticket_lifetime` raises it where the trade is worth making. |
| **Pre-shared-key mode misuse** | A group secret cannot tell two holders apart, and nothing stops an operator using one across administrative domains where per-peer identity is what they actually need. | The API and documentation steer towards public-key mode; a protocol cannot enforce judgement. The unencrypted mode that used to sit in this row was removed outright ([D46](#d46--the-mode-that-was-not-encrypted-is-gone)) — that footgun was removable, this one is a genuine trade. |
| **A peer timeout needs keep-alives to mean anything** | `set_peer_timeout` releases a peer nothing authenticated has been heard from ([D51](#d51--giving-up-on-a-peer-and-the-bug-that-found)). On its own it is an idle timeout and will drop a peer that is alive and quiet; it is evidence of death only when keep-alives were being sent for it to ignore. | Both are off by default, and the pairing is documented rather than enforced — an idle timeout without keep-alives is occasionally exactly what a caller wants, and a transport that refused to configure it would be guessing. |
| **A relay of version 0.3.1 does not follow a move** | A relay port follows a client its NAT has moved ([D87](#d87--a-relay-follows-its-party-because-the-token-stays-off-the-wire)), but not one that bound the 0.3.1 way, with its token in the clear: on such a port the token is anybody's, and moving would hand the session to them. | A client falls back to that bind only for a port that answers nothing else, which is a rendezvous of that version. |
| **Address migration for a `Connection`** | An `Endpoint` follows a peer that changes address ([D47](#d47--a-session-follows-its-peer-but-only-after-being-shown)); a `Connection` does not follow a *server* that changes address. | Its socket is connected to one address, so a frame from anywhere else never reaches it. The case that occurs in practice is the other one — a client behind a NAT, or moving between networks — and that is the one that is handled. |
| **A reply that depends on the request** | `set_handshake_reply` carries the same bytes to every peer ([D44](#d44--the-responders-half-of-0-rtt)). | The response is written inside `poll`, before the application is told anything, so a payload chosen per peer would need a callback the event loop does not have. |
| **On Windows, fragmentation is invisible to the frame-size search** | Sessions search for a frame size up to a raised ceiling ([D85](#d85--path-mtu-discovery-without-the-dont-fragment-bit)). On Linux, Android and Apple platforms the don't-fragment bit is set ([D89](#d89--the-dont-fragment-bit-where-a-safe-crate-can-set-it)); on Windows no crate sets it without `unsafe` this crate would have to write, so a probe split on the way still comes back answered. | The default ceiling stays at 1200 on every platform, where the question does not arise. |
| **Tail latency under load** | One socket and one loop serve every peer, so a request arriving behind a burst waits for it. A consequence of [D14](#d14--many-peers-share-one-socket-through-an-event-loop), not a defect in it. | What a datagram costs no longer grows with the number of peers ([D62](#d62--the-loop-was-charging-every-datagram-for-the-whole-peer-table)), so what is left is the queueing itself. Measured since, once BENCHMARKS.md §11's table was given a same-run control and its conditions interleaved: two dozen busy neighbours cost the median about half again (1.47x) and the tail about sevenfold (280 us against 43 idle), on a run whose control landed at 1.00x. The earlier reading here — no control, a conclusion that did not reproduce — was not evidence either way, and is what prompted the rework. |
| **Counter exhaustion ends a session** | A session ends after 2^64 frames. Keys are replaced along the way ([D50](#d50--one-key-does-not-last-a-whole-session)), but the counter is never reset — it is the nonce. | Not reachable in practice: at a million frames a second it is half a million years. The error path exists (`Error::NonceExhausted`) because a bound with no code behind it is a comment. |
| **QUIC backend** | Only UDP exists. | The `Transport` trait is the seam, and QUIC fits it: it carries datagrams and preserves their boundaries. TCP does not fit it — see [D40](#d40--tcp-is-not-a-backend-it-is-a-different-protocol). |
| **Bit-packed deltas** | Delta coding only pays when deltas fit in 7 bits (see D11). | Measured, and it is not the improvement it looks like: with Zstandard it makes two of three datasets *larger* on the wire ([D45](#d45--bit-packed-deltas-were-measured-and-not-built)). Without Zstandard it is worth a third, which is the case left open. |
| **Cross-message prediction** | No temporal/residual codec. | Needs the reliability layer plus keyframes first; see D11. |
| **A stranger's handshake from a new address** | A replayed opening frame from a different source address is a different pair, so it is a new handshake and costs four X25519 operations ([D33](#d33--a-repeated-opening-frame-is-answered-from-what-was-kept)). | Bounded only by the rate limit of [D32](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work). Telling it apart needs a cookie exchange, which costs the round trip that carrying data in the first packet exists to save. |
| **Post-quantum authentication** | Version 2 keeps a recorded session closed to a quantum computer ([D90](#d90--version-2-mixes-ml-kem-768-into-the-handshake)), but identities are still X25519: an adversary with one *at handshake time* can impersonate a peer whose static key it has solved, and 0-RTT data in a full handshake has no ML-KEM protection. | Post-quantum identities mean 1,184-byte static keys and a different key-distribution story, as they would for TLS, SSH and Signal, which have not done it either. And version 2 does not fit the 32 KiB-RAM microcontroller: ML-KEM needs 32–63 KB of stack. |

## D17 — The compression level was raised after measuring it

**Original**: the document recommends Zstandard at `--fast=4` (level −4), on the
reasoning that a latency-sensitive transport cannot afford a slow compressor.
The implementation took that as `compress::LEVEL`.

**Problem**: measured, level −4 does not compress structured binary data at
all. On the four binary datasets in `BENCHMARKS.md` §7 it produces *more* bytes
than it is given — 8202 from 8192 — so the payload goes out raw. Level 1 gets
1.67x on the same input.

The reasoning that picked −4 counts only half the clock. A send costs encode
time **plus** bytes over the link, so a level costing `dt` more and saving `db`
bytes is the faster choice on any link slower than `db / dt`. For this data
that threshold is 437 Mbps to 2.6 Gbps — above every real network it will run
on. Declaring a payload type does not rescue the low level either: sensor data
goes from 2.00x to 3.46x and an `f32` table from 5.43x to 8.21x.

**Decision**: `LEVEL` is 1. Nothing on the wire depends on it — SPEC §7 already
required a receiver to accept any level, so this is a sender-side default that
any implementation may set differently.

The one case the old level suited is a link fast enough that bytes are cheaper
than cycles. That is not the case this protocol is for, and a sender that finds
itself in it can change the constant without coordinating with anyone.

## D18 — Compression stops being attempted when it stops working

**Problem**: coding cost a few microseconds per send whether or not it
achieved anything, and the send path paid it on every message. For a stream
that never compresses — encrypted blobs, random telemetry, anything already
packed — that is a pure loss repeated forever, and it is 21% of a plaintext
send.

**Decision**: the send path counts consecutive attempts that did not shrink the
payload. After four it stops attempting, and retries once every 32 sends.
Plaintext sends fell from 9.41 µs to 7.45 µs, encrypted from 10.83 µs to
9.21 µs. Compressible streams are untouched: the counter never advances.

Two properties keep this from being a trap. It is invisible on the wire, since
an uncompressed frame is a valid frame and a flag says which one arrived. And a
payload too large to send raw is *always* coded regardless of the counter,
because for those, coding is the only thing that makes the send legal at all —
an optimisation must never be the reason a correct call fails.

Retrying periodically rather than giving up matters for the same reason the
codec registry exists: what a connection carries can change. A channel of
opaque bytes that starts carrying text should start compressing again, and 32
sends bounds how long it takes to notice.

## D19 — Messages larger than a frame are cut at the protocol layer

**Problem**: a payload above `max_payload` could not be sent at all. That is a
hard ceiling of about 1170 bytes on a general-purpose transport, and it has
nothing to do with the protocol's purpose — it is the path MTU showing through.

The reason FECTP never emits an oversized datagram is sound: IP fragments it,
and an IP-fragmented datagram is lost entire if any one of its pieces goes
missing, so the loss probability multiplies by the number of pieces.

**Decision**: cut the message at the protocol layer instead, where each piece
is a frame in its own right. A fragment descriptor — logical message, index,
count — rides inside the encrypted plaintext, gated by `FLAG_FRAGMENT`, so an
unfragmented message pays nothing for the feature.

Three consequences worth stating rather than discovering:

**Fragments are always reliable.** A message missing one fragment is entirely
undeliverable, so fragments that could vanish without recovery would make the
whole thing pointless. This is the first place the coding layer depends on the
reliability layer.

**The in-flight bound doubles as the send window.** A split message waits when
the window is full rather than queueing the lot. That is what keeps a
burst from outrunning the receiver's socket buffer — a 6 MB message emitted at
line rate would overflow a default 64 KB buffer many times over and lose most
of itself. It also caps throughput at one window per round trip, which is the
honest limit of doing this without congestion control.

**Coding is per fragment, not per message.** Each frame stays self-describing,
which a receiver can act on without waiting for the rest, at the cost of the
compressor seeing one fragment of context instead of the whole message.

**Neither side waits.** Both types queue what will not fit and feed it out —
`Connection` from `recv`, `flush` and later sends, `Endpoint` from `poll`. On an
endpoint the outcome arrives as `Event::Sent { delivered }`, since there is
nothing there to block on; on a connection `flush` reports it. The queue is
bounded per peer either way, because each entry holds its payload until
acknowledged.

See D25 for why this ended up as one method rather than two.

## D20 — A sender may not outrun the acknowledgement window

**Problem**: found by injecting packet loss into the benchmark. A 256 KiB
fragmented message did not merely slow down at 1% loss — it failed, every time.
Dropping exactly one fragment of a 199-fragment message showed why: dropping
fragment 6, 20, 60 or 100 lost the message; dropping 140, 180 or 195 recovered
it in about 215 ms. The boundary sits where the remaining stream is 64 long.

An acknowledgement names a highest identifier plus a bitmap of the 64 below it
(D12). Once the sender has issued more than that many identifiers past a stuck
message, no acknowledgement can name it, and its retransmissions arrive outside
the receiver's replay window and are discarded as stale. It is lost however many
retries remain.

**The trap** is that bounding how many messages are unacknowledged *at once*
looks like it prevents this, and does not. The stuck message holds one of 32
slots while the other 31 keep cycling, so the identifier space runs hundreds
past it. `MAX_IN_FLIGHT` is a memory bound; it is not a window.

**Decision**: `register` refuses an identifier more than `ACK_WINDOW` ahead of
the oldest unacknowledged one, so the sender stalls until that message is
resolved one way or the other. `SPEC.md` §5.5 states it as a sender MUST rather
than as quality of implementation, because a receiver conforming to the
deduplication rules will silently fail to deliver what a violating sender
sends — the failure is invisible on the receiving side.

This was never specific to fragmentation. Any reliable stream that keeps sending
while one message is stuck would lose it; `send_large` merely reaches the
condition easily, because it feeds the window rather than waiting on it.

## D21 — The first retransmission uses the measured timeout

**Problem**: with D20 fixed, a single loss still cost about 200 ms where the
measured round trip justified 20 ms.

A message's first timeout was `max(INITIAL_RTO_MS, current)`. But `current`
already answers `INITIAL_RTO_MS` while no round trip has been measured, so the
maximum did nothing except pin the first timeout at 200 ms for the life of the
session — making `MIN_RTO_MS` unreachable exactly where it decides how fast a
loss is noticed. Retransmissions after the first used the measured value, so the
backoff was not even monotonic: 200 ms, then 40 ms.

**Decision**: use `current` alone. Measured over the loss benchmark, 100
messages at 1% loss went from 463 ms to 279 ms, and a 256 KiB fragmented message
at 1% loss from 419 ms to 62 ms.

The conservatism this removes is real but misplaced. Guarding against spurious
retransmission is what the round-trip estimate is *for*; refusing to use it
below 200 ms discards the measurement rather than acting on it.

## D22 — Both directions on one shared reference

**Problem**: `Connection::send` and `recv` both took `&mut self`, so a program
could not have one thread reading while another wrote. That was an API limit
rather than a protocol one: after the Noise split the two directions hold
separate cipher states, and one UDP socket may be sent on and received on at
once.

Three shapes were tried before the right one, and the two that were discarded
are worth recording because each looked reasonable.

**`split()` into two halves** fails on acknowledgements. An acknowledgement is
an encrypted frame in the send direction, so the receiving half has to send;
and retransmission has to happen whether or not the application is asking for
anything. Split the connection and both stay on the receiving half, so the
halves are not peers — the sender's reliability silently depends on someone
draining the receiver, and nothing in the types says so.

**`into_duplex()` onto a background thread** removes that contract but adds a
concept. The caller has to know the conversion exists, decide when to use it,
and learn two more types; and every connection that wants both directions pays
a thread and an allocation per received message. It was built, measured, and
removed.

**Decision**: the methods take `&self`. A shared `&Connection` is then all
either thread needs — scoped threads work directly, and an `Arc` is available
to anyone who wants `'static` ones without the API insisting on it. There is no
second type, no conversion, and nothing to remember.

Internally the receive path holds its own lock — a second handle on the same
socket, plus its buffers — so a blocking read never holds the lock a send
takes. The shared state is the reliability layer, held for microseconds.
Measured idle, the lock costs less than the send-path benchmark can resolve.

What this does **not** change is where retransmission is driven: still inside
`recv`, `flush` and the send calls, as before. A program that sends reliably
and then calls none of them will not retransmit. That is the same contract
`Connection` has always had, and `flush` is the answer to it — but it is the
one thing the discarded thread-based version did better, and the trade was
made deliberately for an API with fewer parts.

## D23 — The microcontroller premise, measured

**Problem**: the project was scoped around running on a 32-bit microcontroller,
and that premise had never been checked. What `DECISIONS.md` carried was a
pre-link upper bound — the core's own code at about 21 KiB, plus roughly 95 KiB
of crypto dependencies *before* dead-code elimination. Read together that is
about 116 KiB, which is enough to rule the protocol out on a lot of parts. It
is also not a number anyone can plan with, because most of `curve25519-dalek`
is never reached and the linker discards it.

**Measured**: `crates/footprint` links a real image for `thumbv7em-none-eabihf`
with fat LTO, `opt-level = "z"` and `--gc-sections`, driving a full public-key
handshake in both roles, a sealed and opened data frame, and the codec path so
nothing that matters is discarded.

| | flash |
|---|---|
| full protocol | 23,888 bytes |
| the same image with the protocol removed | 36 bytes |
| **FECTP** | **23,852 bytes (23.3 KiB)** |

The estimate was five times too pessimistic. RAM is smaller still: 358 bytes of
session state, or 1,414 with the reliable-delivery queue, plus whatever buffers
the caller supplies — about 3.7 KiB for a full-duplex reliable session at the
default frame size (`cargo run -p fectp-core --example sizes`).

Both figures grew by 64 bytes when keys started being replaced
([D50](#d50--one-key-does-not-last-a-whole-session)): a receiver keeps the
previous generation's key, and each direction remembers which generation it is
on.

**Decision**: the premise holds, and the estimate is replaced by the
measurement. On a Cortex-M4 with 256 KiB of flash and 64 KiB of RAM — a small
part by current standards — this is 9% of the flash and 6% of the RAM.

The footprint crate sits outside the workspace deliberately: it only links for
a bare-metal target, and its profile differs from the workspace's because the
numbers mean nothing without LTO, size optimisation and section garbage
collection all on. A conformance test pins the structure sizes, so a change
that quietly doubles what a constrained peer must hold fails a test rather than
someone's board.

## D24 — The send window answers to the path, not just to memory

**Problem**: `MAX_IN_FLIGHT` bounded how many messages could be outstanding, and
it was described as "crude flow control". Measured, it was not flow control at
all. Against a 1 Mbit/s link with an 8 KiB queue, **46.5% of everything the
sender offered was dropped by the full queue** and then recovered by a
retransmission timer (BENCHMARKS.md §10). The sender had no way to learn that
the path could not take what it was giving it.

The gap is easy to mistake for a small one, because the bound *looks* like a
window. It is not: it bounds memory, which is a property of this host, and says
nothing about the path.

**Decision**: a congestion window sits in front of the slot count, and
`register` refuses when it is full. It opens at 4 messages, doubles per round
trip while below a threshold, then grows by one message per round trip; a
retransmission timer firing halves the threshold and collapses the window to 2.

Two details are forced by what this protocol already is.

**The loss signal is the timer alone.** There is no duplicate-acknowledgement
path, because an acknowledgement here reports the whole receive window rather
than repeating the last in-order identifier — the same property that makes
losing an acknowledgement nearly free (BENCHMARKS.md §11). So the only signal
available is the severe one, and the response is the severe one to match.

**The window is fixed-point, not floating.** Congestion avoidance grows by a
fraction of a message per acknowledgement, and the core targets
microcontrollers that may have no FPU. One counter is not worth a soft-float
dependency.

Measured, the 1 Mbit/s row falls from 46.5% to 2.4-4.7% across runs, and the
sender offers 257 datagrams where it used to offer 469.

**What it costs**: a loss-free path is about 12% slower on a large transfer,
because the window ramps from 4 rather than starting at 32. And
`send_reliable` now fails with `WindowFull` sooner and less predictably — after
four messages on a new connection rather than thirty-two. That is not a
regression to hide: a sender that must sometimes wait is what congestion
control *is*, and `flush` is how it waits.

This is one algorithm, not the right one for every path. It is loss-based, so
it fills a bottleneck queue before it backs off — which adds the queueing delay
this protocol otherwise works to avoid. A delay-based controller would suit the
latency argument better and is the obvious next thing to try; it is also much
harder to validate without real paths, and this one is measurably better than
nothing.

## D25 — One reliable send, whatever the size

**Problem**: `send_reliable` refused anything above one frame and `send_large`
existed beside it, so the caller had to choose. Choosing meant comparing their
payload against `max_reliable_payload()` — a number that **depends on what the
peer advertised at handshake** and therefore differs per connection. A
microcontroller peer advertises less than a desktop one.

Asking an application to branch on a number it cannot know in advance is the
wrong shape, and it is exactly the kind of thing this protocol set out not to
make people think about.

**Decision**: `send_reliable` takes any size and splits when it has to.
`send_large` is gone.

Two consequences worth stating.

**`send_reliable` returns `()` rather than a `MessageId`.** A split message is
many reliable messages, so there is no single identifier to hand back. Nothing
was lost: no API ever accepted a `MessageId`, so it was a value nobody could
act on. `flush` is how delivery is observed, as it always was.

**`send` still refuses anything larger than a frame.** Splitting a payload that
cannot be retransmitted fails whenever any one piece goes missing — for 200
fragments at 1% loss, nine times out of ten. Unreliable fragmentation is a trap
rather than a feature, so the unreliable call keeps the limit and the reliable
one does not. That also answers the question the old API left open: for a large
payload there is only one call that accepts it.

The queue that feeds fragments out moved from `Endpoint` into `Peer`, so both
types share it rather than growing two of them.

## D26 — Every way of connecting has the same timeout

**Problem**: writing the API reference made the constructors' shape visible.
Nine of them, and the timeout argument applied unevenly: `connect` took none
while `connect_with_timeout` sat beside it, and `connect_psk`, `connect_plain`
and `resume` all required one.

Looking for the reason turned up something worse than untidiness. `connect` did
not have a *default* timeout — it had **none**, and `connect_with_timeout`
existed as the way around that. Measured against a bound port that accepted
datagrams and answered nothing, `Connection::connect` blocked for ever.

That is not a hang anyone would notice in testing, because a responder that
cannot authenticate a frame **drops it silently**: there is no reply and no
error, so a handshake aimed at an unreachable peer or the wrong static key has
nothing at all to wait for.

**Decision**: `HANDSHAKE_TIMEOUT` applies to every constructor, and none of them
takes a timeout argument. `connect_with_timeout` is gone. Nine constructors
become eight, all the same shape: four modes, each with a variant that carries
0-RTT data.

Five seconds is generous for a satellite path and short enough that an
unreachable peer is reported rather than waited on. It is fixed rather than
configurable, because nothing so far needs a different value and a parameter
that exists "just in case" is how the inconsistency started.

*Since revisited: something did come to need a different value, and the
constant is ten seconds. The shape of this decision survived it —
[D66](#d66--the-handshake-budget-was-three-tenths-spent-before-the-host-was-counted)
raises the number and adds a setter on `Endpoint`, and does not put an argument
back on any constructor.*

Two tests pin it: one connects to a silent port and requires the call to
return, and one does the same for every mode whose argument was removed.

## D27 — Data sent with the handshake is data, not a request

**Problem**: two things, found by being asked what `zero_rtt` was by the person
who commissioned the protocol.

The first is naming. The constructors were `connect_with_zero_rtt` and friends,
and the documentation described the payload as a "request" with `GET /status`
for an example. That framed a **data transport** as an RPC. This protocol was
built to move sensor readings and streams; a stream has no requests in it. The
vocabulary came from TLS and HTTP and did not belong.

The second is shape. Those constructors returned `(Connection, Vec<u8>)` — the
connection and whatever the peer said back — so half the ways of connecting
returned a tuple and half did not, and a caller had to learn that before using
any of them.

**Decision**: the payload is the first data, so it is named for that and it
travels the way data travels.

- `connect_and_send(addr, key, identity, first)`, `resume_and_send`,
  `connect_psk_and_send`. The verb matches the rest of the API.
- Every constructor returns `Result<Self>`. What the peer sends back goes into
  the same queue `recv` reads from, because it *is* the peer's first message,
  not a different kind of thing.
- Plaintext loses its variant entirely. It is for loopback and trusted links,
  where saving one round trip does not justify a way of connecting.

Eight constructors become seven, all the same shape.

**A thing worth recording**: the `Vec<u8>` that was removed was *always empty*.
`Endpoint` answers every handshake with `&[]`, so nothing in this codebase
could ever put anything there. It was API surface for a value no caller could
receive. The protocol supports it — `Responder::write_response` takes a
payload — so the gap is on the endpoint side and is now listed as one.

**And a correction to the benchmark.** `BENCHMARKS.md` §3 said its round-trip
table was "the entire argument for FECTP" without saying that the saving is
*once per connection*. Spread over ten thousand messages it is 30 µs each,
comparable to the protocol differences §2 measures; over a million it is
nothing. The table is decisive for short connections — a sensor that wakes,
reports and sleeps — and close to meaningless for one that stays open and
streams. The condition is now stated, with the arithmetic.

## D28 — The payload's shape is an argument, not a setting

**Problem**: there were two ways to declare a shape and four ways to send. A
setter fixed a default for the connection, `send` used it, and `send_typed`
overrode it for one message — the same again for reliable sends, and the same
again on `Endpoint`. Eight methods where two would do.

The count was the smaller half. The setter meant this line:

```rust
conn.send(&data)?;
```

did something different depending on a call made somewhere else, possibly in
another function. Forgetting the setter cost compression **silently** — no
error, no warning, just a worse ratio nobody would notice. That is a bad shape
for a knob whose only effect is invisible.

**Decision**: `send(data, shape)` and `send_reliable(data, shape)`. The setter
and the `_typed` twins are gone; 50 public methods become 43.

Naming a shape at every call is not the burden it looks like. `PayloadType` is
two bytes and `Copy`, so a stream binds it once to a local and passes it:

```rust
let shape = PayloadType::I16 { channels: 4 };
conn.send(&samples, shape)?;
```

That gives what the setter was for — one place to change the channel count —
without letting a send inherit a shape from a call it cannot see.

**What it costs**: a program that never compresses anything must still write
`PayloadType::Opaque` on every send. That is a real tax on the simplest case,
and it was weighed against keeping `send(data)` as an opaque-only shortcut. The
argument that settled it is that two calls with one obvious rule beat four
calls with a rule about which is which.

## D29 — The documentation is compiled, not transcribed

**Problem**: the examples in `README.md` and `docs/USAGE.md` had drifted from
the API and nothing noticed.

Six calls still passed a timeout argument that [D26](#d26--every-way-of-connecting-has-the-same-timeout)
had removed three commits earlier. One `match` arm was a field short of the
`Event` it destructured, so a reader who pasted it got a compile error. The
import list in the front-page example omitted a type the example used.

This was not for want of testing. `examples/tour.rs` exists precisely to keep
the guide honest, 189 tests passed throughout, and a documentation pass had
just been made over these files. The reason it missed is structural: the tour
is a **transcription**. It reimplements what the guide describes in a separate
file, so the two are copies, and a copy compiles perfectly well after the
original goes stale. It proves the API works. It cannot prove the guide
describes it.

**Decision**: `build.rs` extracts every ```` ```rust ```` block from those two
documents and `tests/doc_snippets.rs` compiles them. The document is the input,
so a snippet that no longer matches the API is a build failure.

A fragment is written for a reader — `conn.send(..)` with no twenty lines
above it — so each block is wrapped in a function with a prelude supplying the
usual bindings. The functions are compiled and never called, so the prelude may
bind a socket without cost, and an unreachable tail is expected rather than a
defect.

A block that illustrates rather than runs — a list of signatures, an enum's
variants — opts out with `<!-- doc-check: skip -->` above its fence. An HTML
comment because it is invisible on GitHub, where these files are read.

**What it costs**: the prelude is a maintained list of names. A snippet that
introduces a new variable needs a line added, and the failure mode is a build
break on an unrelated change. That is the price of the check being a real
compile rather than a pattern match, and a pattern match would not have caught
the arity change, which is the bug that motivated this.

**What it does not cover**: prose. "Not built: congestion control" survived
three commits after congestion control was built, and no extractor catches
that. `docs/API.md` has its own guard for the constants it quotes; the claims
in between are still held by nothing but reading them.

## D30 — Every parser is driven with input nobody wrote

**Problem**: every decoder in the protocol reads bytes chosen by someone else,
and every test of them used bytes a person thought to write.

That is the gap the ACK-window bug went through: it lost messages outright
while 179 example-based tests passed. Example tests check the cases their
author imagined. A parser's interesting inputs are the ones nobody imagined.

**Decision**: `crates/fectp-core/tests/malformed_input.rs` drives every decoder
with generated input — `proptest`, on stable, because `cargo-fuzz` needs
nightly and libFuzzer and this project builds on Windows.

`#![forbid(unsafe_code)]` already rules out memory corruption, so the two
failures worth hunting are narrower than "a crash":

- **A panic** is a remote denial of service. One socket and one loop serve
  every peer ([D14](#d14--many-peers-share-one-socket-through-an-event-loop)), so a
  datagram that panics the loop takes every other peer down with it.
- **A wrong accept** is quieter and worse: a decoder returning `Ok` for bytes
  its own encoder could not have produced hands the layer above a value it
  will trust.

So each property is one of three: it terminates without panicking on any input;
what it accepts re-encodes to the same bytes, so no value has two spellings;
what it accepts satisfies the invariant the next layer assumes. Frames get two
more — a real frame with one byte flipped, and a real frame truncated — because
those reach the arithmetic that peels the optional prefixes, which the header
checks pass rather than reject.

**What it found**: the varint decoder accepted overlong encodings. `[0x80,
0x00]` decoded to zero, which the encoder writes as `[0x00]` — two spellings of
one value, and it took both.

The honest severity is low. The codec runs on plaintext `Session::open` has
already authenticated, so reaching it needs the session key; this was
malleability between implementations, not a way in. It is fixed because the
encoder never emitted the longer form, so accepting it bought nothing, and
because the same principle already governs the frame header, which rejects
undefined flag bits rather than ignoring them
([SPEC §4](SPEC.md)). Tightening now is easy; tightening after another
implementation depends on the laxity is not.

`docs/SPEC.md` §6.2.2 states the rule normatively and
`tests/spec_conformance.rs` pins it, which it did not before — the section had
a MUST and no test.

**What it costs**: `proptest` as a dev-dependency, and a suite whose failures
are random rather than reproducible. The second is handled: proptest records a
failing seed in `tests/malformed_input.proptest-regressions`, which is checked
in, and the case it found is also pinned as a named test so it does not depend
on the seed file surviving.

**What it does not cover**: the state machines. These properties are about
parsers — one input, one output. The bug that motivated the file was in the
retransmit queue's *sequence* of operations, which needs a stateful model to
find. That is [D34](#d34--the-sequence-a-bug-needs-is-not-always-one-a-generator-finds).
Nor is any of this a security audit; it is the part of one that can be
automated.

## D31 — The handshake is retransmitted, like everything else

**Problem**: `Connection` sent its opening frame once. If that datagram or its
reply went missing, `connect` waited the full `HANDSHAKE_TIMEOUT` and failed.

The protocol has retransmitted data frames since [D12](#d12--reliability-is-per-message-and-unordered),
and `Endpoint` resent the handshakes *it* started — four attempts, 250 ms
linear backoff — from the moment outbound dialling was built. Only the blocking
client did not, which left the simpler of the two APIs the less robust one, and
that is the wrong way round: `Connection` is what a first program uses.

The consequence was not subtle. One lost packet in either direction meant a
five-second stall and a failed connection, on a protocol whose stated purpose
is a device that wakes, sends one reading, and sleeps. A 1% loss path fails
about 2% of connections outright.

**How it surfaced**: as a flaky test. The `modes` suite failed roughly one run
in six, on a different test each time, always with a handshake timeout.
Diagnosing it as "the test machine is loaded" would have been true and useless:
Windows loopback UDP does drop datagrams under load, and the protocol had no
answer for that anywhere a handshake was involved.

**Decision**: `Connection` retransmits on the schedule `Endpoint` already used,
bounded by the same `HANDSHAKE_TIMEOUT`, so a peer that is genuinely absent is
still reported promptly — it now costs about six datagrams to establish that
rather than one. (Five seconds when this was written; ten since D66.)

`tests/handshake_loss.rs` puts a relay in the path and drops specific frames:
the opening one, the reply, and three in a row. All three fail without the
retransmission and pass with it, which is the only thing that makes them worth
having. A fourth test pins the other direction — that retrying has not turned
"nobody is there" into an unbounded wait.

**What it does not fix**: the responder still keeps no state for a handshake it
has answered, so a repeated message 1 is answered afresh. That is correct for
`IK` — the reply is deterministic given the same message — but it does mean a
replayed opening frame costs the responder four X25519 operations. Bounding
that is unsolved and belongs with the rest of the denial-of-service surface.

## D32 — A stranger's handshake is bounded, in memory and in work

**Problem**: reaching the handshake needs nothing but the endpoint's public
key, which is public by design. Anyone can complete one, and the peer was filed
before the application heard about it — which is the first point at which it
could have said no.

`examples/keys.rs` demonstrates the path on purpose: its "stranger" holds a
perfectly valid key, connects, and is refused *afterwards*. The four X25519
operations and the table entry are spent either way.

Measured rather than assumed: a single-threaded attacker on loopback files
**34 sessions a second** and never sends a byte. That is a floor — it politely
waits for each reply, where a real flood would not. Nothing bounded the table,
and nothing expired an idle session, so at 358 bytes of state each this fills
the 32 KiB of the microcontroller this protocol is for in under three seconds.

**Decision**: two bounds, because one is not enough.

[`MAX_PEERS`] caps the table. When it is full the peer dropped is the one that
has been there longest **and never sent anything** — falling back to plain
oldest only when every peer has spoken. That distinction is the whole point:
completing a handshake costs an attacker nothing and proves nothing, while
sending an authenticated frame afterwards is the first thing that does. Plain
oldest-first would evict the established session and keep the flood.

[`MAX_HANDSHAKES_PER_SECOND`] caps the work — at 512 a second, which is not
the number this shipped with. It was 64, chosen by feel rather than from the
0.66 ms a handshake actually costs, and 64 would have throttled a fleet of
devices that wake, report and sleep to a small fraction of what one core can
serve. That is this protocol's own traffic, refused to protect it. Both bounds
are settable now, for the same reason `MAX_PEERS` was. The table bound alone would leave
an attacker buying four X25519 operations for the price of a datagram
indefinitely, since evicting always makes room. The limit is on *new* sessions
only — established peers are routed without passing through it, so a flood
slows connection setup and leaves everything already connected alone.

**What it costs**: during a flood, a legitimate new peer competes for the same
budget and may have to retry. That is unavoidable without a cookie exchange,
and a cookie costs the round trip that carrying data in the first packet
exists to save. The trade taken here is that setting up a new connection
degrades while established ones do not.

`MAX_PEERS` is a default rather than a fixed value — `set_max_peers` overrides
it. A microcontroller wants far fewer and a large server may want more, and
neither is served by one number compiled in.

**How the tests were wrong first**, three times, because it is the same mistake
each time. The first version asserted only that an established peer still worked
after a flood — true before any of this existed. The second stopped the flood
on reaching the limit and then asserted the limit had not been exceeded, which
is true by construction. The third counted how often the honest peer was
served, which a peer evicted one second in still satisfies from before it
happened. Only the fourth — does the honest peer survive to the *end* — fails
against plain oldest-first eviction, which is the thing it is meant to
discriminate.

And then the fourth was flaky, about one run in six, for a reason that had
nothing to do with the code under test: the honest peer sits in `recv` while
the loop that answers it has already stopped, times out, and reports being
evicted when it was only abandoned. The loop drains before joining now.

And a fourth kind of wrong, found later still, in the rate-limit test beside it.
Its flood opened real `Connection`s, and a refused handshake blocks for the
whole handshake timeout — so the offered rate collapsed exactly when the limit
was working, and the flood could barely reach the ceiling it was meant to
overrun. With the limiter removed it answered 177 against a ceiling of 64: a
margin of 2.8x, meaning a machine that much slower would have passed with no
limit at all. Its floor assertion counted connections that *succeeded*, so
nothing in it could have noticed. It now writes initiations directly and sends
them as raw datagrams, counts what it offered, and asserts that count — and the
configured limit was dropped from 8/s to 2/s, because the ceiling scales with
it while what an unlimited server answers does not. The margin is 14.6x.

It came back when [D44](#d44--the-responders-half-of-0-rtt) and
[D43](#d43--a-ticket-stops-being-worth-stealing) added several second-long
tests beside it: the single poll loop was late often enough that starvation
looked like eviction again, in about one run in three. Tolerating a run of
timeouts instead stopped it catching plain oldest-first eviction, because the
test ends before enough accumulate — a threshold cannot separate the two when
both are measured in the same seconds.

The judgement moved instead. **The honest peer is asked once the flood has
stopped and the loop is draining with nothing else to do.** A peer still filed
is answered then; one that was evicted has no route on the server and never
will be. That is not a matter of degree, so it does not need tuning: five runs
clean with the real policy, four of four failing with the weakened one.

**What was left, and is now done**: see [D33](#d33--a-repeated-opening-frame-is-answered-from-what-was-kept).
The responder answered a repeated opening frame afresh, which turned out to be
worse than the wasted arithmetic it looked like.

## D33 — A repeated opening frame is answered from what was kept

**Problem**: the responder handshaked again every time it saw message 1.
[D32](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work) recorded
this as the arithmetic being paid twice. It is worse than that.

Sessions are filed by address and identifier (D14), and filing a new one
**replaces** what that pair already had. A replayed opening frame carries a
specific peer's identifier, so answering it afresh destroys the session it
names. One captured packet, sent again, cuts off one chosen peer — a good deal
more pointed than making a server do arithmetic, and it was reachable by anyone
who could capture a datagram.

Measured by doing it: a relay keeps the first frame it forwards and sends it
again later. Before the change the client's next message went unanswered and
`recv` timed out; the test that does this is `handshake_flood.rs`.

The same path is now ordinary rather than hostile, which is what brought it to
attention. Since [D31](#d31--the-handshake-is-retransmitted-like-everything-else)
the client resends its opening frame whenever a reply goes missing, so a
responder sees message 1 twice as a matter of course.

**Decision**: never handshake twice for the same pair. The response is kept
with the session and sent again if the frame repeats; once the peer sends an
authenticated frame it has evidently received the response, so the copy is
dropped and any further repeat is ignored.

Resending is safe in a way that answering afresh is not: the bytes are ones the
attacker already has, so nothing is disclosed, and no session is created or
replaced.

**What it costs**: the response is held per session until the peer speaks —
about a hundred bytes each, and only for peers that have not yet said anything.
Resends are capped per session, because a cheap answer to a cheap frame is a
reflector otherwise: an attacker spoofing an address it does not control could
have one datagram sent for each one it sends. A client resends its opening
frame a handful of times at most within the handshake timeout, so a small
allowance covers every honest case and nothing else.

**What is still open**: a replay from a *different* source address is a new
pair, so it is a new handshake and costs the four operations. That is bounded
only by the rate limit of D32. Distinguishing it would need a cookie exchange,
and a cookie costs the round trip that carrying data in the first packet exists
to save.

## D34 — The sequence a bug needs is not always one a generator finds

**Problem**: [D30](#d30--every-parser-is-driven-with-input-nobody-wrote) said
what it did not cover — the state machines — and named the ACK-window bug as
the thing that got through because of it. This is that gap.

`tests/reliability_model.rs` drives the sender and receiver against each other
through generated orderings: send, lose selectively, deliver, acknowledge, lose
the acknowledgement, let time pass. It checks that nothing is delivered twice,
that nothing is acknowledged that never arrived, and that nothing is discarded
as a duplicate that was not one.

**The generated sequences do not find the original bug.** That is worth saying
plainly, because four versions of this file were written on the assumption that
they would.

- The first modelled loss per *step* — "this round arrives" — which cannot
  express one message failing while everything around it succeeds, since the
  moment a round succeeds the stuck message is delivered with the rest. Loss is
  per message now.
- The second asserted "every message is delivered or explicitly given up on".
  Being given up on is the *visible half* of the failure, not an acceptable
  outcome, so the property tolerated exactly what it was meant to catch. The
  precise claim is that a message discarded as a duplicate must actually be
  one.
- The third had the right property and still passed, so the state was measured
  rather than reasoned about: the sequences run **32** identifiers past an
  outstanding message, the slot count, where the failure begins at **64**. A
  throwaway harness reached it, at two orders of magnitude more steps than a
  test suite can afford.

**Decision**: keep the properties, and add a directed test beside them.
Random search is good at states nobody thought of and bad at deep ones. The
ACK-window failure has a known shape — one message that never arrives while
ordinary traffic keeps cycling around it — so
`a_sender_may_not_outrun_what_the_receiver_can_still_name` constructs it. With
the guard removed it fails, reporting the sender 192 identifiers ahead of a
message the receiver could reach back only 64 for. With the guard it passes.
That is the discrimination the properties do not provide.

The diagnostic that measured the reach is checked in, ignored by default. A
generator that stops short of the state it is aimed at cannot fail however
correct its properties are, and there is no way to tell by reading it.

**What it costs**: the properties are worth less than they look. They are
genuine coverage of ordering, duplication and acknowledgement, and they are not
a substitute for knowing where the hard states are. The honest summary is that
the directed test is what protects this particular bug and the properties
protect the ordinary cases around it.

**What it did not cover**, and both are now covered: fragment reassembly
([D37](#d37--the-two-layers-that-remember-things)) and the congestion window
([D41](#d41--the-congestion-window-moves-one-way-per-signal)). Nothing here is a
security audit.

## D35 — The specification is implemented twice

**Problem**: `interop.rs` cross-validates the handshake against `snow`, and that
was the only part of this protocol checked against anything but itself.
Everything SPEC.md describes in most detail — the frame header, the
acknowledgement block, fragment descriptors, the codec header, the transforms —
had been verified only by the implementation that produced it.
`spec_conformance.rs` pins the constants the document quotes, which catches a
value drifting but not a sentence that never said enough.

A specification only its own author can implement is not doing its job, and
nothing here was testing whether this one does.

**Decision**: `tests/spec_independent.rs` contains a second implementation of
every layout and transform, written from the document, citing the section each
function follows and sharing no code with the crate. Both directions are
checked: bytes this crate produces must parse with the document's reader, and
bytes the document's writer produces must parse with this crate's. One direction
alone would pass if both sides shared a misreading.

**What it found immediately**: the two disagree about identifiers at the wrap.

§5.7 says bit `i` of an acknowledgement means `highest - 1 - i`. On a `u32`
that is wrapping arithmetic, so a `highest` of 0 with bit 0 set names
`u32::MAX`. The implementation compared numerically — `id > self.highest`, then
`self.highest - id` — and answered no.

The sender had used wrapping arithmetic all along: `register` bounds
`next_id.wrapping_sub(oldest)` and `next_id` wraps. Only the receiving side
compared as plain integers, in `Ack::covers` and `DedupWindow::accept`. The
consequence is not subtle: past the 2^32nd reliable message in one direction,
every new identifier looks four billion old, is refused as already delivered,
and the session stops delivering reliable messages permanently. Roughly five
days of continuous traffic at ten thousand messages a second — impossible for a
sensor, reachable for a long-lived server session.

**And the document was silent.** §5.5 said "a `u32` assigned by the sender,
starting at 0 and increasing by one" and stopped there. An independent
implementer would have had nothing to go on at the boundary, and reading §5.7
would most naturally have produced the wrapping behaviour — a peer that
disagreed with this one. §5.5 now states it normatively and
`spec_conformance.rs` pins it.

**The honest limit**: this second implementation was written by someone who has
read the first, so it cannot prove the document is *sufficient* for a stranger.
It proves the two agree on every case it covers, and it makes an ambiguity
visible the moment the document is edited without the code. That is less than
an independent implementer and a great deal more than nothing.

**What it does not cover**: the handshake, which `interop.rs` already checks
against `snow`, and the entropy stage, which is Zstandard and specified by
reference. The session-layer rules were named here as needing the treatment of
[D34](#d34--the-sequence-a-bug-needs-is-not-always-one-a-generator-finds), and
they got it: replay windows and reassembly in
[D37](#d37--the-two-layers-that-remember-things), the padded and prefixed
layouts in [D38](#d38--the-prefixes-are-tested-together-because-they-are-peeled-together),
and the contradictory frames only a peer can send in
[D39](#d39--frames-a-peer-could-send-and-this-implementation-never-would).

## D36 — The frame ceiling is a setting, not a constant

**Problem**: frames were capped at 1200 bytes and there was no way to raise it.

The capability block already carries `max_frame_size`, which each peer uses to
say what it can receive. The implementation applied it as
`peer.max_frame_size.min(DEFAULT_MAX_DATAGRAM)` with the default compiled in,
so the field could only ever lower the ceiling. A peer on a LAN advertising
1472 was answered with 1200 regardless, and `local_capabilities` advertised
1200 back, so neither side could ever learn the other had room.

What it costs: ethernet's 1500 less 20 bytes of IPv4 and 8 of UDP is 1472, and
FECTP's own overhead is 30, so the application payload per frame is 1170 where
it could be 1442. **A fifth of every datagram, given away** — on a protocol
whose stated priority is transfer speed.

**Decision**: `set_max_datagram` raises or lowers it, defaulting to
`DEFAULT_MAX_DATAGRAM`. It governs both halves — what this side advertises as
its receive capacity and the ceiling on what it will send — because raising one
without the other achieves nothing.

**Process-wide**, which is unusual enough to justify. The path MTU is a property
of the network the process sits on, not of any one connection, and the value has
to be known *before* a handshake because it is sent inside one. `Connection`'s
constructors run the handshake, so there is no per-connection moment to set it
in, and adding one to seven constructors to carry a network property would be
the wrong shape.

**What it costs**: it is not path MTU discovery. Nothing probes, nothing detects
a blackhole, and a value the path cannot carry means datagrams that vanish with
no error at either end — the failure this default exists to avoid. The
documentation says so in every place the setting appears. Discovery is the
larger job and remains unbuilt.

*Since [D85](#d85--path-mtu-discovery-without-the-dont-fragment-bit)*: raising
the ceiling now starts a search rather than an assumption. It still governs
both halves, but the sending half is reached by probing, and handshakes stay at
1200.

Buffers scale with it, so raising it costs memory per connection and per
endpoint. `fectp-core` is untouched: a microcontroller sets its own
`Capabilities` and never sees this.

**How the test was wrong first**, and it is the first entry in
[FIXING-A-BUG.md](FIXING-A-BUG.md), written the same day. The check that a
payload one byte past the limit is refused used `vec![0u8; n]`, which codes down
to nothing under `--features compress` and fitted in the frame it was supposed
to overflow. It passed without the feature and failed with it. Incompressible
now.

## D37 — The two layers that remember things

**Problem**: [D34](#d34--the-sequence-a-bug-needs-is-not-always-one-a-generator-finds)
modelled the retransmit queue and named what it left out — the replay window and
fragment reassembly. [D35](#d35--the-specification-is-implemented-twice) named
them again, because a cross-implementation of the layouts does not reach
behaviour over time. Both are places where state accumulates across frames, and
the one bug that has cost this project most was exactly that shape.

**Decision**: a model for each.

`tests/replay_model.rs` runs the window against a reference that remembers every
sequence number ever committed, so it can tell "refused as a duplicate" from
"refused as too old" — a distinction the real window cannot make, because it
keeps only 64. Three properties: it accepts exactly what the rule says, nothing
inside the window is accepted twice, and **checking a forged number cannot move
it**. That last one matters because `check` runs before the AEAD, so anyone who
can reach the port can call it as often as they like; if it could slide the
window, an off-path attacker could push a real frame out of range. The test runs
an attacked window beside an honest one and requires them to answer identically
about everything afterwards.

The reassembly model lives in `pipeline.rs` rather than a test file, because
`Reassembly` is `pub(crate)` and an integration test would have to go through a
socket — where it could not choose the arrival order, which is the entire
subject. Fragments arrive shuffled and duplicated, several messages interleave,
and more messages are begun than there is room for.

**What it found**: not a bug, a contract nobody had written down. The first
version fed duplicates straight in and saw a message delivered twice, which
looked like a defect. It is not: `Reassembly` keeps no memory of a message it
has finished, and does not need one, because `ingest` consults the dedup window
first — a repeated fragment carries the identifier it carried before, is
recognised there, and never reaches reassembly. Remembering finished messages
would mean unbounded state chosen by the peer, which is what every other bound
here exists to avoid.

The test premise was wrong rather than the code, so the duplicates now arrive
before completion and the contract is pinned by a named test that says why.

**Verified by breaking it**, twice: removing the duplicate-fragment check fails
the ordering property, and removing the reassembly bound fails with "5
half-built against a bound of 4".

**What it costs**: `proptest` becomes a dev-dependency of `fectp` as well as
`fectp-core`, and the reassembly model sits in the source file rather than
beside the other tests. Both follow from `Reassembly` being crate-private, which
is the right visibility for it.

**What was still open, and was not what this said**: this claimed padding had
no model. It has four example tests — same-bucket indistinguishability, block
boundaries, per-frame toggling, tamper detection — and the gap was somewhere
else. See [D38](#d38--the-prefixes-are-tested-together-because-they-are-peeled-together).

## D38 — The prefixes are tested together, because they are peeled together

**Problem**: a data frame's plaintext may carry three optional things before the
payload — a length prefix when `PADDED`, a message identifier when `RELIABLE`,
a fragment descriptor when `FRAGMENT`. `open` peels them in that order with an
offset that advances and a length that shrinks, then moves the payload down
with `copy_within`.

Each was tested alone. None was tested with another, and **`seal_fragment`
appeared in no test in the repository at all** — the descriptor path had been
exercised only through the higher-level fragmentation tests, which cannot vary
the flags independently.

That is the shape an off-by-one lives in, and an off-by-one there does not
produce an error. It produces a payload delivered with somebody else's bytes on
the front of it.

**Decision**: `tests/prefix_model.rs` enumerates the combinations — eight, of
which seven are shapes the protocol has, since a descriptor without an
identifier is not one — and generates the payload and identifiers inside each.
Enumerated rather than sampled: there are only eight, and leaving one to chance
is how this gap survived.

Three properties: the payload comes back byte for byte at the offset callers
expect; the flags, identifier and descriptor come back as they went; and a
padded frame reaches a block boundary **with the prefixes included**, because
the boundary is computed over the whole plaintext and a prefix that pushed a
payload into the next block would leak the difference padding exists to hide.

**Verified by breaking it**, twice. Subtracting one byte too few for the
descriptor fails with "padded=false reliable=true fragmented=true: length came
back wrong". Not skipping the length prefix fails the same test and the
indistinguishability one.

**What this corrects**: [D37](#d37--the-two-layers-that-remember-things) said
padding had no model. It has four example tests and the gap was elsewhere —
worth recording because the wrong summary sends the next person to the wrong
place.

**What was still open, and now is not**: a frame whose length prefix lies. That
needed the crate-internal harness this predicted, and it is
[D39](#d39--frames-a-peer-could-send-and-this-implementation-never-would).

## D39 — Frames a peer could send, and this implementation never would

**Problem**: `open` has a branch for every way a plaintext can contradict its
own flags — a padded frame too short to hold its length prefix, a `length` that
exceeds the plaintext, a `RELIABLE` flag with no room for an identifier. SPEC
§5.3 makes rejecting them a MUST.

**Not one of those branches was reachable from a test.** `seal_frame` writes the
truth, and altering a sealed frame afterwards fails the AEAD long before
anything looks at a length. Only a peer holding the session key can produce one
— which is exactly the case that matters, because an authenticated peer is
bounded by *who* it is and not by *what* it sends.

**Decision**: a `#[cfg(test)]` module inside `session.rs`, because reaching
those branches means encrypting a plaintext of our own choosing with the
session's own cipher. It repeats `seal_frame` with the part that keeps the
prefixes honest removed; header, associated data and nonce are what a real frame
carries, so what the receiver rejects is the contradiction rather than an
artefact of the harness.

**The control is not optional.** Every other test there asserts that `open`
*refuses* something, and a harness that produced merely broken frames would
satisfy all of them while testing none of them. So one test seals two truthful
frames — one plain, one padded — and requires `open` to accept both.

Fixed-size arrays throughout: the crate allocates nothing, and a test needing a
`Vec` would be exercising something the target cannot run.

**Verified by removing the checks.** Deleting the lying-length test's guard
fails it. Deleting the identifier-length guard fails two others, and it does so
by **panicking**: `len -= MESSAGE_ID_LEN` underflows. In release the subtraction
wraps to an enormous length and `copy_within` panics a few lines later instead.
Either way an authenticated peer ends the process, and one loop serves every
peer, so that is everybody's outage — which is what those three lines of
bounds-checking are worth.

**What it costs**: tests in the source file rather than beside the others, and
`session.rs` is longer for it. The alternative is exposing the cipher state to
make the harness possible from outside, which would be a worse trade.

## D40 — TCP is not a backend, it is a different protocol

**Problem**: the limitations table said a QUIC *or TCP* backend "would slot into
the `Transport` trait". That is true of QUIC and false of TCP, and reading it
the wrong way costs somebody an afternoon before they find out why.

`Transport` is defined over datagrams and says so: *"Implementations must
preserve datagram boundaries."* TCP is a byte stream and preserves nothing of
the kind. A TCP implementation of the trait does not plug in — it needs a
framing layer above the socket to recover message boundaries.

**And that framing is the thing this protocol's header design exists to avoid.**
SPEC §3: the header is fixed-size and carries no length fields, so parsing an
attacker-supplied frame involves no length arithmetic before authentication.
Framing over TCP means reading an attacker-supplied length *first*, on targets
with no ASLR, no NX bit and no MMU to contain a mistake there. Getting one
backend would mean giving up the property the other backends were designed
around.

Three more objections, any one of which is enough:

- **Reliability twice.** TCP already retransmits and orders. The ARQ,
  congestion control, deduplication and reassembly of §5 become dead weight,
  and two layers of retransmission add latency rather than removing it.
- **Head-of-line blocking, restored.** Unordered per-message delivery is the
  point ([D12](#d12--reliability-is-per-message-and-unordered)): a message that
  arrives is delivered rather than held for an earlier one. TCP holds it, by
  definition. Running this over TCP reinstates precisely the cost it exists to
  escape.
- **Nagle.** The trait requires that a datagram is handed to the device without
  being coalesced with later ones, because batching adds milliseconds. That is
  TCP's default behaviour, switched off only by remembering to.

**Decision**: TCP is not a planned backend and the documentation says so rather
than listing it as merely unwritten. Something that needed FECTP's coding and
authentication over a stream would be a different protocol with a different
frame header — worth building, perhaps, and not this one wearing a different
socket.

**What this does not say**: that TCP is worse. It is the right answer for
ordered bulk transfer, which is why `BENCHMARKS.md` measures against it rather
than dismissing it. The two are for different things.

## D41 — The congestion window moves one way per signal

**Problem**: the last of the layers that keep state, and the only one that
decides how fast the sender goes. Its three behaviours — widen on an
acknowledgement, collapse on a timeout, never below `MIN_CWND` — were exercised
only as whatever `register` happened to refuse. None of the three was asserted
anywhere.

That is worth something concrete: congestion control took self-inflicted loss on
a 1 Mbit/s link from 46% of everything sent to about 3% (BENCHMARKS.md §10). A
window that widened where it should collapse would put that back, and nothing in
the suite would have failed.

**Decision**: `tests/congestion_model.rs` drives a sender through generated
sequences of fill-the-window, acknowledge-everything and let-it-all-time-out,
and asserts after every step that the window stays within `MIN_CWND` and
`MAX_IN_FLIGHT`, and that **each signal moves it one way only** — an
acknowledgement never narrows it, a timeout never widens it, and registering
messages, which is bounded *by* the window, does not move it at all.

Direction is the whole of additive-increase and multiplicative-decrease.
Reversing it would be a sender that speeds up into congestion, which is the
failure that does not announce itself.

Four directed tests beside them: the documented opening width, the collapse to
the floor rather than a halving, the recovery afterwards, and that growth is
faster below the threshold than above it. The collapse is deliberate and
`on_loss` says why — the only loss signal here is a retransmission timer, which
in TCP terms is the severe one, because an acknowledgement reports the whole
receive window rather than repeating the last in-order identifier, so there is
no duplicate-acknowledgement path to react to more gently.

**Verified by breaking it**, twice: widening on loss instead of collapsing fails
three tests with "a timeout widened the window from 4 to 5", and removing the
floor fails three with "window fell to 1 against a floor of 2".

**What it did not cover**: the round-trip estimator that decides *when* a
timeout fires. It was last because a wrong RTO is a slow connection rather than
an incorrect one — [D42](#d42--the-estimator-that-overflowed), where that
turned out to be true of the estimate and not of the arithmetic.

## D42 — The estimator that overflowed

**Problem**: `Rto` was the last state-keeping layer without a model, left until
last on the reasoning that a wrong timeout costs throughput rather than
correctness. That reasoning held for the estimate. It did not hold for the
arithmetic underneath it.

`current()` computes `srtt + 4 * variation`. The addition saturated and **the
multiplication did not**. `sample()` had two more: `variation * 3 + delta` and
`srtt * 7 + rtt`.

A large enough measurement overflows all three. In debug that is a panic, in
the loop that serves every peer; in release it wraps, and the timeout that
comes out is arithmetic on a wrapped value rather than a measurement.

**How large, and how reachable**: `on_ack` computes the round trip as
`now_ms.saturating_sub(sent_at_ms)` and hands it over clamped to `u32::MAX`
rather than discarded. So any clock that steps forward far enough produces one:
NTP correcting, a device resuming from suspend, or a caller passing wall-clock
milliseconds where a monotonic counter was assumed. None of those is exotic,
and nothing in the protocol bounds what the caller's clock does.

Found by writing the model, on the second property it checked.

**Decision**: the two averages compute in 64 bits and narrow back. Both are
weighted averages of values that fit a `u32`, so the result does too and the
narrowing loses nothing — which is why this rather than saturating arithmetic,
where the saturation would distort an estimate that is still meaningful.
`current()`'s multiplication saturates, since its result is clamped to
`MAX_RTO_MS` immediately afterwards.

**What the model checks besides**: that any sequence of measurements leaves a
timeout inside `MIN_RTO_MS..=MAX_RTO_MS`; that backing off only ever lengthens
and stops at the ceiling; that repeated identical measurements pull the estimate
towards them; and Karn's algorithm — that the acknowledgement of a retransmitted
message is not sampled, because it is ambiguous which transmission it answers
and guessing wrong biases the estimate downwards, which produces more spurious
retransmissions, which produce more bad samples.

**What is left**: nothing in this class. Every layer that keeps state now has a
model — the retransmit queue ([D34](#d34--the-sequence-a-bug-needs-is-not-always-one-a-generator-finds)),
the replay window and reassembly ([D37](#d37--the-two-layers-that-remember-things)),
the prefix arithmetic ([D38](#d38--the-prefixes-are-tested-together-because-they-are-peeled-together)),
the frames only a peer can send ([D39](#d39--frames-a-peer-could-send-and-this-implementation-never-would)),
the congestion window ([D41](#d41--the-congestion-window-moves-one-way-per-signal)),
and this. That is not the same as being correct, and the two worst bugs here
were found by doing something new rather than by extending a list.

## D43 — A ticket stops being worth stealing

**Problem**: resumption tickets were bounded in number — 256, oldest evicted —
and not in time.

Those are different bounds. A ticket is single use, but **until it is used it is
enough on its own to impersonate the peer it was issued to**: redeeming it is
`NNpsk0` with the ticket as the pre-shared key, and nothing else is required.
Bounding the count says how many are held, not how long one is worth capturing.

On a busy responder that is nearly the same thing, because 256 more arrive
quickly. On a quiet one it is not: a device that talks to a single peer holds
its ticket until 256 others turn up, which is indefinitely. A ticket captured
today would still work next year.

**Decision**: a ticket expires an hour after it is issued, and
`Endpoint::set_ticket_lifetime` overrides that. Expired ones are dropped on
insert as well as refused on redemption, so a quiet responder does not keep one
alive merely because nothing arrived to push it out.

An hour because resumption exists for a device that reboots and reconnects, and
an hour covers that. Anything asleep longer pays for a full handshake instead —
a hundred milliseconds on a microcontroller, not a failure, and the fallback
path was always required anyway.

**Local policy, not wire format.** Nothing about the lifetime appears on the
wire and no peer needs to know it. `SPEC.md` §4.6 states it as a SHOULD rather
than a MUST for that reason.

**How the test was wrong first.** The lifetime was set to 150 ms so the test
would not take an hour, and the ticket outlived it before the control could
redeem it — so the control failed. That is exactly what the control is for:
without it, the expiry assertion at the end would have passed because the
ticket was refused for a reason nobody had checked.

**What it does not fix**: the window is smaller, not closed. A ticket captured
and redeemed within the hour still works, and the only defence against that is
that redeeming it spends it — the legitimate peer's next resumption then fails
and it falls back to a full handshake, which is a detectable event rather than a
silent one.

## D44 — The responder's half of 0-RTT

**Problem**: this protocol's headline is that data travels in the very first
packet. Half of that worked. `Connection::connect_and_send` puts a payload in
the opening frame, and `Connection` has always delivered a payload arriving in
the response through its first `recv` — but every `write_response` in `Endpoint`
passed `&[]`. **Nothing could produce one.**

The consequence is a round trip. A sensor that wakes, reports and needs an
answer before sleeping sent its reading in the handshake and then waited for a
third packet to hear anything back.

**Decision**: `Endpoint::set_handshake_reply` carries a payload in the response
to every handshake. The client side needed no change at all, which is the
clearest sign of where the gap was.

**Same bytes for every peer**, and that is a real limit rather than a first
version. The response is written inside `accept_full`, before `poll` returns and
therefore before the application has been told anything, so a reply that
depended on what the peer said would need a callback in the event loop. That is
a concept this API does not have and the case does not obviously justify: a
configuration version, a banner, an acknowledgement — the things worth sending
here are the same for everyone. An answer that depends on the request takes the
round trip after, as it did before.

**It is not 0-RTT data and does not carry those caveats.** The opening frame is
replayable and protected only by the responder's static key (SPEC §4.4.1). The
response is encrypted after the ephemeral exchange, so it has forward secrecy,
and reading it needs the initiator's static secret — which whoever replayed the
opening frame does not have. Worth stating because the symmetry invites the
assumption that both halves are equally exposed, and they are not.

**Refused when set, not when connecting.** A payload too large for a handshake
frame would otherwise fail every handshake, and that failure looks exactly like
an unreachable peer. `set_handshake_reply` returns `PayloadTooLarge` instead.

**Verified by emptying it again**: three of the four tests fail, and the fourth
is the size check, which is about the setter rather than the wire.

## D45 — Bit-packed deltas were measured, and not built

**Problem**: [D11](#d11--typed-payload-codecs) notes that delta coding only pays
when the deltas fit in seven bits — a varint costs one byte below 64 and two
below 8192, so the compression ratio steps rather than tracking the signal.
Block-wise bit packing, writing each block of deltas at whatever width its
widest value needs, is the obvious fix, and it has sat in the gaps table looking
obviously worthwhile.

**Measured before building**, on the same data `datasets.rs` generates, with
`crates/bench/examples/bitpack_headroom.rs`:

| | transform output | on the wire, after Zstandard |
|---|---|---|
| sensor `i16` ×4, slow | −34.8% | **+9.5%** |
| sensor `i16` ×4, fast | −27.7% | −5.1% |
| counter `i32` ×2 | −35.9% | **+62.5%** |

**The transform gets a third smaller and the frame gets bigger.** Packing
destroys byte alignment and repetition, and repetition is what an entropy coder
lives on: the counter case is 2048 identical LEB128 bytes that Zstandard takes
to 24, against a dense bitstream it takes to 39.

**Decision**: not built. A new transform id costs a specification section, a
codec registry entry and a decoder in every implementation that follows, for a
result that is worse on two of the three datasets it was aimed at.

**What the measurement did establish**: the no-Zstandard profile gains the full
third, because there the transform output *is* the wire bytes. That is the
constrained peer — the one with 23 KiB of flash and the least room for a second
decoder, which is the wrong place to spend complexity, but it is a real number
and the case stays open rather than closed.

**Why this is recorded at all**: the entry in the gaps table read as though the
work was merely undone. It is not; it is undone because it does not work, in
the configuration nearly everything runs in. Someone would otherwise have built
it and found out afterwards.

## Not carried over

**Thread pinning to performance cores.** The original document specifies
limiting worker threads to P-cores to avoid fork-join tails. There is no thread
pool to pin: the current implementation is single-threaded and synchronous, and
per-frame crypto is microseconds. This becomes relevant only if a multiplexed,
multi-threaded server backend is built, and it should be measured before being
assumed.

## D46 — The mode that was not encrypted is gone

**Question asked**: is there any reason to keep a mode that does not encrypt?

**The case for keeping it** was the one written into SPEC §1.2.2: a physically
trusted link, and development, where a readable packet capture is worth more
than confidentiality. Both are real. Neither survived being priced.

**What it cost.** 377 lines of `plain.rs`, four frame types, a third variant in
every mode-shaped `match` — about forty branches — and a `Link` abstraction
that existed only so the layers above could ignore which of the two framings
sat beneath them. Every one of those branches was a place a change had to be
made twice and a place the two paths could drift apart.

**What it bought.** A readable capture, and roughly 2 µs per send
(BENCHMARKS.md §5, before removal). The 2 µs is the weaker half: encryption
was never what made a frame expensive here — the syscall is larger than the
whole protocol.

**Why the readable capture did not save it.** It is a development convenience
paid for with a production hazard. Nothing in the protocol distinguishes a
developer's loopback socket from a device shipped with the wrong constructor,
and `bind_plain` was one identifier away from `bind_psk`. A capture can also be
had without the mode: a peer that holds the key can decrypt its own traffic,
which is how every other encrypted protocol is debugged.

**Decision**: remove it. `plain.rs`, `Mode::Plain`, `bind_plain`,
`connect_plain`, `accept_plain`, `Handshake::Plain`, `Link`, and frame types
10–13 are gone. Every session encrypts; what a session still chooses is who is
authenticated.

**Frame type ids 10–13 stay retired rather than reused.** An implementation
built against the older draft would otherwise have its unauthenticated frames
accepted under a meaning nobody checked. `spec_conformance.rs` asserts they are
refused, alongside the rest of the reserved space.

**What was lost, stated plainly.** The benchmark could separate framing cost
from encryption cost because a mode existed with framing and no encryption.
It cannot any more. BENCHMARKS.md §5 now carries one row for the pair and says
so, rather than quoting a split it can no longer reproduce.

**What the removal turned up.** `tests/peer_to_peer.rs` had a test asserting
`!is_encrypted()` on what had become a pre-shared-key pair, with payloads
reading `b"in the clear"` — a plaintext test that had been renamed rather than
reconsidered. It did not fail, because the file no longer compiled at all after
a careless rename, and a target that does not build reports nothing. Two
lessons, both already in FIXING-A-BUG.md and both worth the reminder: run
`--all-targets`, and a rename is not a review.

`is_encrypted()` went with it. It could only return `true`, so a caller
branching on it writes dead code and a test asserting it proves nothing —
exactly the shape this project keeps having to delete.

## D47 — A session follows its peer, but only after being shown

**Question asked**: what happens when one side's address changes mid-session,
and can a handover be supported?

**What happened before**: nothing good. Sessions were keyed on
`(address, session_id)`, so a peer whose NAT mapping was re-created on a new
port was a stranger; its frames matched no route and were dropped in silence.
The measurement in BENCHMARKS.md §10 said so plainly, and D14 recorded it as
the price of the keying choice.

**The keying argument was right; the conclusion drawn from it was not.** The
identifier alone can collide — the client chooses it, 32 bits, at random — so
it cannot be the primary key. But it does not have to be. It is now a
*secondary* index, consulted only when a frame arrives from an address no
session is filed under, and what resolves a collision there is the AEAD tag. An
identifier that matches with a tag that does not is someone else's traffic. The
cost of a collision is one extra verification, and it cannot produce a wrong
delivery.

### Why authentication is not enough on its own

This is the part worth being careful about, because the obvious implementation
is wrong in a way that is easy to miss.

A frame that opens proves that whoever sent it holds the session keys. **It
does not prove where they are.** An attacker on the path can forward a genuine
frame with a source address of its choosing — a third party's. Nothing about
the frame is forged; it is simply delivered from somewhere else. A receiver
that moved the session on the strength of the tag would then send the whole
session to an address that never asked for it, at a volume the attacker never
has to pay for. That is a reflection, and the amplification factor is however
much traffic the session carries.

The replay window does not cover this. It stops the *same* frame being used
twice, so an off-path attacker replaying a capture gets nowhere. It does
nothing about a fresh frame the attacker suppressed and re-sent, which is
exactly what being on-path allows.

**Decision**: two new frame types, 8 and 9, and a challenge before a move.

```
-> PathChallenge : header(14) || seal(token[8])     38 bytes
<- PathResponse  : header(14) || seal(token[8])     38 bytes
```

A peer heard from at an unknown address is sent a challenge carrying eight
random bytes, **and nothing else** — the acknowledgement its frame provoked is
withheld too. The session keeps writing to the address it already has. Only a
response from the address that was challenged, carrying the token it was
challenged with, moves anything. Either condition alone would be a way in: a
token replayed from elsewhere, or a fresh address answering a question put to
another one.

The two frames are the same size in each direction, are never padded, and carry
no flags — a challenge is a fixed-length random token, so there is no length
for padding to hide, and symmetry is what keeps the exchange from amplifying.
`Session::open` refuses one dressed in a message identifier, a fragment
descriptor, a codec header, or padding.

**What it costs.** One round trip. The frame that reveals a move is never the
frame that completes it. Three challenges per three seconds is the ceiling for
any one address, so the most an unvalidated address can be made to receive is
114 bytes in that window — and to provoke even that, an attacker must deliver a
*fresh* authenticated frame, which means being on the path.

**The estimates are thrown away on a move.** The round-trip time and congestion
window were earned on the old path. Carrying a window earned on a fast path
onto a slow one is a burst the new path never agreed to carry, so
`RetransmitQueue::forget_path` resets both. Messages in flight stay in flight
and are retimed against the initial estimate, which is conservative — the first
thing that happens on a new path is a measurement, not a guess.

**What this does not defend against.** An attacker already on the path can
drop, delay, or forward traffic whatever this does, and validation does not
change that. What it removes is the ability to point the session at a **third
party** — an address the attacker does not control and cannot answer for.

**Not supported, and why.** A `Connection` does not follow a *server* that
moves: its socket is connected to one address, so a frame from anywhere else
never reaches it. The case that happens in practice is a client changing
address, and that is the one an `Endpoint` handles.

**The lookup is paid for out of a budget.** Routing on the address costs a hash
lookup; routing on the identifier alone costs an AEAD verification, and anyone
who can address the socket can ask for one by guessing a 32-bit value.

> **Amended by [D56](#d56--a-bound-that-counted-the-wrong-thing).** The
> sentence below saying "the cost of a collision is one extra verification"
> was true of one collision and applied to a bound that counted datagrams. An
> identifier can be worn by as many sessions as its owner chooses. Before
this change they had to guess the address too. The bound is
`MAX_MIGRATION_ATTEMPTS_PER_PEER` — see [D56](#d56--a-bound-that-counted-the-wrong-thing)
and [D58](#d58--a-bound-one-peer-could-spend-on-everybody-elses-behalf) for what
it counts and whose it is — and setting it to zero declines to follow peers at
all, for an
endpoint whose peers never move. [D32](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work)
bounds the other thing a stranger can make this endpoint spend; leaving this
one open while writing that record would not have been consistent.

**A defect found while checking this one.** The first version gave up on an
address permanently once its three challenges were spent. Three challenges lost
in a row is a bad minute on a path, not proof that nobody is there, and a peer
that really had moved would have been stranded for the life of the session. The
budget now refreshes when the attempt ages out.

## D48 — A frame that did not authenticate was being credited to the session

**Found while**: implementing D47, which needs to know whether a frame
authenticated in order to decide whether to challenge its source. That question
could not be asked: `Peer::ingest` mapped an authentication failure to
`Ingested::Nothing`, the same value it returns for an acknowledgement or a
duplicate — deliberately, so that a caller would not treat noise on a UDP port
as an error.

**The bug**: `Endpoint::route` then did this.

```rust
let ingested = entry.peer.ingest(...)?;

// Getting here means the frame authenticated, which is the first thing
// a peer does that an attacker completing handshakes never does. It is
// what keeps this session off the eviction list.
entry.spoke = true;
```

The comment is false. Getting there meant a frame had *arrived*, addressed
correctly. `spoke` is what the eviction order in
[D32](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work) uses to tell
a real peer from what a handshake flood leaves behind, and the whole argument
for it was that completing a handshake proves nothing while *authenticating a
frame afterwards* proves something. Any datagram with a well-formed header set
the flag.

**The consequence**: an attacker completing handshakes could mark every one of
its sessions as having spoken by following each with a single unauthenticated
datagram from the same socket — no spoofing, no keys. The eviction order then
falls through to age, oldest first, so the sessions dropped to make room would
have been the genuine long-lived ones. The defence was not merely bypassed, it
was inverted.

**Decision**: `Ingested::Rejected`, distinct from `Ingested::Nothing`, and a
route that returns on it before crediting anything. D47 needed the distinction
anyway; the bug is why it is a separate variant rather than a boolean returned
beside the old one.

**The test that did not test it.** `forged_frames.rs` forges a frame from a
captured datagram. The first version captured the quiet peer's *only*
datagram — its handshake — and flipped a byte in it. That frame has type
`HandshakeInit`, which the dispatcher turns away long before any session sees
it, so the test passed against the bug and against the fix alike. It only
showed up on the revert check that
[FIXING-A-BUG.md](FIXING-A-BUG.md) exists to insist on. The forgery now takes
the session identifier from the capture and writes a `Data` header of its own.

**A test that did not require the thing it was named for.** CI found this one,
on Windows, four commits later: `a_peer_that_changes_address_keeps_its_session`
reported zero moves while its exchange-after-the-move assertion passed. The
relay rebound the client to a second source port but let the first port go on
carrying replies, so the server could answer on the address it was supposed to
have left. The data frame from the new address is delivered by design (§5.8.3
step 1), the echo went back the old way, and the exchange succeeded with
nothing migrated. Only the move count noticed, and that raced. The relay now
drops the old mapping when it rebinds, as a real NAT does, so the exchange
itself fails without a migration — breaking `settle_probe` moves the failure
from the count to the exchange. The same flaw had already been found and fixed
in the *benchmark* relay, and written up in BENCHMARKS.md §10, before being
left in place here.

**And a flake, found by running the new tests thirty times instead of once.**
One migration test reported a failed migration about once in thirty runs. It
was not the protocol: the same failure rate appeared with the replay removed
entirely, and vanished when the connection did not go through a relay. A relay
is a network, `send` is unreliable, and a single send-then-receive at the end
of a test asserts the property *and* that no datagram was lost. The exchanges
that mean "this must still work" now retry against a deadline; the ones
measuring a failure still get one attempt, because retrying there only extends
how long you wait for nothing. Adding a `println!` to the relay made it stop
reproducing, which is the shape of a timing problem and was not taken as a
fix.

## D49 — Something to send, for a peer with nothing to say

**Question asked**: if a peer changes address, must it tell the other side?

**No, and it cannot.** The answer is short enough to state here: an
announcement is itself a datagram, and sending a datagram already carries the
address — as the source address the kernel observed, which is a measurement
rather than a claim. The field would add no capability. It is also usually
empty or wrong: a NAT re-creating a mapping changes nothing the host can see,
and a host behind CGNAT that announced its own address would announce
`10.x.x.x`. And announcing does not remove the work — MOBIKE (RFC 4555) has
`UPDATE_SA_ADDRESSES` and still requires a return-routability check afterwards.
Even for a planned handover, sending one frame from the new path pre-validates
it ([D47](#d47--a-session-follows-its-peer-but-only-after-being-shown)) and
works behind a NAT, which an announcement does not.

**The question turned up a real gap, though, and not the one it was about.**

A NAT maps an inside address to an outside one when something is sent out, and
forgets the mapping when nothing has been for a while. RFC 4787 REQ-5 asks for
at least two minutes; plenty of equipment does thirty seconds. Once the mapping
is gone, **inbound datagrams have nowhere to go, and nothing reports it**: both
ends hold a good session and one of them is simply unreachable.

This has nothing to do with migration and predates it. It costs nothing for a
peer that talks, because its own traffic refreshes the mapping. It breaks a
peer that connects and then mostly listens — a device waiting for commands —
which had no way to hold the door open.

**Decision**: a keep-alive, and a `PathChallenge` is what it sends.

That frame already exists, is authenticated, is 38 bytes, and is *answered* —
so one exchange refreshes the mapping in both directions rather than only the
one. No new frame type, no new parsing, nothing added to the wire format that
was not already there. SPEC §5.8.5 says a challenge may be sent to the address
already in use and that the answer changes nothing.

**Off by default.** The peer this protocol is for is often a battery-powered
sensor that wakes, reports a reading and sleeps, and waking it every fifteen
seconds to say nothing would be a poor trade made on its behalf. `set_keepalive`
turns it on where a session stays open through quiet periods.

**Measured from the last thing sent, not from the last keep-alive**, so a busy
session sends none at all. Every send path stamps the clock, including
retransmissions and queued fragments — a mapping is refreshed by any datagram,
not only an interesting one.

**A bug from getting that wrong.** The first version stamped the clock around
the call to `drive_retransmits` rather than inside its send closure. That
function runs on every pass through the loop and usually sends nothing, so the
clock always read "just now" and a keep-alive never came due. The test caught
it immediately, which is the entire argument for having written the test first.

**On a `Connection` it only runs inside `recv` or `flush`.** A `Connection` has
no thread of its own, so there is nowhere else for it to run. A program that
leaves one idle without reading from it sends nothing and wants an `Endpoint`,
whose `poll` drives it. This was nearly built for `Endpoint` alone, on the
reasoning that a peer wanting to idle is `Endpoint`-shaped. That was wrong:
the peer that needs a keep-alive most is behind a NAT and receive-only, which
is exactly `Connection`-shaped, and `pump` already computed a wake time as the
minimum of several deadlines — adding a third cost almost nothing.

**Not done here, and made later.** This does not itself detect a dead peer: an
unanswered keep-alive is not acted on, and a session with a departed peer stays
in the table until eviction or `disconnect` removes it. An idle timeout is a
separate decision with its own trade — how long to wait before declaring a peer
gone is not something a transport can pick for an application.

> **Superseded in part by [D51](#d51--giving-up-on-a-peer-and-the-bug-that-found).**
> `set_peer_timeout` makes that decision configurable, and D51 explains why it
> means little without the keep-alives decided here.

## D50 — One key does not last a whole session

**Problem**: a session used one key from its handshake to its end. With
migration ([D47](#d47--a-session-follows-its-peer-but-only-after-being-shown))
and keep-alives ([D49](#d49--something-to-send-for-a-peer-with-nothing-to-say))
now keeping sessions alive across address changes and quiet periods, "its end"
moved a long way out.

**Not a cryptographic necessity.** ChaCha20-Poly1305 is sound far past any
volume this protocol will put through one key, and the 64-bit counter will not
run out. This is about what one key is *worth*. The threat this project has
written down since D15 is a device in an attacker's hands: for pre-shared-key
mode, "extracting it from any one device compromises all sessions using it,
including recorded past ones". A key taken today should not decrypt traffic
recorded last week.

**Decision**: replace the key every 65,536 frames, deriving each from the last
with the Noise `REKEY` function, and **read which key a frame uses from the
sequence number already in its header**.

```
generation = sequence / REKEY_INTERVAL
```

That last part is the whole design. Nothing is signalled, nothing is
negotiated, there is no new frame type, and there is no round trip. Both sides
apply the same function to the same number, so **they cannot disagree** — which
is the failure mode that makes signalled rekeying unpleasant, because a
disagreement is a session that stops working for no visible reason.

The counter is not reset. It is the nonce, and each generation therefore covers
a disjoint span of nonce values — reuse is impossible by construction rather
than by care. Exhaustion at 2^64 still ends the session; replacing keys does
not lift that, and `Error::NonceExhausted` said otherwise until this change.

### The part that had to be got right

A frame's generation is read from a field in the clear, so anyone can claim any
generation. **Nothing may change until the tag verifies.** A receiver that
adopted a derived key before checking would throw away the key actually in use,
and a stranger who guessed a session identifier could end any session with one
datagram — a worse denial of service than the one the whole D32 bound exists to
prevent. A derived key is a candidate held in a local until the frame opens.

Deriving forward is also bounded, at 4 generations, because a forged sequence
number of 2^64 would otherwise buy 2^48 key derivations from one datagram.

The bound needed a test that could see it, and the first one could not: a frame
claiming a distant generation fails to open whether or not the bound exists,
because it was sealed under another key. Asserting `is_err()` tested nothing.
`Error::SequenceTooFarAhead` exists so the refusal can be told apart from a
failure to authenticate — the test asserts the reason, not the outcome.

**Two keys are kept, not one.** A frame reordered across a boundary must still
open. This is sufficient only because the replay window (64) is far narrower
than a generation (65,536), so a frame that passes the window cannot be more
than one generation behind; `spec_conformance.rs` asserts that relationship
rather than leaving it as a thing someone once knew.

**A skipped generation keeps no previous key.** Catching up across a gap of
more than 65,536 lost frames means the key for the generation just behind was
never derived. Holding none is right; deriving one to hold would widen the very
window this is closing.

### What it costs

**1,030 bytes of flash**, taking the `no_std` core from 22,578 to 23,608 bytes
— 22.0 KiB to 23.1 KiB, or 9% of a 256 KiB part either way. (23,852 since D67
wired the long-term secret's wiping back up, which cost 244 bytes.) Per frame
it is a
shift and a comparison; the derivation itself happens once in 65,536 frames and
is one ChaCha20 block.

That is the honest price. It is not nothing on a microcontroller, and it buys a
property that only matters if the device is physically taken — which is exactly
the threat the pre-shared-key mode has always been documented as weak against.

### What it does not do

It does not protect traffic sent after a compromise, and it does not help if
the long-term identity key is taken: that yields new sessions, not old ones.
It is forward secrecy *within* a session, added to the forward secrecy
*between* sessions the handshake already provides.

## D51 — Giving up on a peer, and the bug that found

**Problem**: a session whose peer had gone away stayed on file until eviction
needed the room. There was no way to be told, and no way to release it.

**The hard part is not the timer.** A peer that is alive and has nothing to say
is indistinguishable from one that has stopped existing. Silence is only
evidence when there was something to answer — which is what the keep-alives of
[D49](#d49--something-to-send-for-a-peer-with-nothing-to-say) provide. This is
the same shape as QUIC's idle timeout and its PING frames, and for the same
reason.

**Decision**: `set_peer_timeout(Option<Duration>)` on `Endpoint`, releasing the
session and raising `Event::PeerLost`. Off by default, and documented as
meaning little without `set_keepalive` — the pairing is stated rather than
enforced, because an idle timeout on its own is occasionally what a caller
wants and a transport that refused to configure one would be guessing on their
behalf.

**Only authenticated frames count as being heard**, the same rule and the same
reason as `spoke` in [D48](#d48--a-frame-that-did-not-authenticate-was-being-credited-to-the-session).
A timeout that any arriving datagram could postpone is a timeout a stranger can
veto: address the socket often enough and the session never expires. There is a
test that sprays forged frames from the peer's own address and requires the
session to expire on schedule anyway.

Not offered on `Connection`. Its `recv` already reports a timeout to the
caller, which is the same information arriving by the route the caller is
already watching.

### The bug this turned up

The first run of the test failed, and not because the timeout did not work.
The server thread had stopped:

```
SERVER STOPPED: Io(Os { code: 10054, kind: ConnectionReset,
                        message: "An existing connection was forcibly closed..." })
```

A UDP socket has no connection to reset. What happened is that the endpoint
sent a keep-alive to a peer that had gone, the machine answered with an ICMP
port-unreachable, and the kernel handed that back on the *next* socket call —
`WSAECONNRESET` on Windows, `ECONNREFUSED` on Linux for a connected socket. It
is a report about a datagram that was not delivered somewhere, which for a
datagram protocol is Tuesday.

`Endpoint::poll` treated it as fatal and returned `Err`. **One peer that had
gone away would stop the loop serving every other peer** — and the ordinary way
to write that loop, which every example in this repository uses, breaks on an
error. Keep-alives turn sending to a departed peer from a rarity into the
normal course of events, so the feature meant to notice dead peers was the
feature that made this reachable.

`is_stale_unreachable` now names the condition, `poll` continues past it, and
every one of the endpoint's twelve send sites goes through a `send_datagram`
helper that does the same. Reverting either half fails a test.

**Worth stating plainly**: this was reachable before keep-alives, through
acknowledgements and retransmissions to a peer that had vanished. It had simply
never been provoked, because nothing in the test suite kept sending to an
address that had stopped listening. A test written for one feature found a bug
in another, which is the argument for tests that use the thing rather than
tests that inspect it.

## D52 — The three mechanisms tested together, not one at a time

**Problem**: keep-alives ([D49](#d49--something-to-send-for-a-peer-with-nothing-to-say)),
address migration ([D47](#d47--a-session-follows-its-peer-but-only-after-being-shown))
and peer timeouts ([D51](#d51--giving-up-on-a-peer-and-the-bug-that-found)) were
each built and tested on their own. The case they exist for needs all three at
once, and nothing exercised that: a device connects, goes quiet, and has its
NAT mapping re-created on a different port while it is saying nothing. Nothing
in the application sends anything during it.

**Decision**: `tests/interaction.rs`, with a NAT model whose mapping is expired
on demand rather than after a fixed count of datagrams — a count is never
reached during an idle period, which is exactly the period that matters.

The session survives, follows the mapping exactly once, is not declared dead
on the way, and is usable afterwards without being re-established. Breaking
`settle_probe` fails it on the move; breaking `drive_liveness` fails its
negative half.

**The negative half is the more useful one.** Re-creating a mapping needs an
outbound datagram, because that is what a NAT does — the mapping appears when
something is sent through it. So a peer that goes quiet with **no keep-alive of
its own** can never reveal where it now is, whatever the server does. The
documented claim was that keep-alives are the job of the side behind the NAT;
the test holds it to that, and requires the honest outcome, which is that the
peer is given up on rather than held as a session that can never be written to.

**What the first attempt got wrong**: the harness comment claimed the NAT
rebound "on a timer rather than a datagram count", and the break check
disagreed — turning off the client's keep-alive failed the test on
*"the NAT never re-created its mapping; nothing was tested"* rather than on
anything about the session. The model was right about NATs and the comment was
wrong about the model, and the control assertion was hiding the real outcome
behind it. Both halves are now separate tests that say what they mean.

## D53 — Three things found by looking rather than by tripping over them

Five features went in one after another, and five defects came out of them —
every one found while building the next thing, none by looking. That is a
detection method, not a good one, so this is what a deliberate pass over the
same code turned up.

### A zero interval is a flood

`set_keepalive(Some(Duration::ZERO))` says "send if nothing has been sent for
no time", which is true on every pass of the loop. Measured: **1,123 datagrams
in 200 ms** at a single peer, from the endpoint's own socket, aimed at its own
peers. `set_peer_timeout(Some(Duration::ZERO))` says every session is overdue
the instant it is filed, and the endpoint releases each peer as it arrives —
which presents as a network fault rather than a configuration one.

Neither value is one anybody types. Both are what arithmetic on a
configuration file produces. `set_max_peers` has clamped zero to one since it
was written; these now have floors for the same reason, at 100 ms and 1 s,
each justified by what the setting is for rather than by taste: ten datagrams
a second cannot be maintaining a NAT mapping, and under a second there is
nothing to tell a dead peer from a slow one.

### A migration could orphan a session

`file` displaces whatever was already filed under `(address, session_id)`,
removing it from `peers` and `by_session` together. `settle_probe` inserted the
same key and discarded the return, so a peer moving onto an address where
another session already wore the same identifier left that session in both
tables with no route. Its traffic would then be handed to the session that took
its place, fail to open, and be dropped for ever, with no event to say so.

**Not demonstrated, and not reachable through the public API.** It needs a
32-bit identifier collision *and* the same address, and to arrange it
deliberately an attacker would have to receive at the victim's address, which
is already game over. It is fixed because the two paths disagreeing left the
table in a state nothing else in the file expects, not because anyone got there.
There is no test, and saying so is better than writing one that cannot fail.

### `Event::Sent` promised something it could not keep

Its documentation said the event arrives "once every fragment has been
acknowledged, or once one has been abandoned". A message still queued when its
peer is released by [D51](#d51--giving-up-on-a-peer-and-the-bug-that-found)'s
timeout — or by `disconnect` — gets neither. A caller keeping a table of
messages in flight would wait for an event that is never coming.

Fixed in the documentation rather than the code: `PeerLost` and `disconnect`
end the session and everything on it at once, and a `Sent` for each abandoned
message would only repeat what they already said. What was wrong was the
absolute promise, and it is now stated at both ends.

## D54 — The re-measurement that needed re-measuring

[D53](#d53--three-things-found-by-looking-rather-than-by-tripping-over-them)
argued that finding defects only while building the next feature is a poor
detection method. Three review passes were run instead — against the
documentation, against the benchmark, and against the protocol — and the
benchmark pass was aimed squarely at work that was one commit old.

It found that work wrong. This records what, because a correction buried in a
diff teaches nothing.

**The claim**: §5's rewrite said the fraction FECTP adds over a bare `sendto`
"did not move: 13% to 16% across all five, three protocol changes apart", and
took that as evidence that key replacement costs less than the harness can
resolve.

**What was wrong with it, in the order it matters.**

*The measurement never reaches the feature.* §5 sends `WARMUP + 40 × 500 =`
**20,050** frames on one connection. `REKEY_INTERVAL` is **65,536**. The key is
never replaced once. What is exercised is the divide-and-compare on every
frame, and nothing else — which is a shift and a comparison, on the order of a
nanosecond, against a harness that resolves about ±1 µs. The measurement is
roughly a thousand times too blunt to comment, and the sentence read as though
it had.

*The ratio is not stable.* Seven replications on one build put it between +13%
and +27%. The five values quoted were five draws from that. And ratio-stability
under load cannot mean what it was used for anyway: when the host slows, the
syscall and the userspace work dilate together, so the ratio is insensitive to
load **by construction** — it would sit still whether the fixed cost were zero
or half a microsecond.

*The 68% was two things added together.* The preamble said the baseline moved
68% "on the same machine on the same day". The 68% spans 7.6 µs to 12.8 µs, and
7.6 is the row §5 itself labels "an earlier session" — a different day and a
different build. The same-day span is **32%**. The commit message asserting
"nothing changed but how busy the machine was" and the table saying the runs
were "three protocol changes apart" cannot both be true of the same pair.

**And the row was mislabelled.** It said "framing + AEAD". It also contains a
Zstandard attempt that always fails — the payload is 1024 bytes and
`MIN_COMPRESS_SIZE` is 1024, so the probe is in the path 4 sends in every 36 at
2.86 µs each, about 0.32 µs amortised, a quarter of the figure. And it charges
FECTP for the other side's work: the raw arm sends to a socket that discards,
the FECTP arm to a peer that decrypts, on the same cores. Stopping both
receivers moves the difference from 7.6 µs to 3.9 µs.

**The rule that survives** is narrower than the one that was written, and is
still worth having: compare against a control measured in the same run, not
against a figure from another one. §2, §10's asymmetry table and §10's
rebinding row do that. Most of this file does not, and those sections are now
marked.

**What this says about the method.** The previous entry's lesson was that
tripping over defects is not a detection method. This one adds the obvious
corollary: neither is re-reading your own work an hour after writing it. The
benchmark pass reached a conclusion I had reached, checked whether the numbers
supported it, and found they did not — which is the thing I had not done.

## D55 — Two ways to stop an endpoint, found by asking what a stranger can do

The adversarial pass of [D54](#d54--the-re-measurement-that-needed-re-measuring)'s
review round found these. Both are pre-existing; neither was reachable by
anything in the test suite, because nothing in it was trying.

### One frame from one peer ended the loop for every peer

`Peer::ingest`'s fragment branch propagated a decode failure:

```rust
piece.truncate(written?);
```

`written` is `deliver(...)`, which refuses any codec header the receiver cannot
reverse. That `Err` left `ingest`, left `Endpoint::deliver`, left `route` and
`dispatch`, and was returned by `poll` — and **every loop in this repository,
including the example in the module documentation, exits on `Err`**.

Four lines away, the unfragmented path does the opposite on purpose, and says
why: *"A payload this peer coded in a way we cannot reverse is that peer's
problem, not a reason to stop serving everyone else."* The two paths had
disagreed since fragmentation was written.

The cheapest trigger needs no `compress` feature and no Zstandard: one `Data`
frame flagged `FRAGMENT | COMPRESSED`, carrying a codec header that promises
five bytes over a body of three. `Transform::None::reverse` refuses it. The
precondition is one completed handshake, which in public-key mode needs only
the endpoint's public key.

Now dropped like any other unusable payload. The test is in-crate because a
cooperating peer cannot produce the frame.

### `poll` did not bound its own duration

The caller's deadline was checked in exactly one place: the arm where the
socket read timed out. When a datagram arrived and produced no event, the loop
went round again with no deadline test — so `poll` returned when the sender
decided, not when the caller asked.

**Measured: `poll(50 ms)` took 3.7 seconds** under one thread sending 14-byte
datagrams with a version this protocol does not have. No key, no handshake, no
session — the floor of what anybody can send. Everything the application does
between polls waits for it: its own timers, its own sockets, its own shutdown.

The deadline is now checked on every path that goes round the loop. The
timeout-arm semantics are unchanged, including that a `poll(None)` still
reports `Idle` when a retransmission deadline wakes it.

**Worth noticing about the fix that came before it.** The `is_stale_unreachable`
arm added in [D51](#d51--giving-up-on-a-peer-and-the-bug-that-found) was a bare
`continue`, so it inherited the same defect and gave an ICMP storm the same
leverage. Adding a branch to a loop whose exit conditions you have not read is
how a bug spreads.

## D56 — A bound that counted the wrong thing

**Found by** the adversarial pass, and reproduced here before being believed.

`MAX_MIGRATIONS_PER_SECOND`, as it was then called, was introduced with
[D47](#d47--a-session-follows-its-peer-but-only-after-being-shown) to bound
what the identifier lookup can be made to cost. Its comment said "routing on
the identifier alone costs an AEAD verification", and D47 said "the cost of a
collision is one extra verification". Both are statements about *one*
collision, and both were attached to a budget spent **once per datagram**.

**The identifier is chosen by whoever opens the session.** Nothing stops one
peer putting the same value on all of its own — measured, 40 sessions from 40
source ports all wearing `0xDEADBEEF`, all resident, because the primary route
key is `(address, identifier)` and the addresses differ. The secondary index
that migration needs is keyed on the identifier alone, and `route` walked every
entry in it.

**And each entry costs more than a verification.** A frame's key follows from
its sequence number, which is in the clear, so a sequence forged four
generations ahead makes the receiver derive four keys before it can refuse the
frame: **0.898 µs to 4.444 µs** for a 30-byte frame.

**Measured**, 400 sessions sharing one identifier, flooded from one thread with
a forged sequence, against an established peer echoing on the side:

| | median round trip |
|---|---|
| identifier nobody wears (control, same table) | 39 µs |
| identifier all 400 wear | **78.5 ms** |

**Decision**: spend a token per candidate rather than per datagram, and stop
the walk at `MAX_CANDIDATES = 4`. The first makes the bound count the work it
is bounding. The second keeps one datagram from draining the budget at once,
and is generous: two sessions sharing a randomly chosen 32-bit identifier is
already a one-in-ten-thousand event across a full table.

**The cap has a cost, and the test pins it rather than the benefit.** A session
filed after the first four under one identifier cannot be found by this lookup,
so it cannot migrate. Reaching that needs a crowd already filed under the
identifier a newcomer then picks at random — about one in ten million per
session. The regression test asserts exactly that boundary: the first session
filed is reachable from a new address, the twelfth is not.

**Why the check is a boundary test and not the latency measurement.** The first
attempt at a guard compared round trips under load. It failed twice for
different reasons. Its control had one peer on file while its treatment had
four hundred, so it compared a crowded identifier and a large peer table at
once — the unmatched-control mistake
[D54](#d54--the-re-measurement-that-needed-re-measuring) had just finished
writing up. Matched, it passed, but only at a scale that took 92 seconds in
release and longer in the debug build CI uses; shrunk to fit, the signal
disappeared into the per-datagram cost of a large peer table, which is a
separate finding. The measurement is kept, as a measurement, and the check is
deterministic.

## D57 — One datagram in must not buy a stream out

**Found by** the adversarial pass, alongside
[D55](#d55--two-ways-to-stop-an-endpoint-found-by-asking-what-a-stranger-can-do)
and [D56](#d56--a-bound-that-counted-the-wrong-thing).

Reaching the peer table needs the endpoint's public key — public by design —
and one datagram. `accept_full` completes the responder half, answers, and
files the session, all without hearing back. **The source address on that
datagram is whatever the sender wrote**, so the session can be filed pointing
at an address that never asked for anything.

`drive_keepalives` then aimed a 38-byte challenge at `entry.addr` on every
interval, consulting neither `spoke` nor any probe state. One datagram in, a
stream out, at a target of the sender's choosing, for as long as the session
survived eviction. Measured, 7 unasked-for datagrams in 800 ms at a 100 ms
interval, and continuing.

This is the property `start_probe` is careful about and this path was not.
[D47](#d47--a-session-follows-its-peer-but-only-after-being-shown) caps
challenges to an unproved address at three per three seconds and prices it —
"at most 114 bytes in that window". `drive_keepalives` had no equivalent, on
addresses proved by even less.

**Decision**: keep-alives go only to peers something authenticated has been
heard from. `spoke` is already that proof and is already load-bearing — it is
what the eviction order of
[D32](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work) uses to
tell a real peer from what a flood leaves behind. An authenticated frame cannot
arrive unless the handshake response reached somebody holding the keys, so it
is proof the address can receive as well as proof the peer is real.

**What this costs.** Nothing that was working: a peer with a session it uses
has spoken by definition, and a peer that has only just connected has sent its
0-RTT payload or will speak before any keep-alive is due. What it removes is
keep-alives to sessions that have never said anything, which were never doing
their job — a NAT mapping the peer is not using does not need holding open.

**A note on where the flag came from.** `spoke` was added to bound a handshake
flood's memory. It turns out to be the right predicate here too, for the same
underlying reason: it is the cheapest thing a peer can do that a stranger
cannot fake. Reaching for it a second time is a sign the original framing was
right.

## D58 — A bound one peer could spend on everybody else's behalf

[D56](#d56--a-bound-that-counted-the-wrong-thing) made the migration budget
count the work it bounds. It did not ask **whose** budget it was, and the
adversarial pass had already said: one bucket, shared by the endpoint, spent
before anything authenticates.

**What that buys an attacker.** One session of its own, and frames naming that
session's identifier from a second port. The bucket empties, `route` returns
without trying any candidate, and **no peer at this endpoint can migrate at
all**. Paired with `set_peer_timeout` — the pairing
[D51](#d51--giving-up-on-a-peer-and-the-bug-that-found) recommends — a
migration that cannot complete becomes a lost session.

Measured: a peer whose frames arrived from a new address was not found while
another peer flooded the lookup, and was found once the budget moved.

**D56 made this worse before it was fixed.** Spending a token per candidate
rather than per datagram is right for bounding work, and it drains a shared
bucket up to four times faster per datagram. A fix that tightens one bound at
the expense of another is worth saying out loud.

**Decision**: the budget lives on the session, not the endpoint.
`MAX_MIGRATION_ATTEMPTS_PER_PEER` is 8 a second, per session, and a session out
of budget is *skipped* rather than ending the walk — one peer must not be able
to hide the others behind it.

The total stays bounded: [`MAX_PEERS`] sessions at eight attempts a second,
each costing a verification and up to four key derivations, is a few percent of
one core. What changes is who pays. An attacker emptying its own session's
allowance affects its own session.

**The name went with it.** `MAX_MIGRATIONS_PER_SECOND` on an `Endpoint` reads
as endpoint-wide, which is exactly what it must not be, so it is now
`MAX_MIGRATION_ATTEMPTS_PER_PEER` and `set_max_migration_attempts_per_peer`. A
name that misleads is the thing this review round has been finding all week.

**Three harness lessons, all from the same afternoon.**

The test failed intermittently in its *setup*: `open_with_id` sent one
handshake datagram and waited once, so eleven of twelve sessions would open and
the assertion that noticed was the one counting them. `Connection::connect`
retransmits; the helper did not. A harness that assumes one datagram survives
is the mistake FIXING-A-BUG.md already records about relays.

Then the whole suite started failing — in `concurrent.rs`, which this change
does not touch. `cargo test` runs test binaries in parallel, and the flood this
file spawns was a busy loop that never yielded, so it starved an unrelated test
in another binary into a five-second timeout. **A test that saturates a core
is a test that breaks other tests.** It now sends in bursts with a yield
between them, still thousands a second.

And a new session started with an *empty* budget, refilling at eight a second,
so a peer that moved within its first eighth of a second could not be found.
The bucket this replaced started full; the replacement did not, and only the
parallel run was slow enough to expose it. Sessions now start with a full
allowance, which is also the right answer on its own terms: a peer that moves
moments after connecting is not doing anything suspicious.

## D59 — What the documents were claiming

An audit of every document against the code, run as the third of
[D54](#d54--the-re-measurement-that-needed-re-measuring)'s review passes. It
found twenty things. Most were one line. Three were not.

### The front page said three features were absent, and two of them existed

The crate-level documentation — the first paragraph a reader sees on docs.rs —
said there was no congestion control and that address migration was absent.
Both had been built, one of them in this repository's own D24 and D41, the
other in D47.

This is the failure D30 already named in writing: *"'Not built: congestion
control' survived three commits after congestion control was built, and no
extractor catches that."* It was still there, having also collected a second
wrong entry since. The paragraph now says what is genuinely absent, points at
the two standing lists rather than being a third one, and says out loud that it
has been wrong before.

### The specification contradicted itself about the thing it had just specified

§3.3 said, normatively, *"address migration is not supported in version 1"*,
while §5.8 of the same document specified it in full with MUST and SHOULD.
§3.3 is what an implementer reads when deciding how to key a session table, so
the wrong half was the half that gets acted on. §10's "not specified in version
1" list carried the same claim, plus congestion control and ticket expiry —
three entries describing sections of the document they appear in. All date from
the initial commit; the sections that contradict them were added later and
nothing looked back.

`docs/USAGE.md` had the same defect in miniature: *"Sessions are bound to the
peer's address… loses its session and must reconnect"*, four lines above the
section headed "When a peer changes address" that explains how it is followed.

### A documented behaviour that was never true for half its inputs

The table of when compression is skipped said "under 1 KiB, no Zstandard" and
"already looks compressed — detected, not guessed". Both are consulted only in
the branch taken when *no transform is usable*. A declared `PayloadType` takes
the other branch, where the entropy stage runs whatever the size or the look of
the bytes. So a 64-byte typed payload is compressed and a 64-byte opaque one is
not, and the table said otherwise for as long as it has existed. Now stated as
what it is, including that it is the intent rather than an oversight.

### The rest

Two sections numbered §4.6, both cited by number. A test count 26 low, now
written with the command that produces it. "Four things are checked
mechanically" over a table of five. "Four modes" where there are three. "The
other two" where there is one other. `max_payload` quoted as 1186, which is the
plaintext-era figure — the current number is 1170 and `USAGE.md` had it right,
so two documents disagreed. A reference to `accept()`, which went with
`Listener` in D14. Two cross-references pointing at the wrong section, which
`check-links.py` cannot see because they are prose. A heading calling
congestion control missing over a body explaining why it exists. D49 saying an
idle timeout "is not made here" with no marker that D51 makes it. D15
describing a `Link` abstraction deleted in D46 and crossings that no longer
exist — its supersession banner scoped itself to a table and left the paragraph
standing.

And a doc comment I broke this week: `set_peer_timeout` had `set_max_peers`'s
whole documentation block above it, so rustdoc said the timeout sets a peer
limit and that "a limit of zero is treated as one". Inserting a method above an
existing one's documentation is invisible to `missing_docs`, because the item
*is* documented — with somebody else's words.

### What this says about the guards

The mechanical checks are good at what they cover and blind to prose.
`doc_snippets.rs` compiles every fenced Rust block; `api_reference.rs` pins the
constants; `spec_conformance.rs` pins the wire format; `check-links.py` follows
every link. Not one of them can read a sentence. Every finding above is a
sentence, and the ones that lasted longest were the ones in the places a reader
starts: the crate root, §3.3, the first table in a how-to.

## D60 — A guard that reads the lists

[D59](#d59--what-the-documents-were-claiming) ended by saying every one of its
twenty findings was a sentence, and that none of the mechanical guards can read
one. Two of those findings were the same failure, and it is a failure this
repository had already written down and then repeated:

> D30: *"'Not built: congestion control' survived three commits after
> congestion control was built, and no extractor catches that."*

It survived considerably longer than three commits, and address migration
joined it — both in the crate-level documentation, which is the first paragraph
docs.rs shows.

**Decision**: `.github/check-claims.py`, beside `check-links.py` in the guards
job. It reads the three standing lists that say something is absent — README's
"Not built", SPEC §10, and the gaps table — and refuses an entry when either:

1. README's **Working** list names the same thing. Two curated lists
   contradicting each other is the failure that actually happened, and seeing
   it needs no cleverness.
2. A **public item name** carries the same word. `congestion_window` and
   `set_max_migration_attempts_per_peer` are exactly the evidence that was
   sitting there while the lists said otherwise.

The second is fuzzy, so a match must be fixed or written into `ALLOWED` with a
reason. Silencing it costs a sentence, which is the design: the entries that
are already there explain why `path` in `PathChallenge` is not path MTU
discovery, and why `Close` being an assigned frame type does not mean close
semantics are defined.

**Verified the way anything here is verified.** The two claims that actually
survived were put back into SPEC §10, and the guard failed on both, by both
checks. Then they were taken out again.

**What it cannot do, said plainly.** It cannot see a document contradicting
itself in prose — SPEC §3.3 said address migration was not supported while §5.8
specified it, and no keyword check finds that. It cannot see a claim about
behaviour, like the compression table that was wrong for typed payloads. It
covers one class of failure, which is the class that recurred. The rest still
needs somebody to read.

## D61 — Two benchmark rows that were measuring the harness

The cheap half of [D54](#d54--the-re-measurement-that-needed-re-measuring)'s
list. Both are small fixes to the harness; both change a published number, and
one of them changes it in the direction that matters most.

### §4 charged TLS for 22 bytes of our own framing

The row read: TLS adds 48 protocol bytes a message against FECTP's 30, so 88
on the wire against 58.

The harness wrote the length prefix and the body as two `write_all` calls, and
rustls makes each one its own TLS record — a 5-byte header, a content-type byte
and a 16-byte tag apiece. Writing once, as any sender would, gives **26**. The
total is 66 against FECTP's 58, and **the gap is eight bytes rather than
thirty**.

This is the one section where FECTP looked clearly better on a number, and most
of the margin was the measurement. A benchmark's own author is the last person
who will notice that.

### §7 computed every row's break-even from one row's cost

`level_time` timed compression on `datasets::all()[2]` — the counters — once,
and the loop applied that pair of times to every dataset's byte counts. So each
row's "level 1 wins below" was its own byte saving over the *counters'* encode
cost.

For most rows the two are close enough that the answer was roughly right by
coincidence. For JSON it was not: JSON encodes about fourteen times faster, and
the row read **34 Mbps** where timing it properly reads **860 Mbps**. The
document singled that row out as "the exception worth noting" and reasoned
about why — an exception that did not exist.

Timed per dataset now. Every row that compresses at all wins at level 1 below
hundreds of megabits, which is what the section always concluded; it just had
one row arguing against itself.

### What both have in common

Neither is a mistake in the protocol, and neither would have been found by
running the benchmark again — it reproduces its own error perfectly. They were
found by asking what the code being timed actually does, which is a different
question from what the number says.

## D62 — The loop was charging every datagram for the whole peer table

The last of the adversarial pass's findings, and the only one left that was a
denial of service rather than a wrong number.

**An `Endpoint` is one socket and one loop.** Every pass of that loop drove the
retransmissions, the queues, the peer timeouts and the keep-alives, and then
walked the table three more times to work out when to wake. The loop goes round
**once per datagram received** — so each arriving datagram cost a walk of the
whole table, including datagrams rejected at the version check, which need no
key, no handshake and no session.

Measured, a burst of 4,000 such datagrams against an established peer's round
trip:

| sessions on file | round trip |
|---|---|
| almost none | 279 µs |
| 64 | **153 ms** |

**548× at 64 sessions**, and the table holds
[`MAX_PEERS`](#d32--a-strangers-handshake-is-bounded-in-memory-and-in-work) —
1,024 by default, and reachable by anyone holding the endpoint's public key,
which is public by design.

### The fix, and why it is not a timer wheel

All of that work is **time-driven**: it happens at a moment, not because a
datagram arrived. So the loop now keeps one `Option<Instant>` — the earliest
moment anything falls due — and runs the drives only when it has arrived.
Reading it replaces three table walks; the walk that recomputes it runs after a
drive pass, which is a few times a second at most.

A heap or a timer wheel would make the recompute `O(log n)` instead of `O(n)`.
It is not worth it here: the table is bounded at a thousand and the recompute
is bounded at a handful a second, so the difference is between negligible and
negligible — and a heap needs an invariant about stale entries when a deadline
moves, which is a new place for a bug. The cached instant only ever moves
*earlier* when something is added, and a deadline moving later is safe to
ignore: the loop wakes once for nothing and recomputes.

### The one drive that could not be gated

Queued fragments move when an acknowledgement frees window space, which is not
a moment the loop can predict. That pass is skipped in `O(1)` instead, on a
count of peers with something queued — recounted from the peers themselves at
the end of each pass, so the gate cannot drift out of step with what is
actually there.

### Result

| sessions on file | before | after |
|---|---|---|
| almost none | 279 µs | 281 µs |
| 64 | 153 ms | **303 µs** |

548× becomes 1.08×. Removing the gate fails the test.

**What was checked hardest.** Gating timers is exactly the change that makes
timing tests lie, so the five files that depend on a timer actually
firing — retransmission, keep-alives, peer timeouts, migration probes, and all
three together — were run fifteen times each. No failures. That is the evidence
that the deadlines are still reached, and it is worth more than the speed-up.

## D63 — A reliable send that reported delivery for a message it had given up on

Found by chasing a benchmark row, which is the second time injecting a network
condition has found a bug that lost messages while the suite was green.

**Problem.** Section 11's jitter table read **60 and 121 seconds** for 200
reliable messages, against 140 ms for the same row on a good run, on a path
that drops nothing. Chasing that found two faults in the sender.

The first is the one that matters. `Peer::drive_queue` drained the list of
abandoned message identifiers on every call, on the stated grounds that
"nothing else reads this". `Connection::flush` reads it — and calls
`drive_queue` first, so the record was struck off before flush could look.
**A reliable message that exhausted its retries was reported as delivered.**

Two tests covered the neighbourhood and neither covered this:
`flush_reports_messages_that_were_never_delivered` gives up after 300 ms and
leaves by its own deadline while the message is still in flight, which is a
different question with the same shape of answer; and
`a_fragmented_message_whose_fragment_never_arrives_is_reported` passes because
a queued message keeps the queue non-empty, so `drive_queue` reaches the branch
that uses the list rather than the one that returns early. What was uncovered
was exactly the middle: one unfragmented message, nothing queued behind it,
retries exhausted.

The second fault is why it took a minute to say anything at all. The verdict is
reached inside `pump`, which then had nothing left to wait for and blocked on
the caller's remaining deadline anyway; `flush` cannot re-check its own exit
condition until `pump` returns. The 60 seconds was the benchmark's flush
budget, not a property of the path. Three of them in one run made 181 seconds.

**Decision.** The identifiers stay where they are and keep being drained by
`drive_queue`, because that is the only thing that needs them — a caller
feeding out fragments has to know *which* piece went. What a caller needs to
**hear** is a count, so `Peer::abandoned_count` is kept separately, cleared by
`flush` at entry and read at exit.

The alternative was to stop draining the list and let `flush` consume it. That
was rejected because nothing else drains it: `Endpoint` never reads
`peer.abandoned` at all, so an endpoint that kept losing messages would have
grown the list for the life of the peer. That unbounded growth is the real
concern the original comment was reaching for, and it was right about the
concern and wrong about who reads the list. A `u32` cannot grow.

`pump` now returns as soon as a flush has nothing outstanding.

**What it costs.** Four bytes per peer, and one more piece of state that has to
be cleared in the right place — `flush` clears the count at entry, so two
concurrent flushes on one connection would confuse each other's counts. That
was already true of the list it replaces.

**What is still open.** A message is still occasionally abandoned on this
lossless path — about once in 180 rounds of 200 messages, and only when the
host is loaded. It happens after **1.3 seconds**, not the 11 the retry schedule
suggests, because the timeout is tuned to the path it has seen: with a smoothed
round trip near the [20 ms floor](#d21--the-first-retransmission-uses-the-measured-timeout), five
retries with exponential backoff are spent in 40 + 80 + 160 + 320 + 640 ms. A
sender that is not scheduled for 1.3 seconds gives up on a message that a
slower estimate would still be retrying.

**Since closed, and the asymmetry chosen deliberately.** `Event::Sent` was
raised only from a finished queue, so it fired for a message that needed
splitting and never for a single one. It now also fires, with `delivered`
false, for a single message the sender gave up on.

It does **not** fire for a single message that succeeded. The symmetric design
— an event per reliable message either way — was considered and rejected on
cost: `Endpoint::events` is an unbounded `VecDeque`, so a sender at rate whose
caller polls slowly would grow it without limit, and bounding it would mean
choosing which reports to drop. Failures are bounded by the number of messages
that can be outstanding; successes are not. So for a single message the absence
of an event is the success, and §5.5 asks only that the failure is never
silent.

A fragment that is given up on is deliberately not counted here, because its
queue reports the whole message when it finishes. Without that guard one failed
message becomes one report per fragment — measured at five reports for a
four-fragment message, and `an_abandoned_fragmented_message_is_reported_once`
exists because every other test passed with the guard removed.

Whether `MAX_RETRIES` of 5 is the right budget on a fast path is answered in
[D64](#d64--the-retry-budget-is-a-count-and-what-a-caller-wants-is-a-span-of-time):
the default stands, and it can now be replaced. It is worth stating what the current answer
means: **on a fast path this protocol abandons a reliable message after about
one and a third seconds of not being able to reach the peer.** That is a
reasonable answer for a sensor that will retry at the application layer and a
poor one for a file transfer. D64 made it configurable; the default is
unchanged, so that sentence still describes what an application gets if it says
nothing.

## D64 — The retry budget is a count, and what a caller wants is a span of time

**Problem.** `MAX_RETRIES` is 5, and five attempts buy wildly different amounts
of time depending on the path. Exponential backoff means the total is about
twice the last interval, and the last interval comes from the measured round
trip: near the 20 ms floor the whole budget is spent in **1.3 seconds**, while
from a cold `INITIAL_RTO_MS` of 200 it lasts about **eleven**. So the faster
the path a sender has learnt, the sooner it abandons a message — measured in
D63, where a loaded host lost one message in 180 rounds because it was not
scheduled for 1.3 seconds.

Worse, the knob a caller reaches for does not help. `flush(Duration)` says how
long *this call* will wait; it does not buy more attempts, so a sixty-second
flush still reports failure after 1.3 seconds of trying. Nothing in the API
could change that.

**Decision.** The count becomes settable — `Connection::set_max_retries` and
`Endpoint::set_max_retries`, the latter applying to peers already open as well
as those still to arrive. The default does not move.

A count rather than a duration, which is the more obvious API. A duration needs
a first-sent instant on every in-flight slot: eight bytes times
[`MAX_IN_FLIGHT`](#d24--the-send-window-answers-to-the-path-not-just-to-memory) is 256 bytes against a
session state of 1,414 with reliable delivery — nearly a fifth, for a knob most
callers will never touch. The count costs **eight** bytes per session, not the
one it looks like: `RetransmitQueue` is eight-byte aligned, so a `u8` field
pulls seven bytes of padding after it — measured at 1,048 before and 1,056
after. Still thirty-two times cheaper than the alternative, and "nearly a
fifth" still holds, but an entry about counting a memory cost carefully should
not have guessed at its own. The
documentation carries the conversion instead, on both setters and in API.md,
because the conversion is the part that surprised us.

The default stands because changing it would alter the behaviour of every
existing caller silently, and because 1.3 seconds is a defensible answer for
the sensor case this protocol is built around — a device that will retry at the
application layer would rather hear quickly.

**What it costs.** Eight bytes per session — a `u8` and the padding after it —
and a second way to say the same
thing: `MAX_RETRIES` remains a public constant and is now only the default.
`api_reference.rs` still pins it at 5, which is right — it is what an
implementation gets if it says nothing.

**What is still open.** Past five attempts the backoff stops doubling, because
the shift is capped so the interval cannot run away. Each further attempt
therefore adds at most `MAX_RTO_MS` — five seconds — rather than twice the
last. That makes the setting distinctly non-linear, and in the direction
opposite to the one this entry first claimed: on a fast path the backoff
saturates at `MIN_RTO_MS` shifted five times, 640 ms, nowhere near the five
second cap, so twelve attempts is **5.7 seconds** rather than the half a minute
stated here at first. Half a minute is what a cold path gives — 46 seconds,
because there the cap does bind. Measured by driving the queue to its verdict:
1,260 ms and 5,740 ms near the floor, 11,200 ms and 46,200 ms from cold.
That is a reasonable shape, but it means the setting is not linear in time and
a caller reasoning about it has to know the cap. A duration-based budget would
not have that wrinkle, and remains the better API for anyone willing to spend
the 256 bytes.

## D65 — Publishable, and not published until it has been audited

**Problem.** Both crates are ready to go to crates.io. `fectp-core` passes
`cargo publish --dry-run`; `fectp` passes everything a manifest can be checked
for and needs only `fectp-core` to exist on the index first. The work in
[RELEASING.md](RELEASING.md) is done. So the question is no longer whether it
*can* be published but whether it *should be*, now, unaudited.

The argument for going early is real. A version on the index is what bindings
pin to, what test vectors are written against, and what anyone reporting a bug
can name. [OTHER-LANGUAGES.md](OTHER-LANGUAGES.md) says as much: "a binding
pinned to an unversioned dependency has nothing to pin to". Publishing `0.1.0`
with the disclosure that already appears at the top of both crate READMEs would
be ordinary practice for a `0.x` crate.

**Decision.** Wait for the audit.

This is an encrypted transport. Publishing it is not the same as publishing a
parser: it puts a thing people can `cargo add` in front of them, and the
disclosure in a README is read by a fraction of the people who will run it. The
project's own ordering, written before the crates were ready and without this
decision in view, put an audit first for exactly that reason — and being ready
to publish is not new information about whether it is safe to.

**What it costs.** Naming it rather than leaving it to be discovered:

- **The name is not reserved.** `fectp` and `fectp-core` are unclaimed on
  crates.io, and nothing stops somebody else registering them while this waits.
  The usual answer is to publish a placeholder to hold the name, which is still
  publishing and is therefore not available under this decision.
- **Nothing downstream can start.** Bindings, test vectors and any dependent
  have no version to pin, so the three items after the audit in
  OTHER-LANGUAGES.md's list are all blocked behind one item rather than one.
- **No discoverability at all**, and no docs.rs page, which is where most
  people would read the API.

**What is still open.** What "audited" means here has not been defined, and it
should be before anyone goes looking for one. The surface is small — one
handshake pattern, three frame layouts, a replay window and a reassembly buffer
— and `protocol-adversary` has been over the parts that can be reviewed without
a specialist. What that pass cannot do is the cryptographic review: whether the
Noise usage is sound, whether the rekey construction is what it claims, and
whether the nonce and sequence discipline holds under every reachable state.
That is the thing being waited for, and it is worth writing down so the wait
ends on evidence rather than on patience running out.

## D66 — The handshake budget was three tenths spent before the host was counted

**Problem.** `handshake_loss.rs` failed about **one run in thirty**. Not a
regression, and not new — it was found because a commit went out while two
tests were red, which is its own lesson and is in FIXING-A-BUG.md's table now.

Instrumented, the failure is `Connection::connect` timing out at 5.02 s with
the relay having dropped **exactly the three opening frames it was told to**
and no more. Nothing was lost that should not have been. The retries simply did
not finish in time.

They should have had room. The backoff is linear at 250 ms, so three losses put
the fourth attempt at 1.5 s against a five-second budget — thirty per cent
spent, a margin of 3.3. But a desktop that has been idle runs two to three
times slow, which
[§9 of BENCHMARKS.md](BENCHMARKS.md#9-under-packet-loss) documents and
`cargo run --release --bin idle` reproduces on a loopback UDP echo with none of
this protocol in it. One observed success took **2.6 s where 1.5 was nominal**.
At 3.3 the margin was inside what this machine does to any measurement.

That is not only a test's problem. A real caller on a loaded host, losing three
opening frames, fails to connect for the same reason.

**Decision.** `HANDSHAKE_TIMEOUT` becomes ten seconds, and `Endpoint` gets
`set_handshake_attempts`.

[D26](#d26--every-way-of-connecting-has-the-same-timeout) decided this value was
fixed rather than configurable, "because nothing so far needs a different value
and a parameter that exists *just in case* is how the inconsistency started".
That reasoning has expired on its own terms — something does — but its shape is
kept. **No constructor gets an argument back.** The eight stay identical, which
is what D26 was protecting; what changes is the number they all share.

The setter is on `Endpoint` only, and it counts attempts rather than taking a
`Duration`. Both of those follow from the code rather than from preference. An
endpoint gives up after `HANDSHAKE_ATTEMPTS` on the same linear backoff and
consults no deadline at all, so a `Duration` would be converted to a count and
then report a budget nothing honours. And a `Connection` cannot have a setter
of any kind: its handshake is over before there is an object to call one on,
which is the same fact that put D26 where it did.

**What it costs.** A peer that is genuinely unreachable is reported in ten
seconds rather than five. That is the whole of it, and it is smaller than it
sounds — nothing waits the full budget unless there is nothing there to answer,
which is exactly the case where the caller has no better information to act on.
The two front ends are now asymmetric in a visible way: one has a knob and the
other has a constant. That asymmetry is in the code already; this makes it
legible rather than creating it.

**What is still open.** Doubling a margin is not the same as understanding it.
The margin is now 6.6, and the host effect behind the failure is measured at
two to three — so this is comfortable rather than principled, and a machine
five times slower than this one would be back where it started. The principled
fix is a schedule that adapts to what the path is doing, as the retransmission
timer already does for data. The handshake has no round-trip estimate to work
from, which is precisely why it uses a fixed schedule, and inventing one from a
single exchange is a different piece of work.

*Corrected after D80.* "Nothing was lost that should not have been" rested on
the relay's counter, which counted the drops it was told to make and nothing
else — and the relay read its socket in a loop of 25 ms timeouts, which on
Windows can take a datagram with it, uncounted. Re-measured with three lost
opening frames, 150 connects through each relay shape, interleaved: through
the old one 34 took over two seconds and one 5.31 s, which a five-second budget
would have failed, every one with the counter reporting exactly three drops;
through a relay that blocks, none took over 1.57 s. The delays came in steps of
one backoff interval — 2.54, 3.80, 5.31 s — which is a frame going missing and
being resent, not a host running slow, which would spread them. So the failure
this decision answered was mostly the harness. The host effect it also cited is
real and measured separately (`--bin idle`), and ten seconds stays; but the
margin of 3.3 was not what failed.

## D67 — The long-term secret was not being wiped, and nothing said so

**Problem.** Found while designing the C binding, which is the wrong place to
find it. `OTHER-LANGUAGES.md` warns that a binding exposing the secret puts it
somewhere `zeroize` cannot reach. Checking how much of that was already true in
Rust turned up something worse: **the long-term X25519 secret was not wiped
here either.**

`x25519-dalek` wipes `StaticSecret` on drop, but only under its `zeroize`
feature. That feature is on by default and was switched off by
`default-features = false` without being listed again:

```toml
x25519-dalek = { version = "2", default-features = false, features = ["static_secrets"] }
```

`cargo tree -e features` confirms only `static_secrets` reached it, and the
crate's source gates the destructor on exactly that feature. Nothing failed,
nothing warned: the type compiles either way and behaves identically until
somebody reads the freed memory.

`fectp::Identity` had the same hole for a different reason — it keeps its own
`[u8; 32]`, and a plain array has no destructor at all.

What makes this worth an entry rather than a one-line fix is what it sits
beside. The **session** keys were being wiped carefully: `CipherState` carries a
`Drop`, and it wipes the old key on rekey as well. `Keypair::generate` wipes the
temporary buffer it fills. The care was real and the coverage missed the one
secret that outlives every session and, recovered, forges every future
handshake to that endpoint.

**Decision.** Enable the feature, and give `Identity` a `Drop` that wipes its
copy.

**Demonstrated, not assumed.** `secret_wiping.rs` in both crates plants a
recognisable secret, drops the value, and reads the memory back. Before the
fix it printed the planted bytes verbatim — `a1 a2 a3 … be`, in order, at
offset 1. After it, zeros. The tests use `unsafe` to read a dropped value,
which is why they are integration tests rather than anything inside a crate
that carries `#![forbid(unsafe_code)]`; the memory belongs to the test's own
stack frame throughout and is never freed, so only the value in it has gone.

Asserting a trait bound instead — that `StaticSecret: ZeroizeOnDrop` — would
have been cheaper and would have proved less. x25519-dalek 2.0.1 uses the
deprecated `#[zeroize(drop)]`, which generates a destructor without
implementing that marker, so the bound that looks like the right one does not
hold even when the behaviour is correct.

**What it costs.** 244 bytes of flash, 23,608 to 23,852 — a fifth of one per
cent of a 256 KiB part. RAM is unchanged. Every figure quoting 23.1 KiB has
moved to 23.3.

**What is still open.** Wiping narrows a window; it does not close one. It does
nothing about the secret while it is in use, nothing about a copy the compiler
made before the wipe, and nothing about swap unless the pages are locked, which
they are not. `Identity::secret()` still hands out the raw bytes — that is what
lets a device store a key across resets, and a caller who copies them owns the
copy. The binding must not call it, which is what `OTHER-LANGUAGES.md` already
says and is now the only remaining path by which this secret leaves memory that
gets wiped.

## D68 — The C ABI binds the core, and the secret has no way out

**Problem.** Every other language reaches this protocol through a C ABI —
Python by `cffi`, Java by the FFM API, C and C++ directly — so that boundary is
written once and everything else sits on it.
[OTHER-LANGUAGES.md](OTHER-LANGUAGES.md) had already settled *what* to bind and
listed five things a wrapper breaks. What it had not done is any of it.

**Decision.** `crates/ffi`, fifteen functions over `fectp-core`, with the five
answered rather than repeated.

**The secret has no exit.** There is no call that reads a private key out of an
identity — absent, not discouraged. The core's `Keypair` has no accessor for it
either, so there is no path from the boundary to those bytes at all;
`fectp_identity_from_secret` goes the other way and wipes its own copy before
returning. This is the hazard that motivated D67 and it is the one worth
spending API shape on: a `bytes` in Python and a `byte[]` in Java cannot be
wiped, are copied by their runtime, and may reach swap.

**No panic escapes.** Unwinding out of an `extern "C"` function aborts the
process from Rust 1.81, which to a host language is the interpreter dying with
no traceback. Every entry point goes through `catch_unwind` and returns
`FECTP_ERR_PANIC`, including the ones that cannot fail — "cannot" is a claim
about today's code, and the cost of being wrong is the whole process.

**The caller owns every buffer.** Output goes where the caller says, at a
length it gave; a buffer too small is an error and not a truncation, and the
tests check that nothing is written to a refused one. The only things allocated
here are the four opaque handles, each with its own free.

**Consuming handles are nulled.** `read_response` and `write_response` take the
handle by pointer, free it, and write null back — on failure as well, because a
handshake cannot be retried from a half-read state. The double free that every
C binding eventually has is unreachable: the second call sees null and refuses.
Verified by removing the nulling and watching the test fail.

**Drift protection, half of it.** `header_matches.rs` holds the header's
declared names and the crate's `#[no_mangle]` exports to each other, and a
second test fails if any exported name mentions the secret. That closes the
half that drifts silently. It does **not** check signatures or semantics, and
no test in Rust can check that the header's prose describes what the function
does. Said here rather than left to be assumed.

**What it costs.** `#![forbid(unsafe_code)]` does not hold in this crate and
cannot: raw pointers, caller-chosen lengths and invisible lifetimes are what a
C ABI is. The safety argument becomes "the file is short, every `unsafe` block
is one of three shapes — borrow an input, borrow an output, take or give a
handle — and each states its assumption". That is weaker than the rest of the
workspace and is the price of the doorway.

**What is still open.** This is the session layer only. Retransmission,
congestion control, fragmentation and keep-alive live in `fectp`, and a caller
here does without them or builds them. That is the sans-IO trade, and D63 is
the reason to say it twice: the abandonment reporting a caller would have to
reimplement is the exact logic this project got wrong twice, and §5.5 of the
specification notes that such faults are **not observable by a conforming
receiver**. Test vectors — the step before bindings in this document's own
ordering — therefore cannot catch them. That gap is real and is not closed by
anything here.

## D69 — Two foreign callers over one boundary, and what the second one found

**Problem.** D68 built the C ABI and argued for it. It did not use it from
anywhere except Rust, and a binding written in Rust against a library built by
the same compiler cannot catch a wrong calling convention, a mistaken pointer
width, or a signature a foreign caller has to declare by hand. Those are the
faults a binding meets first.

**Decision.** Two bindings — `bindings/python` (11 tests) and
`bindings/typescript` (12) — both over the C ABI, both using the runtime's own
FFI rather than a native module. `ctypes` on one side, `koffi` on the other.
PyO3 and `napi-rs` were the obvious route and were not taken.

**Why not a native module.** A native module is a second boundary to audit, a
compiler needed at the far end, and a separate build per platform per runtime.
The C ABI is already written, already tested, and already the thing everything
else sits on. The benefit a native module buys is ergonomics for a *published*
package — `napi-rs` generates the `.d.ts` from the Rust signatures, so the
types cannot drift — and nothing is published until the audit (D65). When
something is, that is the good reason to revisit this.

**What it costs.** Every signature is declared by hand on both sides, and a
wrong one is wrong silently, sometimes only on one platform. The `.d.ts` is the
TypeScript source rather than a generated artefact, so it can drift from the C
header with nothing to catch it. `header_matches.rs` holds the header to the
`#[no_mangle]` exports; nothing holds either binding to the header.

**What the second caller found.** The two consuming functions take `void **`
out-parameters. `ctypes` passes `POINTER(c_void_p)` and the library's write
reaches the caller, so Python worked first time. `koffi` marshals a pointer
argument to a temporary unless its direction is declared, so the same call
returned a null session handle and every handshake failed at the same line —
with no error from the library, which had done exactly what it was asked. The
fix is `koffi.out` and `koffi.inout` in the signature.

This is the argument for two foreign callers rather than one, stated as a
measured thing rather than a principle: no Rust test can see it, the C header
is correct, the Python binding is correct, and one binding would not have found
it.

**The properties both bindings hold, and how each is shown.**

*The secret has no exit.* Neither can read a private key, because the ABI
exports no such call (D68). Both tests assert the **absence** — Python over
`dir()`, TypeScript over the whole prototype chain — because an absence is what
a future convenience method quietly ends, and a discouragement in a comment is
not a test.

*No double free.* The handle is given up before the consuming call, so a second
call sees nothing and throws. Verified by removing the give-up on both: each
suite goes from passing to the process dying, **exit code 127** on both
runtimes. That is the same crash, reached from two languages, and it is what
the check is worth.

*A moving collector changes nothing.* This is the first caller with one. The
binding holds an opaque pointer the runtime never owns and never relocates, and
a test drives a collection between sealing and opening on a live session. A
binding that had kept a pointer into anything the runtime owns would fail
there rather than where it was created.

**What is still open.** Everything D68 left open, unchanged: this is the
session layer only, and the abandonment reporting a caller would rebuild is the
logic this project got wrong twice and that no conforming receiver can observe
(§5.5). Neither binding is published, neither is audited, and the
`bindings/typescript` loader is Node-only — `Deno.dlopen` and `bun:ffi` would
replace one function, and neither has been run.

## D70 — Test vectors, and the two directions one file has to be checked in

**Problem.** §9 tells an independent implementer to validate the handshake
against an existing Noise library and to write §3 through §6 themselves. Those
are the layouts no library provides, and until now the only way to check them
was to run this code — which is the thing a second implementation exists to
avoid. [OTHER-LANGUAGES.md](OTHER-LANGUAGES.md) listed vectors as step 3 and
bindings as step 4, and the bindings were built first. Said plainly rather than
renumbered.

**Decision.** [test-vectors.txt](test-vectors.txt): fixed inputs and the exact
bytes this implementation produces, generated and checked by
`crates/fectp-core/tests/vectors.rs`, and in CI beside the other checks that
hold a document to the code.

**Not JSON.** Comments, `[name]`, and `key = value`. Somebody writing a FECTP
parser in C should not need a parser library to read the file that tells them
their parser is wrong. It is a dozen lines in any language.

**Both directions, because one is not enough.** Regenerating and comparing
catches this implementation drifting. It does not catch an encoder and a
decoder that are wrong in the same way, because they agree with each other and
the file was written by the encoder. So a second test replays the file: the
handshake frames go into a responder and an initiator that have never seen
them, and every data frame is sealed or opened by the session that comes out.
Everything it uses is read from the file — the static secrets, the recorded
ephemerals, the capability block — so nothing it checks comes from a compiled-in
constant, which is the position an outside implementer is in.

**The rekey vector costs 65,537 seals, twice a run.** About five seconds in a
debug build. Worth it: an implementation that never rekeys at all matches every
other vector in the file and fails that one.

**What no vector covers**, written into the file's own preamble because a list
of vectors invites the assumption that it is exhaustive:

- **Entropy stages.** Zstandard's output depends on its encoder's version and
  level. Pinning those bytes pins a dependency, not this protocol, so the
  structural transforms are pinned and the entropy stage is round-tripped.
- **Anything a receiver cannot observe.** §5.5 again, and D63: a sender that
  reports delivery wrongly produces byte-identical traffic. Vectors were the
  step *before* bindings in the original ordering, as though they subsumed that
  gap. They do not, and nothing does.
- **Correctness.** These are generated from this implementation, so they say
  what it produces. Only a reader of SPEC.md can say whether that is right.

**One finding worth keeping.** Verifying that the replay really reads the
file's ephemeral, changing the first byte of the recorded secret left the test
green — which reads as a hole. It was not: X25519 clamps a scalar, so the low
three bits of that byte never reach the wire. Byte ten failed immediately. The
file now says so, since an implementer will notice the same thing, and
FIXING-A-BUG.md has it as the mirror image of every other row there: when a
break produces no failure, ask whether the code discarded it before concluding
the test is weak.

## D71 — The handshake schedule learns the path, and cannot use it to give up sooner

**Problem.** [D66](#d66--the-handshake-budget-was-three-tenths-spent-before-the-host-was-counted)
doubled the handshake budget and said in its own closing paragraph that
doubling a margin is not the same as understanding it. The schedule was a fixed
linear backoff — 250 ms, then 500, then 750 — that knew nothing about the path
it was on. On loopback, where the round trip measured here is 24.6 ms, a lost
opening frame cost **300 ms**: an order of magnitude more than the path needs,
paid on every reconnect by the device this protocol is written for, the one that
wakes, reports a reading and sleeps.

**Decision.** `Endpoint` keeps what each address measured and schedules from it,
using `Rto` — the RFC 6298 estimator the data path has always used, unchanged.

**Measured.** Recovering from one lost opening frame, on a path whose round trip
measures about 24 ms. Median of three runs on an otherwise idle machine, because
the first attempt at this table was taken while a thirty-times loop was running
and read 30% high — the host effect D66 is about, met again while measuring the
fix for it:

| samples taken | recovery |
|---|---|
| none (cold) | 288 ms |
| one | 65 ms |
| five | 63 ms |
| twenty | 50 ms |

**4.4x on the first sample, 5.8x once settled.** Five samples are barely better
than one, which is worth saying rather than rounding away: RFC 6298's estimate
is `srtt + 4 x rttvar`, the first sample sets `rttvar` to half the round trip,
and this path's own jitter keeps the variation term from shrinking much after
that. The remaining 50 ms is about half path and half the 20 ms floor.

**Per address, never pooled.** What loopback measures says nothing about a
satellite link. An endpoint that averaged the two would abandon the slow peer at
the fast peer's pace, so the estimate is stored against the address it came from
and an address never seen before gets the cold schedule unchanged. Bounded at 64
addresses, oldest evicted, because the addresses come from whoever the caller
connects to.

**It survives the session.** The reconnect is the case worth having this for, so
what a handshake measured outlives the peer it produced. A test releases the
session and asserts the next handshake is still fast.

**It can only add attempts, never remove them.** This is the part that needed a
second floor. Four attempts on a measured 20 ms estimate are over in under two
tenths of a second, so the count alone would have an endpoint report an
unreachable peer **more than ten times sooner** than before — on a path that may
have merely stalled. So the give-up spends both: the attempts, *and* the wall
clock the cold schedule would have taken. Cold that is unchanged, and measured
against a socket that never answers it is 788 ms for two attempts, 2.55 s for
four and 9.09 s for eight. Warm, the same wall clock buys more attempts instead
of fewer.

That test is the one that mattered. The first version of it passed with the
floor removed, because its black-hole address had never been measured and so
took the cold schedule anyway. Breaking the floor is what exposed it; with a
path that was measured and *then* went silent, removing the floor gives up in
576 ms against 2.55 s.

**The consolation written here was also wrong, and took five days to notice.**
The sentence above used to end "— it was checking that estimates are not
pooled, which is worth checking and is not what its name claimed." It was not
checking that either. Pooling the estimates, so that loopback's measurement
governs an address never reached, leaves that test passing every time: the
floor spends the cold schedule's wall clock whatever the estimate says, so a
pooled endpoint gives up *later* rather than sooner — 3.1 s against 2.5 s
correct, both past the 1.4 s asserted. The floor was answering for a property
that had no test, and the record said the opposite because breaking the floor
was the only thing anyone had tried.

**What tests it now is when the attempts went out, not when the endpoint gave
up.** The black hole is read, purely to timestamp arrivals — the sender cannot
observe that — and the narrowest gap between two opening frames is the
assertion. Cold, they are 250, 500 and 750 ms apart, measured at 251 to 261 ms
for the first gap across seven runs including four under load. Pooled with
loopback, the same run spaces them 51 to 65 ms. The threshold is 200 ms, about
four times clear on either side, and it is a floor on a quantity a busy host
can only raise. Caught five times in five, against zero in five before.

**Karn's algorithm, and the limit it sets.** Only handshakes that completed
without a resend are sampled. Once an opening frame has been resent there is
nothing to say which attempt the reply answers — the frame goes out byte for
byte identical — and a sample from the wrong one skews the estimate. The data
path's queue already refuses ambiguous samples for the same reason.

This was written down here and tested nowhere, which a sweep that breaks each
mechanism of D71 separately found: removing the rule left the whole workspace
suite green. It compounds, which is why it earns a test rather than a note —
with the rule removed, the first round of dropped opening frames still recovers
in 74 ms, the second in 527 ms and the third in 5.04 s, because each bad sample
is taken from a wait the previous bad sample caused. With it, the same three
rounds are 70, 76 and 76 ms.
`a_lost_opening_frame_does_not_poison_what_the_path_measured` asserts the
second round, since the first is where the bad sample would be taken rather
than spent. Caught five times in five.

The consequence is worth stating because it is the residue of D66 rather than
its resolution: **a path slower than the cold schedule can never be measured.**
Its handshakes always resend, so they never yield a clean sample, so the
estimate never learns that the path is slow. What this decision fixes is a
schedule that was too slow for a fast path. A schedule that is too fast for a
slow path still needs `set_handshake_attempts`, and fixing it properly needs
something in the opening frame to tell one attempt from another — which is a
wire format change and is not this.

*Superseded in part by [D79](#d79--karns-other-half-a-slow-path-is-learned-without-touching-the-wire).*
The last sentence was wrong about what "properly" requires. Telling attempts
apart is one fix and does need the wire; the other half of Karn's own
algorithm — keep the backed-off timer until a clean sample arrives — does
not, and closes the residue for every path that completes inside the budget.
A path slower than the whole budget still fails, and still needs
`set_handshake_attempts`.

**`Connection` is untouched.** One blocking call with nothing before or after
it: there is nowhere to keep what a path measured and no second handshake to
spend it on. The asymmetry D66 made legible stays legible.

**Two things the tests taught, which the implementation did not.**

*An adapted schedule resends early sometimes, and that is the trade.* Settled on
a 25 ms path the estimate sits near the 20 ms floor, so jitter above it produces
a spurious resend — one extra datagram, no harm, and the same trade the data
path already makes with `MIN_RTO_MS`. It is worth stating because the first
version of these tests assumed one opening frame per handshake and broke on it.

*Loopback loses datagrams.* One warm-up handshake in fifteen runs lost its
opening frame for real, which shifted every later frame's index and made the
drop land on a handshake nothing was measuring. Naming the *n*th frame to throw
away looked simpler and was wrong; the relay now arms a one-shot drop, and a
trial where anything *else* went missing is repeated rather than believed.
`handshake_loss.rs` has said a relay is a network since it was written — the
same trap, met from a new direction.

*Re-measured after D80, and not reproduced.* 300 warm-up handshakes through a
relay of the old shape, with its 1 ms read timeout, and 300 through one that
blocks: none sent its opening frame twice, either way. The one in fifteen was
seen, and is left as seen; what caused it is not known, and it is no longer
evidence that loopback loses datagrams. The armed drop stays, because it is the
right design whatever the loss rate.

Both were found by running the file thirty times, which is the only reason they
were found before CI. Four runs in thirty failed, for these two reasons; the
redesign is thirty for thirty.

**Two stale things found while reading, corrected here.** `HANDSHAKE_ATTEMPTS`
documented the endpoint as giving up "a little after 1.5 s" on four attempts and
after 7 s on eight; measured, it is 2.55 s and 9.09 s. 1.5 s is when the fourth
frame is *sent*, which is the figure D66 correctly used for a different purpose
and which had been copied into a sentence about giving up. And
`exchange_handshake` still said an absent peer is reported "in five seconds"
after D66 made it ten.

## D72 — Miri on the C ABI, because the tests there cannot see a fault that changes no answer

**Problem.** An external security audit is not going to happen. That is a
constraint rather than a decision, and it leaves
[D65](#d65--publishable-and-not-published-until-it-has-been-audited) gating on a
condition nothing will satisfy. What it does not change is that the assurance
worth having can still be built, and the cheapest of it was missing.

`crates/ffi` is the only place in this workspace that cannot carry
`#![forbid(unsafe_code)]` — 668 lines with 48 `unsafe` sites, because raw
pointers and caller-chosen lengths are what a C ABI is (D68). Its six tests
check what the functions return. They cannot check whether getting there was
undefined behaviour.

**Decision.** CI runs `cargo miri test -p fectp-ffi --test c_abi`.

**Demonstrated, not assumed.** Building the input slice one byte too long and
then trimming it to the right length is undefined behaviour — `from_raw_parts`
requires the whole range to be valid — and every byte the code goes on to read
is in bounds, so nothing observable changes. All six tests pass. Miri stops at
`lib.rs:180` and calls it a dangling reference going beyond the bounds of its
allocation.

That is the argument for the job in one experiment: the fault is exactly the
shape a C ABI gets wrong, the existing tests are blind to it, and the tool is
not.

The first attempt at that experiment was worse and is worth recording. Reading
`len + 1` bytes *and using them* broke three tests immediately, because the
extra byte goes into the AEAD and authentication fails. A break that the tests
catch proves nothing about the tool. The demonstration needed a fault that was
undefined and silent, which took a second attempt.

**Pinned nightly.** `nightly-2026-09-15`, not plain `nightly`. The advisory job
(`audit.yml`) starting to fail with no code change is the whole point of it; a
Miri job doing the same is noise, because the cause is a toolchain this
repository did not choose. Bump the date deliberately.

**Scope, and what it is not.** The FFI crate only. Running the core's tests
under Miri would exercise `x25519-dalek` and `chacha20poly1305`'s internals
rather than anything written here, at a cost measured in minutes per run — 221
seconds for six FFI tests on this machine, and the crypto is far heavier. The
core is `forbid(unsafe_code)`; there is no undefined behaviour for Miri to find
in it that is this project's to fix.

And Miri is not an audit. It checks one class of fault — memory and aliasing
inside Rust's model — on one crate, along the paths six tests happen to take.
It says nothing about the protocol, the key schedule, or the resumption
handshake, which is where the risk actually is.

## D73 — What a formal model of resumption said, and the one thing it led to

**Problem.** An audit is not going to happen (D72), so the assurance has to be
built here. The highest-risk thing in the workspace is not the code that a
tool can check — it is the design nobody has checked at all. The full handshake
is standard `Noise_IK`, analysed symbolically in the literature and held to
`snow` by `interop.rs`. Resumption is standard `Noise_NNpsk0`, but **how FECTP
reaches it is not standard**: the pre-shared key is the resumption key of an
earlier `IK` handshake, named on the wire by a hash of itself, replaced from the
resumed handshake's own chaining key each time, and doubling as the configured
pre-shared key of §1.2.1. That composition is this project's own.

**Decision.** [`docs/formal/resumption.vp`](formal/resumption.vp), checked with
Verifpal 1.4.10, with every derivation transcribed from `resume.rs` and
`symmetric.rs` and the line it came from named.
[`docs/formal/README.md`](formal/README.md) has the results and, at more length
than the results, what the model cannot say.

**What it confirmed.** Five of seven queries pass, and the two that matter most
are among them. Leaking the stored resumption key after the exchange opens
neither the resumed session nor the next resumption key — so the forward
secrecy `resume.rs` claims holds, and one theft does not unroll the chain. The
0-RTT payload falls, in four steps, which is correct: it is encrypted before
any ephemeral has been mixed in and both the code and §4.8 say so. A query that
fails where the documentation says it should is worth as much as one that
passes.

**What it led to.** Verifpal reports non-injective agreement on message 1: the
responder contributes nothing before accepting it, so the same frame is
accepted twice. §4.6 already answers that — a ticket MUST be spent when
redeemed — so the model found no gap there. It derived independently *why* that
rule is load-bearing, which is worth having, because a MUST whose reason lives
only in a comment is a MUST somebody eventually relaxes.

But §1.2.1 exempts the configured pre-shared key from that rule, and must: a
responder that spent the key would refuse its peer's next connection. So in
pre-shared-key mode nothing answers the replay, and nothing said so.
[`resumption_replay.rs`](../crates/fectp/tests/resumption_replay.rs) measures
what follows.

**The finding, and its size.** A captured opening frame replayed in
pre-shared-key mode is accepted, and delivers its 0-RTT payload again. Each
copy takes a session, so a party that does **not** hold the key can make a
responder allocate them — which it otherwise cannot do at all, since it cannot
author a handshake.

It stops there, and the reason is a design decision that predates this.
`make_room` evicts by `(spoke, filed)`: the oldest peer that has never sent an
authenticated frame goes first. A session conjured from a replay never sends
one, because the attacker cannot. So the replays evict each other, and a peer
that has spoken survives any number of them. Measured at four times the table's
capacity, and verified by removing `spoke` from the eviction key and watching
the honest peer get evicted.

So the exposure is 0-RTT duplication in one mode, plus transient table pressure
the eviction order already contains. §4.9 now says both, because deriving them
from two correct sentences in separate sections is not the same as being told.

**Two corrections to my own reasoning, both caught by measuring.**

*The first test replayed from the same address and concluded the frame was
refused.* It was, but not for a reason that generalises: `repeat_handshake`
finds the route the first handshake left and resends the cached response.
Replaying from anywhere else is easier for an attacker, not harder, and that
version of the test was measuring a defence nobody was attacking.

*Then I expected the replays to evict legitimate peers, and wrote that down
before checking.* They do not, for the reason above. Reading the eviction key
would have said so; measuring it said so with a test that now fails if the key
changes.

**What this is not.** Verifpal exhausted its search at two sessions, which is
not a proof for unboundedly many; ProVerif and Tamarin are the tools for that
and neither is run here. The model says nothing about state, which is exactly
why the replay query fails against a protocol that is not replayable in its
default mode. It says nothing about the implementation, about timing, or about
`IK`, which it assumes rather than checks. It is one class of question, asked
of one handshake, by a tool with known limits, in a model this project wrote
about its own protocol — and an auditor's value is partly that none of those
things are true of them.

## D74 — Published unaudited, with the disclosure moved to where it is read

**Problem.** [D65](#d65--publishable-and-not-published-until-it-has-been-audited)
gated crates.io on an audit. No audit is going to happen — not deferred, not
sought and waiting: decided against. A gate whose condition can never be met is
not a gate, it is a permanent refusal wearing one, and D65 did not decide that.
So the decision has to be made again with what is actually true.

**Decision.** Publish. `0.1.0` of `fectp-core` and `fectp` go to crates.io, and
releases continue from there.

The argument against is in D65 and has not weakened: this is an encrypted
transport, publishing puts a thing people can `cargo add` in front of them, and
being unaudited is a real defect that being useful does not cancel. That
argument was made, it is recorded above, and the decision went the other way.
What follows from that is not to restate it but to make the thing it was
protecting against as small as possible.

**D65's own words are the design of the replacement.** It refused because "the
disclosure in a README is read by a fraction of the people who will run it".
That was correct, and it was an argument about *placement* rather than about
publishing. So the disclosure now sits in the two places a reader actually
meets before any README:

- **The crate description**, which is the line crates.io shows in search
  results and at the top of the crate page. Both now end "Not
  security-audited."
- **The crate-level documentation**, which is the first thing on docs.rs, as a
  rendered warning block rather than a sentence in a paragraph.

It says what is absent — no cryptographer has reviewed the handshake, the key
schedule or the replay window — and that none is coming, so a reader is not
left waiting for one. It then says what exists instead, because a bare "not
audited" invites the reader to assume nothing was done, and something was:
`#![forbid(unsafe_code)]` in the layers that can carry it, cross-validation
against `snow` in both handshake roles (`interop.rs`), a symbolic model of the
resumption handshake (D73), Miri over the C ABI (D72), published test vectors
(D70), and a specification written to be implemented from. That list is longer
than most unaudited transports can offer and it is still not an audit, which is
the sentence both crates carry.

**What does not change.** The name is claimed by publishing, which D65 listed
as a cost of waiting; that cost is now paid rather than incurred. `crates/ffi`,
`crates/bench` and `crates/footprint` stay `publish = false` — the C ABI
because it is `staticlib`/`cdylib` output nobody consumes from the index, the
other two because they are measurement rigs.

**What this decision is not.** It is not a claim that the protocol is sound.
Nothing in this repository establishes that, and D72 and D73 both say so in
their own terms. It is a decision that a `0.x` crate with an accurate, prominent
disclosure is a better thing to exist than a repository nobody can depend on,
taken with the counter-argument written down beside it.

## D75 — What an audit of the threat model found, including two things that were not true

**Problem.** [THREAT-MODEL.md](THREAT-MODEL.md) was written to say what this
protocol claims and what it does not. A document of claims written by the same
party that wrote the claims is worth less than it looks, so it was audited
against the code before being committed. Fourteen findings came back. Every one
was reproduced here before being acted on; two were defects rather than wording.

**`crates/fectp` did not forbid `unsafe`, and three documents said it did.**
The crate carried `#![warn(missing_docs)]` and nothing else. It contains no
`unsafe` today, so the property held by accident — which is exactly the state
that ends quietly. `#![forbid(unsafe_code)]` is now on it, and the crate built
unchanged, which is the evidence that the accident was real. The sentence was
in the crate documentation, in OTHER-LANGUAGES.md and in a CI comment.

**Resumption keys and configured pre-shared keys were never wiped.** SPEC §7
item 15 names them explicitly — "resumption keys and configured pre-shared keys
included" — and nothing implemented it. `ResumptionTicket` was `Copy`, which
makes a destructor impossible, and `Session` held a bare `[u8; 32]`. A
responder holds up to 256 tickets at once and a pre-shared-key endpoint holds
its configured key in one.

This is D67 again: that found the long-term X25519 secret unwiped, and this is
the rest of the same sentence. `Copy` is gone from `ResumptionTicket` — the
wrong derive for key material regardless, since it duplicates silently and
leaves copies nothing will ever wipe — and both it and `Session` now zeroize on
drop. Three call sites moved to `clone()`. Two tests read a dropped value's
bytes, as D67's do; both failed before the change and are verified by removing
each wipe in turn.

**Two things the document did not mention, and one number that was wrong about
the thing it measured.**

*A first contact's address is never validated.* Path validation (§5.8) is about
a session that **moves**. `accept_full` sends the reply to the source address
on message 1, files the session there and hands the 0-RTT payload up, none of
it waiting for that address to prove anything, and a UDP source address is
whatever the sender wrote. [D57](#d57--one-datagram-in-must-not-buy-a-stream-out)
settled the neighbouring case for keep-alives; `Endpoint::send` was not part of
it.

The audit called the application's answer "unbounded by anything here".
Measured, that is wrong for an unreliable send and an understatement for a
reliable one: `send` is capped at one frame by what the peer advertised, so it
cannot amplify past one datagram — but `send_reliable` of 64 KiB to an address
that never acknowledges turned **136 bytes in into 28,870 bytes out over twelve
seconds**, a factor of 212, because retransmission keeps trying. The guidance
that follows is about the application's shape, not the protocol's, and is in
the threat model.

*The compression side channel was absent.* With coding on — by default at 32
bytes, and Zstandard at 1024 with the feature — a frame's length follows the
payload's *content*. SPEC §6.5 and D6 both treat per-payload independence as a
security property; the threat model said nothing about compression at all.

**Eleven citation and precision errors**, each verified and corrected: the
replay window is specified in §5.1 and not §5.2; the memory bounds are not in
§8, and the constant that answers "a peer cannot force unbounded memory" is
`MAX_REASSEMBLIES`, not the send-side `MAX_QUEUED`; `forged_frames.rs` is about
crediting rather than confidentiality and was cited for both; the peer and
handshake-rate limits are defaults a caller can raise; the event queue is
unbounded, though only the local application grows it; `Identity::secret` exists
on the Rust front end, so "no binding can leak a private key" needed its scope
said; the reply's malleable set is eight bytes and four bits of a ninth, not
nine bytes; `Instant` cannot step backwards, so the assumption about clocks
named a failure that cannot happen and missed the one that can, which is
suspend; and the dependency count fell from six to five when `subtle` was
removed for being declared and never called — a crypto crate declaring it reads
as a claim to do constant-time work of its own, and this one does none.

**The C ABI's size is now a counted claim.** It was stated as "668 lines with
48 `unsafe` sites" in two documents. 668 went stale the day it was written, by
the commit that the same sentence cites. 48 is what `grep -c unsafe` returns
and includes four lines of prose and a lint attribute. The real numbers are 673
lines and 34 `unsafe` blocks — and 34, not the 28 a first recount gave, because
`grep -c` counts lines and three lines hold two blocks each.

`check-claims.py` now counts both, the way it counts `expect` sites (D64's
successor mechanism). Adding it exposed a defect in the guard itself: it read
numbers spelled as words and not as digits, so it reported "says 34 … the
source has 34" as a disagreement. A guard whose failure message contradicts
itself teaches the reader to disbelieve the next one, so that is fixed too, and
the new claim is verified by drifting it.

**What the audit confirmed**, which is most of the document: every cited test
function exists and tests what its row claims, every decision record supports
what is drawn from it, every SPEC section says what is attributed to it, every
numeric constant matches, padding really is off by default, and no code in this
repository does a constant-time comparison — the one secret-adjacent byte
compare written here is a path-challenge token, which is consistent with the
confession rather than a counterexample to it.

## D76 — The long-term key became a trait, so a secure element can hold it

**Problem.** The gaps table has carried this row since it was written, and its
own note says why it is the one worth closing: *"Relevant on exactly the
microcontrollers this protocol targets."* `Keypair::from_secret` takes the raw
32 bytes and the handshake performs its own Diffie-Hellman, so a secure element
or HSM that never releases the key — which is the entire reason to have one —
could not be used at all. A device that wakes, reports a reading and sleeps is
also a device somebody can pick up, and its long-term identity sitting in flash
is the thing that makes stealing it worthwhile.

**Decision.** `StaticKey`: two methods, `public()` and a fallible `dh()`. That
is everything this protocol does with a long-term private key, and an element
can do both without handing anything over. `Keypair` implements it; so does
`&T` for any `T` that does.

**Static keys only, and that is deliberate.** Ephemerals stay `Keypair`s. An
ephemeral is generated per handshake and discarded, so hardware would protect
one session's forward secrecy; the static key is the identity, and losing it is
permanent impersonation. The narrower interface is also the one an element is
likeliest to offer.

**The `dh` an element performs can fail, and a `Keypair`'s cannot.** That
asymmetry is the whole of what the trait adds beyond indirection. A device can
be busy, locked or unplugged, and every caller of this handshake was written
against an operation with no failure case. `Error::KeyUnavailable` is new;
`Error` is `#[non_exhaustive]`, so adding it breaks nobody.

**Borrowing rather than giving.** `impl<T: StaticKey> StaticKey for &T` exists
because ownership was wrong the first time round: a handshake owns its key for
its duration, which suits a `Keypair` and not a device. An element is owned by
the application, outlives any handshake, and gets asked other things — a health
check, an unlock, a call count. Found while writing the third test, which could
not read the element's call counter because the handshake had consumed it.

**What it costs.** Fifty bytes of flash, 23,896 to 23,946, which is the error
paths a fallible operation needs. Measured on the linked image, both halves of
the subtraction taken fresh.

**One published API broke.** `Initiator` and `Responder` are now generic with a
default type parameter, so `Initiator` still means `Initiator<Keypair>` and
every value-level caller is unchanged. `Initiator::OVERHEAD` is not: an
associated constant cannot infer a parameter it does not depend on.
`INITIATOR_OVERHEAD` and `RESPONDER_OVERHEAD` are free constants with the same
values, and `Initiator::<Keypair>::OVERHEAD` also works.

This is the first exercise of the `0.x` latitude that
[RELEASING.md](RELEASING.md) wrote down two days ago, and it is the shape that
document predicted: the Rust API moved and the wire did not. The test vectors
pass unchanged and `interop.rs` still agrees with `snow` in both roles, which is
what makes "the wire did not move" a measurement rather than an intention.

**What is still not possible.** `Endpoint` and `Connection` stay on `Keypair`.
The std front end would need a type parameter threaded through the peer table
and the event loop, and the case this closes is the constrained one, which uses
`fectp-core` directly — `crates/footprint` is that case and is what the fifty
bytes were measured on. Worth stating rather than leaving a reader to discover
that the trait exists and the front end cannot reach it.

## D77 — rustfmt, taken whole rather than tuned

**Problem.** The repository was in the worst of the three available states: it
did not run `rustfmt`, and it did not say that it did not. Sixty-one files
differed from the default output, so anyone arriving and typing `cargo fmt` out
of habit produced a diff touching most of the codebase.

**Decision.** Adopt it, with no `rustfmt.toml`.

**Tuning was measured before being rejected.** The obvious middle path is to
configure rustfmt towards the existing style and get the tool's benefit without
rewriting anything. It does not work here:

| configuration | differing hunks |
|---|---|
| defaults | 332 |
| `chain_width`/`fn_call_width` = 70 | 310 |
| `chain_width`/`fn_call_width` = 80 | 443 |
| `use_small_heuristics = "Max"` | 613 |
| `use_small_heuristics = "Off"` | 624 |

Seven per cent at best, and most settings make it worse. The reason is
structural rather than a matter of finding the right number: this codebase's
line breaks were chosen sentence by sentence for what reads well, and rustfmt's
only lever is a character count. There is no width that agrees with a judgement
made per line.

So the choice was the real one — take the official style whole, or write down
that the project does not use it. Rust has a style guide arrived at through its
own RFC process and owned by a style team, and rustfmt's thin configuration is
deliberate for the same reason `gofmt` has none: the value is in everyone using
the same one, not in it being the best one. Half-adopting it gets neither.

**Against, and recorded because it was the standing recommendation until the
decision went the other way.** Some of what it does is worse to read — a 55
character line becomes four because the *chain* exceeds 60 even though the line
is well under 100. The codebase was already internally consistent, so this
fixes no inconsistency; it replaces one consistent style with another. And the
contributor count is one, which is the condition under which a formatter earns
least.

**What answers the `git blame` cost.** `.git-blame-ignore-revs`, naming the
reformat commit. GitHub honours it without being asked and `git config
blame.ignoreRevsFile .git-blame-ignore-revs` does the same locally. Checked:
blame on a line rustfmt moved reports D76's commit, not the reformat.

**The excluded crates were formatted through their own manifests.**
`cargo fmt --all` covers the workspace, and `crates/footprint` and `fuzz` are
not in it. That is the hole which let a fuzz target sit uncompiled for four
days the previous week, met a second time in a different tool one week later —
which is the argument for the CI job checking all three rather than the one.

**Verified rather than assumed.** A reformat that changed behaviour would
change it silently, so: the full suite, clippy at every feature combination,
MSRV 1.85, both bindings, the test vectors byte-identical, `interop.rs` still
agreeing with `snow` in both roles, and the linked `thumbv7em` image at 23,982
bytes — the same number as before.

## D78 — The std front ends take an element too, without breaking the API

[D76](#d76--the-long-term-key-became-a-trait-so-a-secure-element-can-hold-it)
gave `fectp-core` a `StaticKey` seam and stopped there, and its own commit
message said so: "Endpoint and Connection stay on Keypair". That served the
case which motivated it — a constrained device linking the core directly — and
left the commoner one unserved. A server holding its identity in an HSM is the
ordinary reason to want key isolation, and it reaches this protocol through
`Endpoint`.

Worse than unserved: still described as impossible. README and USAGE.md both
said a secure element "cannot be used without a change to `fectp-core`" and
both still said it the day after that change landed. D76 edited README — two
numbers, the test count and the flash figure — and walked past the row that
was the reason for the work. Corrected here, along with the gaps row itself,
which claimed the std API "would need the parameter threaded through the peer
table and the event loop". It does not, which is most of what this record is
about.

**`SharedKey` is one type erasure at the front door.** `Initiator<S>` and
`Responder<S>` are generic, so threading a parameter through `Endpoint` would
make `Endpoint<S>` generic too, and then `Peer`, the handshake table, every
signature that names one, and every caller's type annotation. That is the
"threaded through the peer table and the event loop" the gaps row feared, and
it is avoidable: `SharedKey` wraps an `Arc<dyn StaticKey + Send + Sync>` and
implements `StaticKey` itself, so `Endpoint` names exactly one concrete type
and stays exactly as generic as it was — not at all.

**Nothing published broke, which was a requirement rather than a hope.** D76
broke one thing, `Initiator::OVERHEAD`, and one is the budget for a 0.x line
that has published twice in four days. `Endpoint::bind` still takes an
`Identity` and converts; `public_key()` still returns `Option<&PublicKey>`,
which is why `SharedKey` caches the public half rather than asking the trait —
the trait returns a value and that signature returns a reference. Caching is
also what an element wants: a chip on a bus, asked the same question on every
frame, is a cost for nothing.

**The `Arc` is shared, not taken, and that came from D76's third test.** D76
learned the same lesson one layer down and wrote `impl StaticKey for &T`
because a handshake that owns its key cannot be asked anything else. At this
layer an `Endpoint` outlives many handshakes and a reference would need a
lifetime on the type, so the sharing is an `Arc` instead. The application keeps
its device — for a health check, an unlock, a rotation — and a test asserts the
handle still works after the endpoint is dropped.

**Both doors take the same thing, because at first they did not.** The two
entry points were written minutes apart and one took an `Arc`, the other a
`&SharedKey`. Both compiled. Both are for the same idea, and a caller who had
built the wrong one of the two had to find that out. They now take
`impl Into<SharedKey>`, which accepts an `Arc<T>` of a concrete element, a
`SharedKey`, or an `Identity`, and a test calls each of the three on each door
— a property that is otherwise checked by nobody, since it is about what
compiles.

**`StaticKey`, `DHLEN` and `ProtocolError` are re-exported from `fectp`.**
Found by writing the example: the doctest would not compile, because a crate
that depends on `fectp` alone could not name the trait it was being told to
implement, nor the error type that trait returns. `fectp::Error::Protocol`
already carried `fectp_core::Error` through the public API, so the type was
reachable and unnameable. `Keypair` is deliberately left out — `Identity` is
this crate's key type and a second name for it is how the two get confused.

**Two calls per handshake, per side, and that is asserted rather than assumed.**
`IK` uses the responder's static key for both `es` and `ss` while reading
message 1, and the initiator's for `ss` and `se`. The test that pins this was
written expecting one call and was wrong. On a device where a call is a round
trip over a bus the count is the cost, so a change that added a third should
not pass quietly.

**What it costs everyone else.** One `Arc` allocation per endpoint, not per
handshake, and a vtable call in place of a direct one for two Diffie-Hellman
operations per handshake — beside an X25519 that is four orders of magnitude
larger. Not measured, because the ratio is not close enough to be worth a
benchmark; stated so the claim is not mistaken for one.

**The wire did not move, measured rather than intended.** The test vectors pass
untouched and `interop.rs` still agrees with `snow` in both roles. `fectp-core`
is not touched by this at all, so the `no_std` footprint is unchanged and the
fuzz targets, which bind only the core, cannot be affected.

**The claims guard was wrong about what the API provides, and this is what
found it.** Rewording the gaps row to name the C ABI made it report that the
public API "has c in an item name". It does not. The check splits an identifier
before every capital, which is right for `PublicKey` and shreds
`CODEC_I16_DELTA` into its letters; almost the whole alphabet was in the set of
words a claim must not use. Any claim containing a one-letter word had been
unreportable-by-being-always-reported since the check was written. Splitting on
a lowercase-to-uppercase boundary instead fixes it, and the set gained words it
had been losing — `i16` was one. Checked both directions: no single letters
remain, and a deliberately false entry in README's "Not built" list is still
caught.

## D79 — Karn's other half: a slow path is learned without touching the wire

**Problem.** [D71](#d71--the-handshake-schedule-learns-the-path-and-cannot-use-it-to-give-up-sooner)
left a residue it named itself: on a path slower than the cold schedule's first
wait, every handshake resends, a resent handshake is never sampled, and so the
path is never measured. Measured on a path 400 ms slower than loopback: every
handshake of seven sent its opening frame exactly twice, in each of six runs.
D71 said fixing it needed the wire. That was half right.

**Karn's algorithm has two halves, and this implemented one.** The first is the
rule D71 applies — a reply that may answer any of several attempts is not a
sample. The second is what makes the first survivable: keep the backed-off
timer until a clean sample arrives, so the next exchange waits long enough to
produce one. Without it, a path that is slow enough to always retransmit is a
path that is never learned, which is exactly the residue. Telling attempts
apart on the wire is a different fix, and it would need a new wire version —
the message-1 header is the Noise prologue byte for byte, sequence field
included, so marking a resend breaks the transcript with every version-1 peer.

**What a resent reply does say.** Not which attempt it answers, but two bounds
that hold whichever it was: the round trip was no longer than the time since
the first attempt, and no shorter than the time since the last. The first
bound, doubled, becomes a floor on the next handshake's *first* wait for that
address. The next handshake is then answered before it resends, yields a clean
sample, and the sample clears the floor. Measured on the same 400 ms path:
single-frame handshakes from the second one on, and the test asserts at least
three in four after the third.

**The floor applies to the first wait only.** Its job is to give the first
attempt time to be answered. Once that wait passes without a reply the attempt
is lost rather than slow, and stretching every later interval would multiply
the time to give up on a path that has since died.

**An ordinary loss must not look like slowness.** On a measured fast path a
lost opening frame also produces a resent handshake, and recording a floor for
it would lengthen every later handshake on any lossy path — the compounding
D71's Karn test exists to stop, arriving by a different door. So if the path
has an estimate and the reply came within one timeout of the latest attempt,
the estimate explains everything seen and nothing is recorded. That branch is
load-bearing: removing it fails
`a_lost_opening_frame_does_not_poison_what_the_path_measured` five times in
five. Removing the floor altogether fails
`a_path_slower_than_the_cold_schedule_is_learned` five in five, with every
handshake at two frames.

**The wire did not move.** The vectors pass untouched and `interop.rs` still
agrees with `snow` in both roles. `fectp-core` is unchanged; this is the path
table in `Endpoint`, which now holds an optional estimate and an optional floor
per address instead of an estimate alone.

**The test harness was losing datagrams, and that was most of what this file
had called loopback losing them.** The first version of the new test failed
intermittently with whole handshakes lost, and did so on the old code as well.
Counting at every hop found the relay: it read its socket in a loop of short
timeouts, and with nothing behind it but an echo it received 81 to 98 per cent
of what it was sent, 47 to 98 once replies were held back. Two plain sockets
with the same timeouts lost well under one per cent, and blocking reads lost
none in 1,800, so it is the combination and not the timeout alone — what in the
combination was not pinned down. Rebuilt to block, the relay lost none in 720.

**Two things this found and did not fix.**

- *An `Endpoint` polled with short timeouts loses some datagrams on Windows.*
  Two endpoints on loopback, no relay, 300 unreliable messages each: with the
  receiver polling at 2 ms, 0, 2 and 10 were lost in three runs; at 25 ms, 1
  and 0; at 100 ms, none. `poll` waits by setting a read timeout and reading,
  every iteration. Measured on one machine only, and not yet on Linux or macOS;
  whether it is Windows, this machine, or the endpoint is the next question,
  and the answer decides whether it belongs in the gaps table.
  *Answered in [D80](#d80--on-windows-nothing-waits-by-reading): Windows, and
  fixed.*
- *`keepalive.rs` fails about one run in twelve, before this change as well as
  after.* Its NAT emulator reads in a loop of 10 ms timeouts, which is the
  shape the old relay had.

## D80 — On Windows, nothing waits by reading

**Problem.** [D79](#d79--karns-other-half-a-slow-path-is-learned-without-touching-the-wire)
found an `Endpoint` losing datagrams on loopback when polled with short
timeouts. Taken further, it was worse than it looked there: polled every 10 ms
against a peer sending every 13 ms, an endpoint delivered 831 and 796 of 1,000.
Nothing was on the path. The socket and the protocol agreed on every count —
nothing arrived and was then dropped — so it was the read.

**The cause is the timed read itself, on Windows, on an unconnected socket.**
`poll` waits by setting a read timeout and reading. A datagram that arrives as
that timeout expires is neither returned nor left queued; the Winsock
documentation warns that after a timed-out receive "the socket state is
indeterminate". Isolated with plain sockets and none of this crate: waiting by
reading, with timeouts of 1 to 12 ms against a sender every 13 ms, lost 62 of
4,800, and blocking reads with no timeout lost none of 1,800. A *connected*
socket did not do it — none in 1,200 where an unconnected one lost nine under
the same conditions — which is why `Connection`, whose client socket is
connected, showed no loss in 4,200 datagrams across fourteen combinations of
timeout and send rate, and is not changed here.

**Waiting by peeking loses nothing, because a peek takes nothing.** The same
plain-socket runs, peeking with the timeout and reading only once something is
there: none of 4,800 lost. Every other error a peek reports is passed to the
read to consume — Windows queues an oversized datagram and a port-unreachable
report ahead of the data, and a peek leaves each there and reports it again, so
peeking alone would let one oversized datagram from anyone stop every later
wait. Both were measured before the rule was written.

**But a peek is slow, so the read goes first.** With data already queued, a
read cost 0.45 µs and a peek then a read 1.9 µs; the peek itself is the slow
call, not the copy. Peeking before every read would have quadrupled the receive
syscall cost on the path this protocol exists to make fast. So on Windows the
endpoint's socket is non-blocking: a read is tried first and returns at once
with whatever is queued, and only when nothing is does the socket go blocking
for a peek with the timeout, and back. The wait is paid for only when there was
nothing to read. Measured end to end, a single sender at its ceiling of about
95,000 messages a second was fully received both before and after, with no
difference outside the noise — so the claim is that this costs nothing
measurable, not that it saves anything.

**Sends on a non-blocking socket.** A non-blocking UDP send on Windows did not
once report that it would block, in 900,000 sends flat out at 200 and 1,400
bytes. Should one ever do so it is sent again blocking, so a caller sees what a
blocking socket would have given it.

**Only on Windows.** Elsewhere the endpoint sets the timeout and reads, as it
always has; the non-Windows branch is linted for Linux but its behaviour is
unchanged by construction. `UdpTransport::with_peer`, the one other unconnected
reader, takes a socket and cannot report failing to change its mode without a
signature change, so it peeks before every read — correct, and the slower way.
Nothing in this repository builds one.

**The test.** `short_poll.rs` polls every 5 ms against a sender every 17 ms,
chosen from a grid of fourteen combinations with the fix removed, every one of
which lost something. Sends are unreliable on purpose: reliable delivery would
have retransmitted what the socket lost and hidden it, which is how this went
unnoticed. With the old waiting restored in full it failed six runs in six;
with the fix, ten in ten passed. The first attempt at restoring the old waiting
left the socket non-blocking, and the test passed — a non-blocking socket never
times out, so it cannot lose this way either. That was the break being wrong,
not the test; it is recorded because it would have read as a test that cannot
fail.

**A test of `with_peer` was written and removed.** With the fix removed it lost
at most one datagram in 300, so it failed one run in three or four at best —
not a guard. It shares its waiting with nothing else, so it is covered by
reasoning and the plain-socket measurements, not by a test.

**Not this:** `keepalive.rs` still fails about one run in twenty. Its NAT
emulator waits by reading in a loop of short timeouts on an unconnected
socket, which is the same mechanism in the harness rather than in the crate.
*Fixed afterwards the same way the relay was: its client side now reads with
no timeout. Four failures in 51 runs before, none in 60 after.*

## D81 — No test relay waits by reading

**Problem.** [D80](#d80--on-windows-nothing-waits-by-reading) found that on
Windows a read that times out on an unconnected UDP socket can take the
datagram arriving with it, and fixed the crate. The tests had the same shape
eleven times over: nearly every relay, NAT and tap that stands between a client
and a server here read the client-facing socket in a loop of 2 to 25 ms
timeouts. A relay that loses datagrams is a network that loses them, which none
of these tests set out to model, and it surfaced as failures of whatever each
test was asserting — `keepalive.rs` reported a keep-alive failing in 4 runs of
51 when it was the NAT losing the keep-alives.

**Every one of them now blocks, and is woken to stop.** `common::wake` sends a
relay's socket a datagram so a read with no timeout can return and see its stop
flag, which each loop checks *before* acting on what it read so the waker never
becomes a client. Two relays used the timeout to do work on each pass —
`forged_frames.rs` injected noise, `handshake_flood.rs` sent replays — and those
now send from the calling thread, or from a thread with its own schedule. One,
`resumption_replay.rs`'s tap, is driven by the test and used the timeout to mean
"nothing waiting"; it is non-blocking instead, which has no expiry to race. A
one-shot "does anything arrive" read in `migration.rs` waits with
`common::recv_from_within`, which peeks, so a reply the wait swallowed cannot
pass for the silence it asserts. The black hole in `handshake_schedule.rs`,
read only to timestamp arrivals, blocks too: a frame its wait swallowed would
have merged two gaps into one wider one.

**What was left alone, and why.** The server-facing sockets are connected, and
a connected socket measured no loss from a timed read (D80), so they keep their
timeouts. So do the hand-driven sessions in `liveness.rs` and
`identifier_collision.rs`, and every `Connection`.

**Verified by running, not by reasoning.** Each converted file ran eight times
without a failure or a hang. The one test whose history depended on loss was
re-measured: `a_replayed_opening_frame_does_not_displace_the_session_it_names`
had recorded that a single replay missed a removed protection two runs in six.
Through its relay rebuilt to block, a single replay caught it twelve in twelve.
The point that test makes — a stimulus whose loss is unobservable is a test
that sometimes runs no experiment — still holds; the frequency was the relay's.

**What this means for what was measured before.** Several records and comments
say loopback loses datagrams: "one warm-up handshake in fifteen lost its
opening frame", in D71 among others. Those were measured on Windows through
relays of the old shape, so how much was loopback and how much the relay is not
known. They are left as written, with this note, rather than re-measured one by
one.

*Re-measured afterwards, the two that mattered.* D66's failure, which set
`HANDSHAKE_TIMEOUT` at ten seconds, was mostly the relay: with three lost
opening frames, 34 connects in 150 through the old shape took over two seconds
in steps of one backoff interval, one at 5.31 s, while the counter saw nothing
amiss; none did through a relay that blocks. D71's one warm-up handshake in
fifteen did not reproduce through either shape in 300 each. Both records carry
the correction.

**Not done: the benchmarks.** `crates/bench/src/transports.rs` has relays of the
same shape, with timeouts from 2 to 20 ms, including the ones that emulate a
lossy or slow link. Figures in BENCHMARKS.md measured through them on Windows
include whatever those relays lost. That is a change to published numbers
rather than to tests, so it is its own decision.

*Done afterwards, and the numbers did not move.* Every benchmark relay and echo
now reads with no timeout; the three that used the timeout as a scheduler —
reordering, jitter and the bottleneck — release or drain from a thread of their
own that waits on a condition variable. Sections 2, 5, 9, 10 and 11 were run
twice with the old relays and twice with the new, interleaved: every difference
fell inside the spread of the two old-relay runs against each other, and the 0%
loss rows held near 3 ms, where one swallowed datagram would have shown as a
20 ms timer. Dense traffic rarely lets a read time out, which is when the loss
happens. The published figures stand; BENCHMARKS.md says so.

## D82 — A key held in hardware crosses the C ABI as a function

**Problem.** [D76](#d76--the-long-term-key-became-a-trait-so-a-secure-element-can-hold-it)
let a secure element hold the long-term key in Rust, and
[D78](#d78--the-std-front-ends-take-an-element-too-without-breaking-the-api)
carried it to `Endpoint` and `Connection`. The C ABI, and so Python and
TypeScript, still took the 32 bytes. This project aims at the same
implementation in every language, and the one place the key could be kept out
of the process was the one place other languages could not reach. The gaps
table called it "a second design, not the same one wearing a header", and
named why: a lifetime the C side must honour, and failure in both directions.

**The key is a function.** `fectp_identity_from_key(public_key, dh, context,
release)`: the public half read once, and a function the host supplies that is
given the peer's public key and writes the shared secret. The private key never
reaches this library. A non-zero return is the device saying no — busy, locked,
absent — and is the new `FECTP_ERR_KEY`. The trait's `public()` is not a
callback: it is read once at creation, as `SharedKey` caches it (D78), because
an element is a chip on a bus.

**The lifetime is a reference count.** An initiator uses its key in message 1
and again reading message 2, and nothing stops a host freeing the identity
handle in between — with secret bytes that was harmless, because each handshake
built its own `Keypair`. With a host's key it would call a context the host had
let go. So the identity holds an `Arc`, each handshake begun from it takes a
clone, and the host's `release` runs in the last one's `Drop`: exactly once,
when nothing here can call `dh` again. Tested both ways — freeing the identity
mid-handshake keeps the key, and releasing early is caught by three tests.

**Threads are the host's.** The context is the host's, so `Send` and `Sync` are
asserted with `unsafe impl` and the contract says what that means: `dh` runs
synchronously, on whichever thread drives the handshake, and a host driving
several at once from one identity must serve concurrent calls or lock. `Rc`
would have avoided the assertion and made two threads starting handshakes from
one identity — legal before this — a data race on the count.

**Failure from the host's side cannot cross C.** A Python exception or a
JavaScript throw unwinding into Rust is undefined behaviour. Each binding
therefore calls through two fixed trampolines, made once for the life of the
module, which catch everything, return non-zero, and keep what was raised; the
call that triggered it raises `KeyUnavailable` with that as its cause. The same
trampolines answer the third problem: a callback object collected while C holds
its address is a crash at some later call, so none is made per key. The key
function is a number in a table, passed to C as the context, and leaves the
table when `release` says so.

**What the host's function returns passes through the host.** The shared secret
the device produces comes back through Python or JavaScript memory before this
library mixes it, which is inherent: the core does `MixKey` in software. Each
wrapper wipes the result it was given when it can — a `bytearray`, a
`Uint8Array` — and says so; a `bytes` it cannot.

**Verified, at each layer.** The C ABI: six tests through raw pointers, with
`extern "C"` functions standing in for a device, under Miri as well — which is
now asked to run `hardware_key` beside `c_abi` in CI, since calling the host's
function is a fourth shape of `unsafe` here. Each binding: five tests, with an
X25519 that shares no code with FECTP's playing the device — RFC 7748 in pure
Python, Node's own `crypto` in TypeScript — and the first test in each checks
the stand-in agrees with FECTP about public keys before anything trusts it.
Breaking each property found a test that noticed: releasing on identity free,
reporting a refusal as a protocol error, ignoring the host's failure code, a
release that keeps the function, and a lost exception cause.

**Two calls per handshake per side**, the same count D78 pinned in Rust, and
asserted again in every layer, because on a device where a call is a round trip
over a bus it is the cost.

## D83 — The bindings ship with their library inside

**Problem.** Python and TypeScript could reach everything the C ABI offers,
hardware keys included (D82), and nobody outside this repository could install
either: each binding found its library under `target/`, so using one meant
cloning, installing Rust and running cargo. A binding that needs the toolchain
of the language it binds has not finished being a binding.

**One wheel per platform, for every Python 3.** The module calls the library
through `ctypes`, so nothing in it depends on the interpreter's ABI, and
setuptools' two choices — pure, or one interpreter — are both wrong. `setup.py`
tags the wheel `py3-none-<platform>`. Three platforms: Windows x64, Linux x64
built inside `manylinux_2_28` so it asks for glibc 2.28 and nothing newer
(checked against the library's symbols, and by `auditwheel`), and macOS as one
library for both architectures. No source distribution: building one needs Rust,
which is the thing this exists to remove.

**One npm package carrying all three.** Per-platform packages selected by `os`
and `cpu` are the usual shape and need an npm organisation; three libraries
in one package cost about 1.5 MB each and need nothing. It ships compiled
JavaScript with declarations, because Node strips types only outside
`node_modules` and would refuse the `.ts` an installed package contained.

**Found on the way.** `koffi`, the one dependency, has an install script, and
current npm blocks install scripts by default. Installed fresh with it blocked,
koffi loaded and called a system library: the script only copies prebuilt
binaries it can also find where they ship. A user sees a warning and nothing
fails. And the first wheels put the package under the wheel's `purelib`
directory, because setuptools found nothing compiled; a shared library there is
not a valid binary wheel, and `auditwheel` refused the Linux one outright. It
had been visible in the Windows wheel's file list and read as harmless, since
pip installs it either way. `setup.py` now says the distribution carries native
code, which puts it at the wheel's root. `package.json` said version 0.1.0 and `private`, through two crate
releases; `check-claims.py` now compares it with the workspace version, and was
checked by moving it.

**Tested where it installs.** Locally on Windows, and in CI on all three
platforms: each package installed fresh, outside the checkout, with the
binding's own tests run against the installed copy — the Python ones on 3.9,
the oldest it claims, as well as 3.13. Outside the checkout is the point. The
module falls back to `target/` in a checkout, so a test run there would pass
with an empty package.

**Published from CI, by tag.** PyPI by trusted publishing, so no token is kept;
npm by a token in a GitHub environment. Neither runs until every install test
on that tag has passed. RELEASING.md says what has to exist on each registry
first.

**The npm name is scoped, and two first attempts failed before it was.** The
tagged run published the wheels and then failed at npm without uploading:
`npm publish package/fectp-0.2.1.tgz` reads a bare relative path as a GitHub
repository and tries to clone it, which the local tests never met because they
used absolute paths. With `./` in front, npm refused the name itself — "too
similar to existing package ftp", its typosquatting rule. So the npm package is
`@younghyeonpark/fectp`, under the publishing account's own scope, which needs
no organisation; PyPI kept `fectp`. The release was finished by a manual run
with an explicit `publish` input rather than by moving a tag that had already
published, and PyPI's step skips files it has, so the re-runs could not publish
twice.

**No token stays.** npm cannot attach a trusted publisher to a package that
does not exist, so the first version went out on a granular token, scoped to
writing packages and set to expire in days. With the package created, the
workflow publishes by trusted publishing, as PyPI's always did, and reads no
token; the token and its secret are left to be deleted, not kept as a fallback
that would hide whether the new path works. npm also warned, on that first publish, that tokens
which bypass two-factor authentication are being restricted for publishing —
the token was the thing on its way out either way. The switch is proven only by
the next release, which is the first to publish without it; a failure there
uploads nothing, as both failures above did not.

## D84 — Linux arm64 in both packages

**Problem.** The packages of D83 covered Windows x64, Linux x64 and macOS. This
protocol is aimed at devices, and the Linux devices people run it on are
mostly arm64 — a Raspberry Pi 4 or 5 on a 64-bit OS, AWS Graviton, Ampere — so
the first platform a device user would meet was the one missing.

**Built natively, in the same image.** On GitHub's arm64 runner, inside
`manylinux_2_28` built for aarch64, so the library asks for glibc 2.28 and
nothing newer, checked the same way as x64's: against its symbols, and by
`auditwheel` on the wheel. Native rather than cross-compiled, so the install
tests that follow run on the architecture the library is for, not on an
emulator or not at all.

**Two files with one name.** Both Linux libraries are `libfectp.so`, and the
npm staging script chose a folder by file extension — which would have filed
the second over the first. It reads the ELF header's machine field now: 62 is
x86-64 and 183 is AArch64, and anything else, or anything that is not ELF, is
refused rather than filed somewhere plausible. Checked with crafted headers for
both, for 32-bit ARM (40) and for a text file. The package's pre-pack check
requires all four libraries, so one missing cannot ship.

**Not added: Windows arm64 and 32-bit ARM.** Neither was asked for, and each is
a runner and a test matrix to keep. Both stage as refusals rather than as
something wrong.

**Released as 0.2.2, and the token-free npm path proved.** PyPI took the four
wheels on the tag. npm first refused with `OIDC permission denied for this
action`: the trusted publisher had been registered without the publish action
ticked. With it ticked, a re-run on the same commit — PyPI skipping what it had
— published by trusted publishing, the registry recording the publisher as
GitHub Actions rather than an account. The version then waited, staged, until
it was released on npmjs.com; the CLI had already reported success. Installed
fresh from both registries afterwards, outside the checkout: 16 and 17 tests
passed against the published copies, the npm package carrying all four
libraries.

## D85 — Path MTU discovery without the don't-fragment bit

**Problem**: D36 made the frame ceiling a setting, so a LAN could reclaim the
fifth of every frame that 1200 bytes gives away. But a raised ceiling was an
assumption: nothing checked the path carried it, and a value it could not carry
meant datagrams vanishing with no error at either end. The setting was safe
only where an operator already knew the answer.

**Decision**: a session searches. A probe is a path challenge padded to the size
under test (SPEC §5.8.7), answered by the ordinary 38-byte response — so the
answer proves that size arrived, and the exchange shrinks rather than amplifies.

- **Who is probed.** Only a peer that sets capability bit `PMTU_PROBE`. Before
  the bit existed, a receiver refused a padded challenge without answering,
  which a sender cannot tell from loss; the bit is how silence comes to mean
  something. Older peers ignore it, as reserved capability bits must be ignored,
  so the wire version stays 1, and toward them a session sends at the ceiling
  as before.
- **The search.** Every candidate at once — 1280, 1400, 1452, 1472 and the
  ceiling, above the current size and within both sides' limits — each with
  its own token, three tries apiece, keeping the largest answered. One round
  trip in the usual case; a binary search over the same range takes nine.
  Repeated every ten minutes (RFC 8899's raise timer), and each repeat checks
  the size in use as well as the ones above it.
- **Falling back.** A frame larger than 1200 needing a resend is ordinary loss,
  or a path that stopped carrying large frames. The resend prompts a check of
  the size in use; if nothing the check sends is answered, the session drops to
  1200 and searches again a minute later. Frames already sealed at the larger
  size keep it: a message in flight cannot be re-cut, since every fragment but
  the last must be the same length, so those are lost and reported as lost.
  That needed a fix of its own first: resends had been resealed at the
  session's limit *now*, which was safe only while it never moved. Lowered, it
  refused them, and the error left `Endpoint::poll` and stopped service to
  every peer. Each frame now keeps the limit it was first sealed at.
- **When.** Not until the peer has sent something authenticated. A handshake
  can be completed from a forged source address, and probes are the largest
  thing an endpoint sends unasked — several sizes, three tries each — so
  probing on a handshake alone would let one datagram aim kilobytes at a
  victim. Keep-alives wait for the same proof (D57). A session that moves
  starts again from 1200: what was learned was learned about the old path, the
  reasoning SPEC §5.8.4 applies to timing and capacity. Handshake frames stay at 1200 whatever the ceiling, since
  nothing about the path is known while one runs.
- **Where.** Both an `Endpoint` and a `Connection`. A `Connection` has no loop
  of its own, so it searches while it is receiving or flushing, as its
  keep-alives and retransmissions run. `Endpoint::max_payload(peer)` exposes
  the moving limit, which a `Connection` already had.

**What it cannot see: fragmentation.** A probe tests the path only if nothing
on the way is allowed to split it, and this crate does not control the bit that
says so. Where the sending system leaves it clear on IPv4 — macOS and Windows
by default — a router with a smaller MTU splits the probe, the pieces arrive,
and it is answered. Where the system sets it — Linux, for IPv4 and IPv6 alike —
the first try is dropped with an ICMP error, the kernel learns the smaller MTU,
and from then on splits the datagram itself, so the second or third try is
answered. IPv6 routers never fragment, but a sending host does. Neither family
is exempt: what discovery measures is that a size *arrives*, not that it
arrives whole.

Setting the bit is a `setsockopt` call that neither `std` nor `socket2`
exposes. `nix` and `rustix` do, safely, on Linux and macOS; Windows has no safe
route at all. So the choices were `unsafe` — forbidden in this crate
([D75](#d75--what-an-audit-of-the-threat-model-found-including-two-things-that-were-not-true)) — a small crate of its own to
hold it, published and maintained beside the two that exist, or a
platform-specific dependency that would still leave Windows open. None was
taken.

The consequence is a session that can settle on frames that cross in pieces.
They are delivered — but lost whenever either piece is, and blocked outright by
a middlebox that drops fragments, which the fall-back then catches as a path
that stopped carrying large frames, if the traffic is reliable.

**So the default does not move.** The plan had been to raise
`DEFAULT_MAX_DATAGRAM` to 1472 once discovery existed, so every session would
search. Without the bit, that would have every IPv4 session behind a smaller
MTU — PPPoE's 1492, most tunnels — able to settle on fragmented frames by
default, on either family. At
1200 nothing is searched for, and the default stays what it was: safe anywhere.
Discovery is for an application that raises the ceiling, where it replaces
D36's "know the path or lose datagrams silently" with "probe the path, and fall
back when it changes".

**Verified by breaking it.** Through a relay that drops what is over a size,
changeable mid-session: a session rises to the ceiling, settles at 1400 behind
a 1400 limit, falls back when the relay shrinks to 1200 and still delivers,
starts again after a move, sends nothing over 1200 before the peer has spoken,
and with discovery off sends at the ceiling from the start. Each piece of the
wiring was removed in turn — answers ignored, no check on a large resend, no
reset on a move, a fall-back not applied, probing before the peer has spoken —
and a test failed for each. The last needed the test to wake the loop with
keep-alives, because a quiet session never runs the pass that would probe.

## D86 — Rendezvous and relay: both sides must ask

**Problem**: two peers each behind a NAT cannot reach one another. D16 gave
every endpoint one socket for both directions, which is what hole punching
needs, and stopped there: nothing told a peer where it appears from outside,
or where the other does, or coordinated the two sending at once. And some NATs
cannot be punched through at all — a symmetric NAT shows each destination its
own mapping, so the address any third party saw is of no use to anyone else.

**Decision**: a `Rendezvous` type, which both peers can reach, and a client
side on `Endpoint` (SPEC Appendix A). Everything between them rides on an
ordinary FECTP session as reliable messages, so **no frame changed**: what is
new is what those messages say, and four small datagrams that are not frames
and that every existing receiver rejects — the punch for being shorter than a
header, the rest at the version check.

- **Registration is a message, not a handshake.** A client registers by
  sending `REGISTER`. A completed handshake proves nothing about the address
  it came from — it takes the rendezvous's public key and one datagram — so a
  rendezvous that registered on connecting would answer, and retransmit to, a
  forged address: one datagram in, a stream out, which D57 forbade.
- **Both sides must ask.** An introduction tells each side where the other is
  and has each send to the other, and a NAT that kept one of them unreachable
  no longer does once it has. The first design introduced on one side's
  request; a review before any code was written pointed out that this let
  anyone who knew a key open that key's holder to them. Now a rendezvous waits
  for the matching request, and a client ignores an introduction for a key it
  did not ask for — so a lying rendezvous cannot aim its clients at a victim
  either.
- **Roles come from the keys.** The smaller key starts the handshake, worked
  out by each side for itself, so two sides asking at once run one handshake,
  and a rendezvous cannot stall a pair by telling both to wait.
- **The relay proves addresses.** Anyone who asked for a relay holds a token,
  and a token can be sent from a forged source address. A port that recorded
  whoever sent the bind would send the other side's traffic there: an open
  relay, aimed by the forger, from the rendezvous's own address. So a bind
  draws a check no larger than itself, and only an answered check records the
  address — once, for the life of the allocation, because a token travels in
  the clear and a replayed bind that moved the binding would hijack it.
- **Bounded per address, not per key.** Keys cost nothing to make. Relay
  allocations are capped at 64 in total and 4 per client IP, registrations at
  32 per IP, requests — to be introduced or relayed — at 4 a second per IP
  with a burst of 8, and each allocation
  forwards at most 1 MiB/s and goes after 60 s of forwarding nothing; what it
  discards does not count as activity. The rendezvous turns on keep-alives and
  a peer timeout for itself, so a departed client's address — which may be
  someone else's by now — is not handed out.
- **The relay is end to end encrypted.** The two clients run an ordinary
  session through it, between their own keys. The rendezvous holds neither.

**An `Endpoint` can run on a socket of its caller's making**, which is how this
was tested: loopback has no NAT, and a relay in front of a real socket cannot
make one, because a NAT translates everything a host sends and a relay sees
only what is addressed to it. `DatagramSocket` and `Endpoint::bind_socket`
let the tests replace the host's socket with an emulated NAT — full cone,
port-restricted, symmetric — each held to what makes it that kind before
anything relied on it.

**Verified by breaking it.** Two port-restricted NATs connect directly; a
symmetric one on either side is reached through the relay; a pair where only
one side asked is never introduced; a lying rendezvous's introduction is
ignored. Removing the punch, the fall-back to the relay, the requirement that
both ask, or the client's check that it asked, each failed a test. On the
relay: recording a bind without a check, letting a later bind move the
binding, registering on connecting, and removing the rate cap each failed one.

**What the tests did not find, and a reading of the code did.** Every test
passed before an audit of the documentation against the code found eight
behaviours that were wrong, three of them serious. A rendezvous bound to
`0.0.0.0` — which the usage guide's own example did — advertised relay ports
at `0.0.0.0`, which nobody can send to; on Windows the client's attempt to was
an error that ended its poll loop. Every test had bound `127.0.0.1`. A lost
proof ended the relay for good, because the client stopped binding once it
had sent one. And an introduction request sent straight after the
registration could overtake it, reliable messages being unordered, and be
dropped without a word. Beside those: a client could make the rendezvous's
poll fail by never acknowledging, a refused relay was reported to only one
side, a session already up was later reported as a failed introduction, and
two send paths let a rendezvous end a client's poll loop. Each now has a test
that fails with the old behaviour put back — for the overtaking request, only
once the test's socket loses the registration's first transmission, since
loopback reorders nothing on its own. A second reading found three of those
fixes with no test reaching them, and they have one now: a client that goes
silent until its window is full, a request for a peer already connected, and
an introduction naming an address the socket cannot send to.

**Who hears a refused relay.** Both sides, when the pair was introduced: each
is waiting on the relay. Only the asker, when the pair was not, or when the
request was over the rate bound — otherwise a flood of requests naming
someone would become a flood of messages to them, which is the one thing the
bound exists to prevent.

**What it does not do.** Learning which key to ask for is the application's.
A relayed session does not follow a NAT re-mapping. A relay sees who talks to
whom, when and how much, and can drop anything; a rendezvous can deny a pair
their session by lying about an address, but cannot impersonate either side,
because the handshake authenticates the key each asked for. An attacker with
many IP addresses can still hold every relay allocation; the caps make that
cost addresses rather than keys, which is the most a rendezvous that serves
strangers can do on its own.

## D87 — A relay follows its party, because the token stays off the wire

**Problem**: D86's relay port kept the first address it recorded for the life
of the allocation. A client whose NAT gave it a new mapping toward the port —
a reboot, a lease change, a quiet spell longer than the NAT keeps mappings —
was then cut off, and had to be introduced again. The reason was sound: the
only thing a client could prove itself with was the token, the token crossed
the wire in the clear in the bind, and a port that let a later bind move it
would let anyone who had seen one take the session.

**Decision**: the token no longer crosses the wire. A client sends a *hello*,
which carries nothing; the port answers with a check carrying a nonce; the
client answers with the nonce and a MAC over it keyed by the token — the
first half of BLAKE2s over a label, the token and the nonce. An observer who
saw every answer a party ever sent has nothing it can answer a check of its
own with, because a check's nonce is bound to the address it was sent to and
the MAC is bound to the nonce. So a port can safely record a *new* address
for its party, which is all following a move is.

- **The nonce is stateless.** A port derives it from a secret of its own, the
  address checked, and the ten-second period, rather than remembering checks
  it has sent. The first version remembered one, and a flood of forged hellos
  could have kept overwriting it while the real party's answer was on its
  way. Checks are bounded at 50 a second per port and 2 per address.
- **When a client proves itself again.** Every 20 seconds while the session
  lasts, and whenever it has had to resend through the port, at most once a
  second. The resend is the usual signal: a NAT that moved it silently drops
  what the port sends to the old mapping, and the client finds out by not
  being acknowledged.
- **Version 0.3.1, which shipped the day before.** Its clients bind with the
  token in the clear, and a port still honours that for a first address —
  after which the token is anybody's, and the port neither answers a hello
  nor records another address for good. A new client whose hellos draw no
  check falls back to that bind, since only a port of that version ignores
  hellos. Each half of this was checked: the old-style tests pass unchanged
  against the new port, and the new client still connects through a port
  made to ignore hellos.

**Verified by breaking it.** Through an emulated NAT that forgets its
mappings, a relayed session carries on both ways after a move, with no new
handshake. On the port: recording only a first address, skipping the MAC
check, accepting a nonce not bound to the answering address, and following a
move on a port whose token went out in the clear each fail a test. On the
client: not sending a hello on a resend fails the follow test, which runs
well inside the 20-second refresh so that the resend has to be what prompts
it.

**A test that passed alone and failed beside its neighbours.** Run on its
own, the follow test passed; run with the rest of its file, it failed five
times in six. Instrumented, the resends were there and the hello was not:
the one-second floor between hellos was counted from the moment the session
came up, as if binding had been a hello, so a move inside the first second
waited out the floor — and on loopback, where the retransmission timeout is
a few milliseconds, all five resends went in that second and the message was
given up before the port knew where to send it. The floor now starts already
spent. Nothing was flaky; the run beside other tests was simply the one that
landed in the window.

And a test that had stopped testing. The one for a lost answer dropped the
first datagram starting 0xF0 0x44 — version 0.3.1's proof — and once clients
answered with the keyed 0x46 it dropped nothing and passed regardless. Putting
back the bug it was written for, a client that stops binding once checked,
showed it: nothing failed. It loses whichever kind of answer comes first now,
and fails again with the bug back.

**What it does not do.** A move is noticed when the moved side next sends.
Until then the other side's traffic goes to the old mapping and is resent
like any loss — a minute's worth at most, since the periodic hello comes
round in twenty seconds and a relay drops a session idle for sixty.

## D88 — Peers find each other by a secret the rendezvous never sees

**Problem**: D86 left one half of reaching a peer to the application — knowing
its key. Every way of learning a key is a way of trusting one, and the choice
is whom: the first key seen, a directory, a short code typed in, or a secret
held in common.

**Decision**: a secret held in common, for the case this transport is built
for — one owner's or one organisation's devices finding each other. A device
joins a group at the rendezvous by sending a tag derived from the secret and a
certificate over its own static key, keyed by another value derived from it
(SPEC A.7). The rendezvous sends each member the whole group; each member
checks every certificate and raises only the keys that pass, as
`Event::PeerDiscovered`. Introducing them is then the usual step, and both
sides take it, since each has found the other.

- **The rendezvous cannot add a member.** It holds the tag and every
  certificate, but not the key they are made with, so a key it inserts has no
  certificate that checks. It can leave members out, and it learns which keys
  share a group: it is trusted to be available, not to be honest about
  membership, which is the trust it would otherwise have needed.
- **Why not the others.** The first key seen on a LAN is anybody's who
  answers first. A directory of names asks the rendezvous to be honest about
  whose name is whose, the trust this design avoids. A short code is the best
  experience and needs a PAKE — new cryptography, here, unaudited, in the
  place where a mistake is most expensive. A secret needs nothing new: one
  BLAKE2s, which the handshake already uses.
- **Length is the only check on the secret.** The tag is a hash of it, and
  the rendezvous can try guesses against the tag offline; a guessed secret
  lets it certify any key. So the secret must be sixteen bytes or more and
  should be random, which the documentation says wherever a secret is asked
  for — a password would not survive the guessing.
- **Bounded.** A group is sent whole to every member whenever it changes, so
  it holds at most 64 members, and a client is in at most 8 groups; joins
  spend the same per-address budget as every other request.

**Verified by breaking it.** Three members find each other and not a fourth
in another group; two behind port-restricted NATs find each other, introduce
themselves and connect; one that leaves drops out of the other's view; a
rendezvous that lies — a key with no certificate, a key with someone else's —
has neither raised, while a certified key in the same list is. Skipping the
certificate check, raising the client's own key, raising every member on every
update, not telling the group of a leave, and leaving either bound unenforced
each fail a test. The bounds are tested inside the crate, because every
client on loopback shares one address and the per-address limits on
registering and asking stop them first — a test that tried over the wire found
only two members filed, and was the test's mistake, not the bound's.

**What it does not do.** Find a peer that shares no secret: there is nothing
to check a stranger's key against, and this does not pretend otherwise.
Remove a member: anyone holding the secret is one, until the secret changes.

## D89 — The don't-fragment bit, where a safe crate can set it

**Problem**: D85 left path MTU discovery measuring that a size *arrives*, not
that it arrives whole, because nothing set the don't-fragment bit: setting it
is `setsockopt`, which is `unsafe`, which this crate forbids, and it was
decided then not to take a dependency that wraps it. A session could settle on
frames a router or the sending host split in two — delivered, but lost
whenever either piece is.

**Decision**: take the dependencies, one per platform, and set the bit on
every socket an endpoint or a connection makes while there is a size to search
for: discovery on and the ceiling raised above 1200.

- **Linux and Android: `rustix`**, `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER`
  set to `PROBE`. Not `DO`: `PROBE` sets the bit and also ignores what the
  kernel has cached about the path, so the kernel does not split a large
  datagram itself either — which the default, `WANT`, does once an ICMP error
  has told it the path's MTU, and which is how a Linux host came to answer an
  oversize probe on its second try.
- **Apple platforms: `nix`**, `IP_DONTFRAG` and `IPV6_DONTFRAG`. `rustix` has
  no Apple option, and `nix` has no Linux IPv4 one, so neither alone covers
  both.
- **Windows: nothing.** Its option needs `unsafe` through `windows-sys`, which
  this crate would have to write. D85's gap stands there, and the default
  ceiling stays at 1200 everywhere rather than differ by platform.
- **Only while there is a size to search for.** A ceiling raised with
  discovery off is one the operator vouches for, and it behaves as it always
  did. And at the default ceiling nothing is searched for, so nothing is
  changed: the first version set the bit whenever discovery was on, which is
  by default, and that would have had a default Linux endpoint drop a
  1200-byte frame on the rare IPv4 path under 1228 bytes, where the kernel
  had split it before. Caught reading the change over before releasing it.

`#![forbid(unsafe_code)]` still holds in this crate. The `unsafe` is in
`rustix` and `nix`, two of the most used crates there are for exactly this,
and target-specific: a Windows build has neither.

**A datagram too long becomes a loss, not an error.** With the bit set, one
larger than the local interface takes fails at the sender with `EMSGSIZE`
rather than vanishing further on. That error had nowhere to go but out of
`Endpoint::poll`, ending service to every peer, or out of a connection's
`recv`. It is a lost datagram now, and a reliable one is resent or given up on
like any other.

**Verified by asking the socket.** Loopback carries 65,535 bytes, so no probe
on it is ever too large and the bit changes nothing that can be observed
there. The test reads the option back from the system instead — on an
endpoint's socket and a connection's, with discovery on and off — on Linux
and macOS in CI, and checks Windows reports nothing set.


## D90 — Version 2 mixes ML-KEM-768 into the handshake

**Problem**: a version-1 public-key session's keys come from X25519 alone. A
recording kept until a quantum computer can solve X25519 opens, and the
adversary who makes it needs nothing from either endpoint today. TLS, SSH and
Signal have moved to hybrid key exchange for exactly this reason. The gaps
table carried "Post-quantum: X25519 only".

**Decision**: protocol version 2, specified in
[SPEC-v2.md](SPEC-v2.md) as the changes it makes to version 1:

- **`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`**, WireGuard's pattern, with the
  ML-KEM-768 shared secret in the `psk` slot at the end of message 2. The
  session keys are secret if either X25519 or ML-KEM holds. It is a standard
  Noise pattern, so `tests/interop.rs` checks it against `snow` in both
  roles, feeding both the same key.
- **The encapsulation key travels in a frame of its own.** At 1,184 bytes it
  fits no authenticated frame under 1,200, so message 1 commits to its hash
  and a second, untagged `KemKey` frame (type 14) carries it. The responder
  authenticates message 1 exactly as in version 1 before holding anything,
  and accepts a `KemKey` only when it matches that commitment, so a stranger
  can neither make it buffer bytes nor make it run ML-KEM.
- **No negotiation and no fallback.** A version-2 initiator never retries in
  version 1, because a fallback an attacker can trigger by dropping frames is
  a downgrade. A responder may answer both. Tickets carry the version of the
  session that issued them and resume only in it.
- **Pre-shared-key mode has no version 2.** `NNpsk0` already mixes the secret
  into every key, so a recording does not open by solving X25519 alone.
- **`ml-kem` 0.3.4 (RustCrypto)** over `libcrux-ml-kem`: a third of the flash,
  no `unsafe` of its own, and the family the ChaCha20-Poly1305 and BLAKE2s here
  already come from. SPEC-v2 §5 has the measurements.
- **Behind a feature.** ML-KEM needs 32–63 KB of stack for one operation, and
  the microcontroller this protocol targets has 32 KiB of RAM. So
  `fectp-core/post-quantum` is off by default; `fectp` and the C ABI turn it
  on. The `IKpsk2` processing is behind it too: compiled in and switched off
  at run time, it cost a version-1 image 1,122 bytes; folded away, the cost
  is the 460 bytes the version byte takes to carry and check.
- **Opt-in for the initiator in 0.4.** `PostQuantum::Accept` is the default:
  connect in version 1, answer both. Making version 2 the initiator's default
  would break every 0.3 responder an upgraded client talks to. A later release
  can change it once deployed peers understand version 2.

**What review changed.** A `protocol-adversary` pass over the responder found
no downgrade, no panic reachable from input, and no way past the handshake
rate limit to ML-KEM work. It found four things, each fixed and each with a
test shown to fail without its fix:

- **A 14-byte frame bought a 1,158-byte reply.** Repeated opening frames
  resend the reply rather than handshaking again (D33), and any opening
  header naming the session did. With version 2's reply that made a reflector
  with an 83:1 ratio for anyone who could forge a victim's address. For a
  version-2 session only a full-length `KemKey` brings the reply back now, so
  the ratio is below 1. That also answers an honest retransmission once, not
  twice.
- **The resend allowance was nine, not eight.** `HANDSHAKE_REPLIES` said
  eight; the countdown sent once more at zero. Older than version 2.
- **One address could push others out of the waiting table** by sending one
  opening frame from 64 ports. One IP address now holds at most eight places
  (`MAX_PENDING_KEM_KEYS_PER_IP`) and makes room among its own. Many
  addresses still can, but only at the handshake rate limit, about a tenth of
  a second for the whole table against the millisecond an honest `KemKey`
  trails by, and the initiator's next resend lets the handshake back in.
- **Expired entries stayed until the next version-2 handshake.** Each holds
  handshake secrets and up to a kilobyte of 0-RTT data; they are swept on the
  timer now.

A version-2 handshake costs the responder about a third more than a version-1
one (210 µs against 159 in release) and is charged the same against
`MAX_HANDSHAKES_PER_SECOND`, which comes to about 11% of a core at the default
rather than 8%.

**What it costs a caller.** MSRV 1.87, which `ml-kem` sets. A handshake reply
of at most 42 bytes while version 2 is answered — the ciphertext takes the
rest of the datagram — so `set_handshake_reply` refuses more, which is the
default from 0.4. 0-RTT data of at most 1,050 bytes in a version-2 handshake,
protected by X25519 alone because it is sealed before ML-KEM runs. A stored
ticket has to keep its version.

**What it does not do.** Identities stay X25519, so an adversary with a quantum
computer *at handshake time* can impersonate a peer whose static key it has
solved. Post-quantum identities would mean 1,184-byte static keys and a
different key-distribution story; the gaps table keeps that row.

## D91 — X25519 from `x25519-dalek` 3, and `rand_core` 0.10 throughout

**Problem**: RUSTSEC-2026-0620 is against `curve25519-dalek` 4, which
`x25519-dalek` 2 pulled in: its AVX-512 backend computes some Edwards and
Ristretto scalar multiplications wrongly. FECTP was not exposed — 4.1.3
selects that backend only on nightly with AVX-512 present at run time, and the
advisory itself says x-only multiplication, which is all X25519 is, is
unaffected — so 0.4.0 shipped with the advisory ignored in `audit.yml` and a
note to remove the line. An ignored advisory is a standing exception that
whoever reads the workflow next has to re-derive, and the fix existed.

**Decision**: `x25519-dalek` 3.0.0, which brings `curve25519-dalek` 5.1.0, and
with it `rand_core` 0.10 for every generator FECTP takes. The ignore is gone.

- **Every signature that takes a generator changes.** `x25519-dalek` 3 is
  written against `rand_core` 0.10, where `RngCore` became `Rng` and
  `CryptoRng` is now the whole bound. Bridging — keeping 0.6 in the public
  API and adapting inside — would have meant FECTP's callers carry a
  `rand_core` nothing else they use is on. So `fectp-core`'s `write_init`,
  `write_response`, `Keypair::generate` and the rest take `R: CryptoRng` from
  0.10, and this is 0.5.0.
- **`OsRng` is gone from `rand_core`.** Its replacement is `getrandom` 0.4's
  `SysRng`, which can fail and so is a `TryRng`; `UnwrapErr(SysRng)` is the
  infallible generator, and panics where 0.6's `OsRng` panicked. `fectp` and
  the C ABI use it at every site `OsRng` was.
- **One `rand_core` now.** `ml-kem` was already on 0.10, so 0.4.0 compiled two;
  `kem.rs` drew its randomness from the 0.6 generator the caller passed and
  fed `ml-kem`'s deterministic entry points. Those entry points stay, for the
  64-byte seed they let an initiator hold instead of a 2,400-byte key.
- **`snow` moves to 0.10 too.** The interop tests check the handshake against
  it, and 0.9 still pulled in `curve25519-dalek` 4, so the advisory stayed in
  `Cargo.lock` through a dev-dependency. The first push of this change failed
  `audit.yml` on exactly that. 0.10's builder returns `Result` from each step;
  nothing else changed for the tests.
- **Wiping is unchanged and now declared.** `StaticSecret` still zeroes on
  drop under the `zeroize` feature, which `secret_wiping.rs` shows rather than
  assumes; version 3 also implements `ZeroizeOnDrop`, which 2.0.1 did not
  (D67).

**What it costs.** Nothing on the wire: no frame, vector or ticket changes,
and 0.4.0 and 0.5.0 peers interoperate. The firmware image is 12 bytes smaller
(24,356) and the `post-quantum` one 24 larger (40,488). MSRV stays 1.87; the
new crates need 1.85. The C ABI does not change; the Python and npm packages
are republished at 0.5.0 all the same, because the library inside them is
built on the new dependencies and they follow the workspace version.
