# FECTP — Fast Encrypted Compressed Transport Protocol

[![CI](https://github.com/YounghyeonPark/fectp/actions/workflows/ci.yml/badge.svg)](https://github.com/YounghyeonPark/fectp/actions/workflows/ci.yml)

**Three things, in one pass over your data: it goes out encrypted, compressed
for what it actually is, and with as little delay as possible.** Small enough
for a microcontroller, identical code on a server.

You hand it bytes, the peer gets those bytes. Tell it what the bytes *are* and
it compresses them properly — a general-purpose compressor manages 1.12x on
4-channel sensor data, and FECTP manages **3.46x** on the same bytes.

```rust
conn.send(b"a status line", PayloadType::Opaque)?;        // just bytes
conn.send(&samples, PayloadType::I16 { channels: 4 })?;   // 3.46x smaller
let n = conn.recv(&mut buf)?;
```

Encryption, compression, framing, and the decision of whether either is worth
the CPU all happen underneath.

---

## Contents

- [What it is for](#what-it-is-for) · [Why it's fast](#why-its-fast) · [Getting started](#getting-started)
- [**Compression**](#compression) · [**Security**](#security) · [Sending](#sending-data) · [Peers](#peers-not-clients-and-servers)
- [**Limitations**](#limitations) — what this does not do, and what is not safe to assume
- [Status](#status) · [Verification](#verification) · [Building](#building) · [Documentation](#documentation)

Everything here is the short version. **[docs/USAGE.md](docs/USAGE.md)** is the
task-by-task guide, and every snippet in both is compiled by the test suite.

---

## What it is for

Most encrypted transports make you choose. TLS over TCP is everywhere but costs
two round trips before the first byte moves, and its stack is far too large for
a microcontroller. Raw UDP is small and immediate but gives you nothing — no
encryption, no framing, no way to know a message arrived.

FECTP is for the middle: **an instrument, a sensor, or a service that needs to
send data encrypted, right now, and may be running on 32 KiB of RAM.**

| | |
|---|---|
| **Fast** | Data travels in the **very first packet** — no round trips spent agreeing on keys. |
| **Encrypted** | Noise, always. Two modes, differing in what you must share beforehand rather than in how you use them. |
| **Compressed** | It knows what your data *is*, so it compresses structured binary where gzip and Zstandard cannot. |
| **Small** | The core is `no_std`, allocates nothing, and measures **23 KiB** of flash. |

Delivery is per-message: fire-and-forget by default, guaranteed when you ask.

**Not** for talking to a web browser, or anything expecting HTTP. This is a
transport for software you control on both ends. See
[Limitations](#limitations) for the rest.

### Two crates

```mermaid
flowchart TB
    A["Your application"]
    B["fectp · needs std<br/>Connection · Endpoint · Zstandard"]
    C["fectp-core · no_std · 23 KiB<br/>Noise handshake · framing<br/>replay window · reliability"]
    D["Transport trait<br/>UDP, or a link you supply"]
    A --> B --> C --> D
```

A constrained device uses `fectp-core` alone and supplies its own socket, clock
and buffers. A server uses both. Same wire format either way, so a
microcontroller and a server talk to each other directly.

---

## Why it's fast

The usual cost of encryption is not the maths — encrypting a 1200-byte packet
takes about a microsecond. The cost is the **round trips spent agreeing on keys
before any real data may move**.

| Before your first byte can be sent | Round trips |
|---|---|
| **FECTP**, first ever contact | **0** |
| QUIC + TLS 1.3, first ever contact | 1 |
| QUIC + TLS 1.3, reconnecting to a known peer | 0 |
| TCP + TLS 1.3 | 2 |

FECTP manages this on *first* contact because of one trade: **the caller must
already know the peer's public key.** Nothing has to be negotiated, so the first
packet carries both the handshake and the payload. That key has to reach you
some other way — the same bargain as an SSH host key.

The handshake happens once per session, not per message. Afterwards each `send`
is one symmetric encryption and a 14-byte header. A session lasts until you drop
it; only losing it — a restart, a reboot, a new peer — costs another handshake,
and [resumption](docs/USAGE.md#resumption) cuts even that to a single X25519.

### Measured

Against raw UDP and TCP + TLS 1.3, on loopback:

| | median | vs raw UDP |
|---|---|---|
| raw UDP, no encryption | 31.6 µs | — |
| **FECTP, encrypted** | **35.8 µs** | **+13%** |
| TCP + TLS 1.3 | 64.4 µs | +104% |

The round-trip table matters more than this one — **on short connections**. At
150 ms of path latency FECTP gets a first answer 300 ms sooner than TCP + TLS,
but that is 300 ms *once, per connection*. Spread over ten thousand messages it
is 30 µs each; over a million it is nothing.

So: decisive for a sensor that wakes, reports and sleeps. Close to irrelevant
for a connection that opens once and streams.

[**BENCHMARKS.md**](docs/BENCHMARKS.md) has the full comparison — setup cost,
per-message overhead, compression against gzip and Zstandard, and behaviour
under packet loss, reordering, jitter, a bottleneck, a rebinding NAT and a
crowded endpoint. It changed the implementation seven times, and it records the
measurements it got wrong before it got them right.

---

## Getting started

```toml
[dependencies]
fectp = { git = "https://github.com/younghyeonpark/fectp" }
```

One peer listens, one dials:

```rust
use std::time::Duration;
use fectp::{Connection, Endpoint, Event, Identity, PayloadType};

// ── Listening side ────────────────────────────────────────────────
let identity = Identity::generate();
let public_key = *identity.public();          // give this to the other side
let mut node = Endpoint::bind("0.0.0.0:4433", identity)?;

loop {
    match node.poll(Some(Duration::from_millis(100)))? {
        Event::Message { peer, data } =>
            node.send(peer, &data, PayloadType::Opaque)?,   // echo
        _ => {}
    }
}

// ── Dialling side ─────────────────────────────────────────────────
let mut conn = Connection::connect("host:4433", &public_key, &Identity::generate())?;
conn.send(b"hello", PayloadType::Opaque)?;

let mut buf = vec![0u8; 2048];
let n = conn.recv(&mut buf)?;
```

Full walkthrough, every snippet compiled and run:
**[docs/USAGE.md](docs/USAGE.md)**.

---

## Compression

A general-purpose compressor sees bytes and looks for repetition. Instrument
data has structure but little repetition — four interleaved ADC channels put
unrelated values side by side — so gzip and Zstandard find almost nothing in it.
**Tell FECTP what the bytes are and it compresses them properly.**

```rust
conn.send(&samples, PayloadType::I16 { channels: 4 })?;
conn.send(b"a status line", PayloadType::Opaque)?;      // just bytes
```

8 KiB payloads; ratio is raw ÷ coded, higher is better, FECTP's figures include
its own 4-byte header:

| dataset | gzip | Zstandard alone | **FECTP, shape declared** |
|---|---|---|---|
| sensor `i16` ×4, slowly varying | 1.19x | 1.12x | **3.46x** |
| counter `i32` ×2, monotonic | 2.77x | 1.67x | **292.57x** |
| `f32` calibration table | 1.56x | 1.14x | **8.21x** |
| JSON log lines | 78.77x | **126.03x** | 126.03x |
| random bytes | 1.00x | 1.00x | 1.00x |

**On structured binary, knowing the shape beats a better entropy coder.** On
text Zstandard already wins, so FECTP uses it and the transform gets out of the
way. On incompressible data nothing helps, and FECTP does not make it worse.

Every codec is lossless, and declaring the *wrong* shape is safe — the payload
still round-trips, it just compresses badly.

> The four shapes, what runs without a Zstandard decoder, and when compression
> is skipped: **[USAGE.md § Typed payloads](docs/USAGE.md#typed-payloads)**.
> Adding a shape: **[ADDING-A-CODEC.md](docs/ADDING-A-CODEC.md)**.

---

## Security

Two modes. They differ in **what has to be shared beforehand**, not in how you
use them — everything after the constructor is identical.

| Mode | You must share | Authenticated as | Handshake |
|---|---|---|---|
| **Public key** | the peer's public key | both sides, individually | 4 × X25519 |
| **Pre-shared key** | one secret | *a* holder of the secret | 1 × X25519 |

```rust
let conn = Connection::connect(addr, &server_public, &identity)?;   // public key
let conn = Connection::connect_psk(addr, b"lab-instrument-7")?;     // one secret
```

**There is no unencrypted mode**, and there was. It existed for physically
trusted links and for readable packet captures while developing, and it was
removed: a protocol with "Encrypted" in its name should not ship a way to turn
that off, and pre-shared-key mode already answers the only argument anyone had
for it — key distribution — for one X25519 operation.

`X25519` · `ChaCha20-Poly1305` · `BLAKE2s-256`, in the
[Noise](https://noiseprotocol.org/) framework, validated against an independent
implementation in both roles. Overhead is **30 bytes** per frame — a 14-byte
authenticated header and a 16-byte tag.

Three things that catch people out:

- **Modes never interoperate.** Their frame types are disjoint, so there is
  nothing on the wire to negotiate and **nothing to downgrade**.
- **A pre-shared key is symmetric.** Every holder can impersonate every other,
  so it belongs inside one system and not across organisations.
- **Data sent with the handshake is replayable** and has no forward secrecy.
  Idempotent payloads only — a sensor reading, never "open the valve".

> **Working with keys** — generating an identity, storing the secret, handing
> out the public half, and deciding which peers are allowed:
> **[USAGE.md § Identities and keys](docs/USAGE.md#identities-and-keys)**, and a
> runnable two-process version in
> [`examples/keys.rs`](crates/fectp/examples/keys.rs).
>
> Mode-by-mode detail, 0-RTT and session resumption:
> **[USAGE.md](docs/USAGE.md)**. Wire format: **[SPEC.md](docs/SPEC.md)**.

---

## Sending data

Two calls. The difference is what happens when a datagram goes missing.

```rust
conn.send(b"telemetry", PayloadType::Opaque)?;          // fire and forget
conn.send_reliable(b"command", PayloadType::Opaque)?;   // resent until acknowledged
conn.flush(Duration::from_secs(2))?;                    // wait for what is outstanding
```

`send` returns as soon as the datagram reaches the kernel — no acknowledgement,
no batching, one frame only.

**`send_reliable` takes any size.** A payload above the frame limit is split
across frames, each retransmitted on its own, and arrives as one message. There
is no separate call and **no size for you to compare against** — the limit is
whatever the peer advertised, so you could not know it in advance anyway.

`send` stays one frame because splitting something that cannot be retransmitted
fails whenever any piece goes missing: for 200 fragments at 1% loss, nine times
out of ten.

Reliable delivery is deliberately **not ordered** — see
[Limitations](#limitations). Driving retransmission, waiting for delivery, and
what to do when the window is full:
**[USAGE.md § Reliable delivery](docs/USAGE.md#reliable-delivery)**.

### What happens to a message

```mermaid
flowchart LR
    P["your bytes"] --> TR["transform<br/>if shape declared"]
    TR --> Z["compress<br/>if worth it"]
    Z --> E["encrypt and<br/>authenticate"]
    E --> S(["UDP datagram<br/>+ 14-byte header"])
```

`send` is not a thin wrapper around `sendto`, but every step that would not pay
for itself is skipped — see
[USAGE.md](docs/USAGE.md#typed-payloads). What is left
is one symmetric encryption and a 14-byte header.

---

## Peers, not clients and servers

"Initiator" and "responder" describe a *connection*, not a node. An `Endpoint`
binds one socket and uses it **both** to accept connections and to start them;
after the handshake the session is symmetric and neither side is privileged.

```rust
let mut node = Endpoint::bind_psk("0.0.0.0:4433", b"mesh-secret")?;
let peer = node.connect("other-node:4433", None)?;   // the same socket
```

Sharing the socket is not tidiness. A NAT maps a **local port**, so a node that
dials out from one port and listens on another cannot be reached through the
mapping its own traffic just created. One socket is the precondition for hole
punching, which a `Rendezvous` coordinates (see Limitations).

`connect` does not block: it sends the opening packet and returns a handle. The
handshake completes during `poll`, as `Event::Connected { initiated: true }`, or
gives up as `Event::ConnectFailed`.

One `Endpoint` serves one peer or a thousand, on one thread, with no locks and
no socket per peer:
`cargo run -p fectp --example mesh --features compress`.

---

## Limitations

Things this does not do, and things it would be wrong to assume. These are
unimplemented, not overlooked — [DECISIONS.md](docs/DECISIONS.md#known-gaps)
records what each one would cost to change.

### Security

| | |
|---|---|
| **Not audited** | See [Status](#status). This is the one that matters most. |
| **0-RTT data is replayable** | And has no forward secrecy. Idempotent payloads only — see [USAGE.md](docs/USAGE.md#sending-with-the-handshake). |
| **A pre-shared key is symmetric** | Every holder can impersonate every other. One administrative domain only. |
| **A resumption ticket is key material** | Store it as carefully as an identity secret. It expires after an hour and there are 256 per responder, evicted oldest-first — but within that window it is enough on its own to impersonate you. |
| **A stranger can still cost you a handshake** | Anyone holding the public key can complete one — four X25519 operations. The peer table and the rate of new handshakes are both bounded, so a flood degrades connection setup rather than the process, but the work is not free. A replay from a new source address is a new handshake; only a cookie exchange would tell them apart, and that costs the round trip 0-RTT exists to save. |
| **Post-quantum key agreement is opt-in, and identities are not post-quantum** | Version 2 mixes ML-KEM-768 into the handshake so a recording stays closed to a quantum computer ([SPEC-v2.md](docs/SPEC-v2.md)). A 0.4 responder accepts it by default, but an initiator has to ask (`Connection::connect_post_quantum`, `PostQuantum::Connect`), because a 0.3 peer never answers it and nothing falls back. Static keys stay X25519, so this protects what was recorded, not who you are talking to; 0-RTT data in it is X25519-only; and the handshake reply has 42 bytes rather than 1,130. It does not fit a 32 KiB-RAM microcontroller. |
| **Public keys are your problem** | The protocol authenticates a key you already trust. Getting it to you is out of scope. |
| **Ephemeral keys are in process memory** | The long-term key need not be: a secure element or HSM implements `StaticKey` and `Endpoint::bind_with_key` and `Connection::connect_with_key` take one, so the key performs its Diffie-Hellman without ever being read (D76, D78). Ephemerals are in memory either way, deliberately — each lasts one handshake. From C, Python and TypeScript the key is a function the host supplies (D82). |

### Delivery

| | |
|---|---|
| **No ordered delivery** | A message that arrives is delivered at once rather than held back for an earlier one — holding it back is head-of-line blocking, the exact cost this exists to avoid. Put a sequence number in your own payload if you need order. |
| **Following a moved peer costs a round trip** | An `Endpoint` follows a peer that changes address, but only after challenging the new address and being answered — nothing is sent there before that. A `Connection` does not follow a *server* that moves: its socket is connected to one address. Measured: a NAT rebind no longer ends the session. |
| **A silent peer must be told to speak** | A NAT forgets an idle mapping — thirty seconds on plenty of equipment — after which inbound datagrams have nowhere to go, with both ends still holding a good session. `set_keepalive` sends a 38-byte frame through the quiet, and is off by default so a sleeping sensor is not woken by its own transport. |
| **Silence is not evidence of death** | `set_peer_timeout` releases a peer nothing authenticated has been heard from, but a quiet peer and a departed one look identical unless keep-alives are on to make the silence mean something. Both are off by default, and turning on the timeout alone will drop peers that are merely asleep. |
| **Path MTU discovery runs only where asked, and on Windows cannot see fragmentation** | The 1200-byte default is safe anywhere and gives up a fifth of an ethernet frame. Raise the ceiling with `set_max_datagram` and each session starts at 1200, probes upward, and falls back to 1200 when a large reliable frame has to be resent and a check of the size in use goes unanswered, or at the next ten-minute re-check. On Linux, Android and Apple platforms the don't-fragment bit is set, so an answered probe crossed whole ([D89](docs/DECISIONS.md#d89--the-dont-fragment-bit-where-a-safe-crate-can-set-it)). On Windows nothing safe can set it, and a probe split on the way still comes back answered, so a session there can settle on frames that cross in pieces ([D85](docs/DECISIONS.md#d85--path-mtu-discovery-without-the-dont-fragment-bit)). |
| **One loop serves every peer** | A message arriving behind a burst waits for it. With 23 busy peers the median grows about half again and p95 about sevenfold — 280 µs against 43 idle. |

### Scope

| | |
|---|---|
| **Not for browsers** | Nothing here speaks HTTP or WebRTC. Both ends must be software you control. |
| **Reaching a peer behind a NAT takes a third party** | A `Rendezvous` that both peers can reach introduces them once *both* have asked for each other; they punch through their NATs and connect directly, or through its relay where a symmetric NAT makes that impossible ([D86](docs/DECISIONS.md#d86--rendezvous-and-relay-both-sides-must-ask)). The relay carries ciphertext it cannot read, but sees who talks to whom and how much. Finding a peer's key in the first place is still yours. |
| **UDP only** | A QUIC backend would slot into the `Transport` trait, which is defined over datagrams; it is not written. **TCP would not** — it is a stream, so it needs a length prefix read before authentication, which is the one thing the header design avoids, and it reinstates the head-of-line blocking this exists to escape ([D40](docs/DECISIONS.md#d40--tcp-is-not-a-backend-it-is-a-different-protocol)). |

---

## Status

**Working:** handshake, data sent with the handshake, authenticated framing,
replay protection, reorder tolerance, capability negotiation, per-message
reliable delivery, messages split across frames, congestion control, session
resumption, many peers on one socket, outbound dialling on that same socket,
two security modes, address migration, key replacement within a session,
path MTU discovery up to a raised ceiling, optional NAT keep-alive, NAT traversal through a
rendezvous with a relay to fall back on, finding peers by a shared group
secret, optional peer timeouts, optional
length-masking padding, typed payload codecs, optional Zstandard compression.

**Not built:** ordered delivery, finding peers who share no secret, a QUIC
backend, bit-packed deltas —
each with its consequence under [Limitations](#limitations).

**Not audited.** This is `#![forbid(unsafe_code)]`, cross-validated against an
independent Noise implementation, and has a conformance suite pinning every
normative constant — none of which is a substitute for review by someone who
breaks protocols for a living. Injecting packet loss found a bug that lost
messages outright while 179 tests passed, and injecting jitter later found
another that reported *success* for a message it had given up on, while 304
did. That is the honest measure of what testing alone catches.

**On crates.io, unaudited, deliberately.** `fectp` and `fectp-core` are
published at `0.1.0`. [D65](docs/DECISIONS.md#d65--publishable-and-not-published-until-it-has-been-audited)
held them back for a review, and [D74](docs/DECISIONS.md#d74--published-unaudited-with-the-disclosure-moved-to-where-it-is-read)
reversed that when the review was decided against — with D65's argument kept
beside it rather than rewritten. What replaces the gate is where the disclosure
sits: in the crate description crates.io shows in search results, and as a
warning block at the top of docs.rs. [THREAT-MODEL.md](docs/THREAT-MODEL.md) is
the long form of what is and is not claimed.

`cargo test --workspace` runs 467 of them and they pass. Linked for
`thumbv7em-none-eabihf`, the whole protocol costs
**23.8 KiB of flash** and needs 358 bytes of session state — 1,414 with reliable
delivery — plus the caller's buffers.

---

## Verification

Six things are checked mechanically, each because trusting it by eye had
already failed somewhere.

| What | How | Why |
|---|---|---|
| The handshake | [`interop.rs`](crates/fectp-core/tests/interop.rs) runs it against [`snow`](https://docs.rs/snow), an independent Noise implementation, **in both roles** | Any divergence in the key schedule, transcript hash, HMAC or HKDF makes the other side's decryption fail |
| The specification | [`spec_conformance.rs`](crates/fectp-core/tests/spec_conformance.rs) pins every constant [SPEC.md](docs/SPEC.md) states, and [`spec_independent.rs`](crates/fectp-core/tests/spec_independent.rs) is a second implementation written from the document alone | A spec that drifts is worse than none. Writing the second one found the two disagreeing about identifiers at the wrap — the code was wrong and the document was silent |
| The parsers | [`malformed_input.rs`](crates/fectp-core/tests/malformed_input.rs) puts arbitrary bytes through each decoder, and tampers with or truncates real frames | It found the varint decoder accepting overlong encodings, so a value had two spellings |
| The layers that keep state | [`reliability_model.rs`](crates/fectp-core/tests/reliability_model.rs), [`replay_model.rs`](crates/fectp-core/tests/replay_model.rs) and the reassembly model in [`pipeline.rs`](crates/fectp/src/pipeline.rs) drive each through generated orderings, with directed tests where a generator cannot reach the state | Every operation was individually correct; the bugs were in the sequences |
| The documentation | [`doc_snippets.rs`](crates/fectp/tests/doc_snippets.rs) extracts every Rust block from this file and [USAGE.md](docs/USAGE.md) and compiles it | A hand-written tour is a *copy*: it compiles happily while the original goes stale, which is how six calls kept passing an argument removed three commits earlier |
| What is *not* built | [`check-claims.py`](.github/check-claims.py) reads the three lists that say something is absent and refuses any entry the Working list or a public name contradicts | Twice a feature was built and left in such a list — congestion control for three commits, address migration for longer, in the paragraph docs.rs shows first |

All of it runs on every push — [`ci.yml`](.github/workflows/ci.yml) — across
Linux, macOS and Windows, and in each feature configuration separately. That
last part is not fussiness: `cargo test --workspace` unifies features across the
graph, and the bench crate turning on `compress` was hiding a suite that failed
without it.

An independent implementation needs an off-the-shelf Noise library — both
patterns used exist for C, Go, Python, Java and JavaScript — plus the framing:
three fixed-size binary layouts and the transforms.

---

## Building

```bash
cargo test --workspace --features fectp/compress
```

Zstandard needs a C toolchain, so it is opt-in. Without it everything still
works; payloads simply go uncompressed, and the built-in integer transforms
still apply.

### Examples

```bash
cargo run -p fectp --example keys                        # identities: prints how to run it
cargo run -p fectp --example echo  --features compress   # the shortest pair
cargo run -p fectp --example mesh  --features compress   # many peers, one socket
cargo run -p fectp --example tour  --features compress   # every documented snippet
```

---

## Documentation

| | |
|---|---|
| [USAGE.md](docs/USAGE.md) | Task-by-task guide. Every snippet is compiled. |
| [API.md](docs/API.md) | The complete API, and where it is untidy. |
| [SPEC.md](docs/SPEC.md) | Normative wire format, for an independent implementation. |
| [formal/](docs/formal/) | Symbolic models of the parts a published analysis does not cover, what they proved, and what they cannot say. |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version, and what a version number promises. |
| [SECURITY.md](SECURITY.md) | What is known to be weak, and how to report what is not. |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | Who this assumes is attacking, what is claimed against them with the evidence, and what is not claimed at all. |
| [test-vectors.txt](docs/test-vectors.txt) | Fixed inputs and the exact bytes this produces, for checking an implementation of SPEC.md against. |
| [DECISIONS.md](docs/DECISIONS.md) | Why it is built this way, including what was measured and got changed. |
| [BENCHMARKS.md](docs/BENCHMARKS.md) | Full comparison, with the methodology and the mistakes. |
| [ADDING-A-CODEC.md](docs/ADDING-A-CODEC.md) | Supporting a new data shape. |
| [FIXING-A-BUG.md](docs/FIXING-A-BUG.md) | How a fix is verified here, and the ways tests have passed without testing anything. |
| [RELEASING.md](docs/RELEASING.md) | Publishing to crates.io — the order the two crates go in, and what had to change to make them publishable. |
| [OTHER-LANGUAGES.md](docs/OTHER-LANGUAGES.md) | Using it from Python, Java, C, C++, TypeScript or Node — the C ABI in `crates/ffi`, what a wrapper costs, and why a browser cannot. |
| [footprint/README.md](crates/footprint/README.md) | What it costs on a microcontroller, measured on a linked image. |
| [project_description.md](project_description.md) | The original brief. Kept unedited, with a map of where the implementation departed from it and why. |

---

## Licence

BSD 3-Clause. See [LICENSE](LICENSE).
