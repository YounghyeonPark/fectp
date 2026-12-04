# Changelog

`fectp` and `fectp-core` carry the same version and move together. What a
version number promises — and the difference between the crate version and the
wire version, which is 1, and 2 since 0.4.0 — is in
[RELEASING.md](docs/RELEASING.md).

The reasoning behind anything here is in [DECISIONS.md](docs/DECISIONS.md),
which is the long form: this file says what changed, that one says why.

## Unreleased

Nothing yet.

## 0.5.0 — 2026-12-04

**A minor release** for the Rust API: every function that takes a random
number generator now takes a `rand_core` 0.10 one. Nothing on the wire changes;
0.4.0 and 0.5.0 peers interoperate. The C ABI is unchanged; the Python and npm
packages are republished at 0.5.0 because the library they carry is built on
the new dependencies. D91.

- X25519 from `x25519-dalek` 3.0.0 and `curve25519-dalek` 5.1.0, which fix
  RUSTSEC-2026-0620. FECTP was not affected by it, but no longer needs to
  ignore it.
- `rand_core` 0.6 → 0.10 in every public signature. `R: RngCore + CryptoRng`
  becomes `R: CryptoRng`. Where you passed `rand_core::OsRng`, pass
  `rand_core::UnwrapErr(getrandom::SysRng)` (`getrandom` 0.4 with the
  `sys_rng` feature).
- `fectp-core`'s `std` feature no longer turns on `rand_core/std`; 0.10 has
  none.

## 0.4.0 — 2026-12-04

**A minor release**: the MSRV rises, and two things that used to be accepted
are refused at the default settings (RELEASING.md). Wire versions 1 and 2;
version 1 is as it was, frame for frame. The C ABI gains functions, so the
Python and npm packages are republished.

**Protocol version 2: post-quantum key agreement.** The full handshake becomes
`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with an ML-KEM-768 shared secret as
the `psk`, so a session recorded today stays closed to a future quantum
computer unless ML-KEM falls too. Identities are still X25519. The opening
flight is two datagrams. Specified in [SPEC-v2.md](docs/SPEC-v2.md), with
byte-for-byte vectors in [test-vectors-v2.txt](docs/test-vectors-v2.txt). D90.

- `Connection::connect_post_quantum` and `Connection::is_post_quantum`.
- `Endpoint::set_post_quantum(PostQuantum)`: `Off`, `Accept` (the default:
  connect in version 1, answer both), `Connect`, `Require`. Also
  `post_quantum()` and `is_post_quantum(peer)`, and the constants
  `MAX_PENDING_KEM_KEYS`, `MAX_PENDING_KEM_KEYS_PER_IP` and
  `KEM_KEY_TIMEOUT`.
- `fectp-core`, behind a new `post-quantum` feature that is off by default
  because ML-KEM needs more stack than a 32 KiB microcontroller has:
  `Initiator::post_quantum`, `write_kem_key`, `Responder::accepts_kem_key` and
  `write_response_with_kem_key`, and `HandshakeState::initiator_psk2`,
  `responder_psk2` and `set_psk`. `fectp` and the C ABI turn it on.
- C ABI: `fectp_initiator_new_post_quantum`, `fectp_initiator_write_kem_key`,
  `fectp_responder_version`, `fectp_responder_accepts_kem_key`,
  `fectp_responder_write_response_with_kem_key` and `fectp_session_version`.
  Python and TypeScript have the same, as `post_quantum=True` /
  `postQuantum` on `Initiator` and methods beside it.

**Changed, and possibly breaking:**

- **MSRV 1.87** (was 1.85), which `ml-kem` sets.
- **`set_handshake_reply` takes at most 42 bytes while version 2 is
  answered**, which it is by default; the ML-KEM ciphertext takes the rest of
  the datagram. `set_post_quantum(PostQuantum::Off)` restores 1,130.
- **A version-2 opening frame now reaches `Responder::read_init`.** It reads
  successfully and `write_response` then refuses it; check
  `Responder::version()` (from C, `fectp_responder_version`).
- `Header` has a `version` field, `FrameType` a `KemKey` variant, and
  `ResumptionTicket` a version: `version()` and `from_key_and_version`. A
  ticket rebuilt with `from_key` resumes in version 1.

**Fixed:** a handshake reply was resent nine times, not the eight
`HANDSHAKE_REPLIES` allows.

A firmware image without the feature is 460 bytes larger (24,368 bytes of
flash); with it, ML-KEM-768 adds 16,060.

## 0.3.2 — 2026-10-22

**The crates only**, with new public items and nothing changed under
existing ones at the default settings, so a patch release (RELEASING.md).
Wire version 1. New dependencies, target-specific: `rustix` on Linux and
Android, `nix` on Apple platforms. The Python and npm packages are not
republished: the C ABI has not changed.

**A relayed session follows a client whose NAT moves it.** A relay port used
to keep the first address it recorded, so a NAT that gave a client a new
mapping ended the session. A client now proves its address with a MAC keyed
by the relay token rather than the token itself, so the port can safely
record a new one; it does so on the client's next resend and every 20 s
(`RELAY_REFRESH`). Clients and rendezvous of 0.3.1 still work with this
version both ways, without the following (D87, SPEC A.4–A.5).

**Finding peers by a shared secret.** `Endpoint::join_group` joins a group at
the rendezvous; its other members are raised as `Event::PeerDiscovered`, ready
to be introduced. The rendezvous sees only a tag derived from the secret, and
every member's key comes with a certificate made from the secret, which the
rendezvous cannot forge. The secret must be sixteen random bytes or more
(`Error::GroupSecretTooShort`). D88, SPEC A.7.

**Path MTU discovery measures what crosses whole, on Linux, Android and Apple
platforms.** While discovery is on and the ceiling raised, sockets forbid
fragmenting —
`IP_PMTUDISC_PROBE` through `rustix`, `IP_DONTFRAG` through `nix`, each a
target-specific dependency — so a probe too large for the path is dropped
rather than split and answered. Windows is unchanged. A datagram too long for
the local interface is now a lost datagram rather than an error out of
`Endpoint::poll`. D89.

## 0.3.1 — 2026-10-22

**The crates only**, with new public items and nothing changed under existing
ones, so a patch release (RELEASING.md). Wire version 1; every frame is as it
was. The Python and npm packages are not republished: the C ABI has not
changed.

**An `Endpoint` can run on a socket of your making.** `Endpoint::bind_socket`
takes anything implementing the new `DatagramSocket` trait — send one
datagram, wait for one with a timeout, say where it is bound. `bind` is
unchanged and still makes a UDP socket. It is how this crate's tests now put
endpoints behind emulated NATs, which a real socket on loopback cannot be.

**NAT traversal through a rendezvous.** A new `Rendezvous` type, which two
peers behind NATs can both reach, introduces them once both have asked for
each other (`Endpoint::connect_rendezvous`, `Endpoint::introduce`); they punch
through their NATs and connect directly, or through its relay where a
symmetric NAT makes that impossible, still encrypted between the two of them.
New `Event::IntroductionFailed`, `Error::NoRendezvous`, and
`Endpoint::observed_addr` and `is_relayed`. A rendezvous bound to a wildcard
address relays only once `set_relay_address` says where clients reach it. SPEC Appendix A; the wire format
of every frame is unchanged (D86).

## 0.3.0 — 2026-10-21

**The crates.** crates.io goes from 0.2.1 to 0.3.0: 0.2.2 was the bindings'
alone, built from earlier source, and the crates skip the number rather than
let `fectp` 0.2.2 mean two different things. Minor rather than patch because
of the 0-RTT limit below: a call that worked can now be refused, and Cargo
would take a 0.2.x release into an existing build without asking. Wire
version 1. The Python and npm packages are not republished: the C ABI they
wrap has not changed.

**Path MTU discovery, up to a ceiling you raise.** With `set_max_datagram`
above 1200, a session whose peer supports it starts at 1200, probes upward,
and uses the largest size answered. It falls back to 1200 when a large reliable
frame has to be resent and a check of the size in use goes unanswered, or at
the next ten-minute re-check. On by default; `set_path_mtu_discovery(false)` restores sending at
the ceiling from the start. At the default ceiling of 1200 nothing changes.
fectp does not control the don't-fragment bit, so a size that crosses in
pieces can be settled on (D85). New capability bit `CAP_PMTU_PROBE` (SPEC's
`PMTU_PROBE`) and a padded path challenge
(SPEC §5.8.7); older peers ignore the bit and are never probed, and the wire
version is still 1.

**`Endpoint::max_payload(peer)`**, since the limit can now move during a
session. `Connection::max_payload` and its siblings move the same way.

**Handshake frames stay at 1200 bytes** whatever the ceiling is raised to,
including a handshake reply and data sent with the opening frame: nothing
about the path is known while a handshake runs.

**Data sent with a handshake fits in 1200 bytes with the handshake.** The
opening datagram had been allowed 1200 bytes of payload *plus* the handshake's
118, so it could go out at 1318 bytes at the default ceiling — past the 1200
the default exists for, and past the 1280 an IPv6 link need carry. The payload
is now held to 1082 bytes with a public key and 1122 resuming or with a
pre-shared key, and a larger one is refused with `PayloadTooLarge` stating the
limit, where it had failed as "output buffer too small". Opening frames of the
old size from older peers are still accepted.

**A retransmission is resealed at the size it was first sent at.** It had been
resealed at the session's current limit, which never moved before; lowered, it
refused the frame and the error ended `Endpoint::poll` for every peer.

## 0.2.2 — 2026-10-20

**Bindings only.** `fectp` on PyPI and `@younghyeonpark/fectp` on npm. The
crates stay at 0.2.1 on crates.io: `fectp-core` and `fectp` have not changed by
a line since, so there is nothing new to publish there. Wire version 1.

**Linux arm64.** Both packages now carry the library for a Raspberry Pi on a
64-bit OS, AWS Graviton and other arm64 Linux with glibc 2.28 or newer, built
and install-tested natively on arm64 in CI (D84).

### Already in the bindings' first release, 0.2.1

The bindings were first published as 0.2.1 — PyPI on 2026-10-17, npm on
2026-10-19 — from `main` after the crates' 0.2.1, and carried the two entries
below. This file had left them under Unreleased.

**The Python and TypeScript bindings are packaged, with the library inside.**
Wheels for Windows x64, Linux x64 (glibc 2.28 or newer) and macOS (both
architectures), and one npm package carrying all three, built and
install-tested on each platform in CI: `pip install fectp`, and
`npm install @younghyeonpark/fectp` — scoped, because npm refused the bare
name as too close to `ftp` (D83).

**A secure element or HSM can hold the key from C, Python and TypeScript.**
`fectp_identity_from_key` takes a public key and a function that performs the
Diffie-Hellman; the private key never reaches the library. Python's
`Identity.from_key` and TypeScript's `Identity.fromKey` wrap it around an
ordinary function, and a failure there — a locked device, a thrown exception —
ends the handshake with `KeyUnavailable` carrying the original as its cause.
New C error code `FECTP_ERR_KEY`. The crates published on crates.io are
unchanged by this; it is the C ABI and the bindings (D82).

## 0.2.1 — 2026-10-02

Wire version 1, unchanged: the test vectors are byte-identical to 0.2.0's and
`interop.rs` still agrees with `snow` in both roles, so peers built from 0.1.0,
0.2.0 and this talk to each other. A patch release under the policy in
RELEASING.md — public items were added and none removed or changed, checked
against the `v0.2.0` tag.

**If you run an `Endpoint` on Windows, take this one.** The first entry below
was losing a share of received datagrams on that platform in every earlier
release.

**On Windows, an `Endpoint` no longer loses datagrams while it waits.** Polling
with a timeout shorter than the gap between arrivals lost a share of what
arrived — polled every 10 ms against a peer sending every 13 ms, as much as a
fifth, on loopback. A timed-out read on an unconnected Windows socket can take
a datagram with it. The endpoint's socket is now non-blocking on Windows and
waits by peeking, which takes nothing; while datagrams keep arriving it reads
them exactly as before. Reliable messages were retransmitted, so what this cost
was latency on those and loss on unreliable ones. Linux, macOS and
`Connection` are unaffected (D80).

**A handshake path slower than the cold schedule is now learned.** Such a path
resent its opening frame on every handshake and was never measured, because a
resent handshake cannot be sampled. An `Endpoint` now keeps a floor on the next
handshake's first wait for that address, taken from what a resent reply can
bound, so the next handshake is answered first time and measured. Paths slower
than the whole handshake budget still need `set_handshake_attempts`. No wire
change (D79).

**A secure element or HSM can hold an `Endpoint`'s or `Connection`'s long-term
key.** `Endpoint::bind_with_key` and `Connection::connect_with_key` take
anything implementing `StaticKey` — a device that performs the Diffie-Hellman
and never releases the key — in place of an `Identity`. 0.2.0 gave that seam to
`fectp-core` only, which served a constrained device linking the core directly
and not a server, which is the commoner reason to want it (D78).

Nothing published changed. `bind` still takes an `Identity`, `public_key()`
still returns `Option<&PublicKey>`, and the wire is untouched — the test
vectors are byte-identical and `interop.rs` still agrees with `snow` in both
roles. `fectp-core` is not modified, so the `no_std` footprint does not move.

New names, all in `fectp`: `SharedKey`, the two constructors above, and
re-exports of `StaticKey`, `DHLEN` and `ProtocolError` — the last three so an
element can be implemented against this crate alone, which it could not be
before.

**README and USAGE.md said this was impossible, and had been wrong since
0.2.0.** Both told readers a secure element "cannot be used without a change to
`fectp-core`"; that change shipped in 0.2.0 and neither sentence was revised.
Corrected, along with the gaps table row that described a cost the
implementation turned out not to have.

**`StaticKey` is re-exported at the crate root**, as `Keypair`, `PublicKey`,
`ANONYMOUS` and `DHLEN` already were. It shipped in 0.2.0 reachable only as
`fectp_core::keys::StaticKey`, so somebody who wrote `use fectp_core::Keypair`
had to reach a module deeper for the trait it implements. The old path still
works; this adds the short one. A test now uses every key name through the root
so the set cannot drift again.

## 0.2.0 — 2026-09-22

Wire version 1, unchanged. A peer built from 0.1.0 and one built from this talk
to each other: the test vectors are byte-identical and the handshake still
agrees with `snow` in both roles, which is what makes that a measurement rather
than an intention.

**Also in this release, and touching no behaviour:** the codebase is now
formatted with `rustfmt` at its defaults, enforced in CI (D77).
`.git-blame-ignore-revs` names the commit that applied it, so blame steps over
it rather than stopping there.

**A long-term key can live in a secure element.** `fectp-core` takes a
`StaticKey` — `public()` and a fallible `dh()`, which is everything the protocol
does with a static private key — so an element or HSM that never releases the
key can be used. `Keypair` implements it and so does `&T`, because a device is
owned by the application and lent to a handshake rather than given away. New
`Error::KeyUnavailable` for a device that is busy, locked or absent, which an
in-memory key never is. Costs 50 bytes of flash. See D76.

`Endpoint` and `Connection` still require a `Keypair`; the case this closes is
the constrained one, which uses the core directly.

**Breaking:** `Initiator` and `Responder` are generic over the key type with a
default, so `Initiator` still means `Initiator<Keypair>` — but
`Initiator::OVERHEAD` no longer infers. Use `INITIATOR_OVERHEAD` and
`RESPONDER_OVERHEAD`, which are free constants with the same values, or name
the parameter. The wire format is unchanged: the test vectors pass untouched
and the handshake still agrees with `snow` in both roles.

## 0.1.0 — 2026-09-16

First published version. Wire version 1.

**What it is.** A UDP transport with a `Noise_IK_25519_ChaChaPoly_BLAKE2s`
handshake, an `NNpsk0` resumption that costs one Diffie-Hellman instead of
four, reliable and unreliable delivery, fragmentation, a replay window, address
migration behind a path challenge, and typed payload transforms. `fectp-core`
is `no_std` and allocation-free. Linked for `thumbv7em-none-eabihf` the whole
protocol costs **23,896 bytes of flash**; session state is 358 bytes, or 1,414
with the reliable-delivery queue, measured as `size_of` on the host by
`cargo run -p fectp-core --example sizes` rather than on the target — a 32-bit
target differs only trivially, and the example says so.

**Not audited, and no audit is coming.** That is a decision (D74), not a
backlog item. [THREAT-MODEL.md](docs/THREAT-MODEL.md) is what stands in its
place: what is claimed, with the test or model behind each claim, and — the
part worth reading first — what is not claimed and what is known to be weak.

**Interoperating from another language.** The C ABI is `crates/ffi`, which is
not published; build it from the repository. Python and TypeScript bindings sit
on it. [test-vectors.txt](docs/test-vectors.txt) is fixed inputs and expected
bytes for an independent implementation, and [SPEC.md](docs/SPEC.md) is written
to be implemented from rather than read alongside the code.

**Known weaknesses at this version.** Each is in
[THREAT-MODEL.md](docs/THREAT-MODEL.md) with whatever evidence there is, and
that differs by item: some are pinned by committed tests, one rests on a
throwaway probe, and two are stated because there is nothing to measure. Each
bullet says which.

- 0-RTT data is replayable and has no forward secrecy.
- In pre-shared-key mode nothing answers replay of an opening frame, because
  the configured key is not consumed the way a resumption ticket is.
- A first contact's address is never validated, so an application that answers
  0-RTT with a large reliable message reflects. A throwaway probe turned 136
  bytes in into 28,870 out over twelve seconds; `unproved_address.rs` pins that
  the reply goes out at all and that an unreliable send is capped at one frame,
  but nothing in the suite reproduces the ratio.
- A stranger can flush the resumption ticket store, costing every peer a full
  handshake on its next reconnect.
- Nothing in this repository is constant-time and no test measures timing;
  what constant-time behaviour exists comes from `chacha20poly1305` and
  `x25519-dalek`.
- Frame length follows payload *content* whenever coding runs, which it does by
  default from 32 bytes up — Zstandard from 1024 with the `compress` feature.
  That is a compression side channel and nothing measures it. Padding is
  available and off by default.
- A handshake reply's eight sequence bytes and four known flag bits are neither
  compared nor authenticated. Nothing reads them today, and
  `handshake_mutation.rs` pins the exact set so that a change which gave them a
  meaning fails there first.
