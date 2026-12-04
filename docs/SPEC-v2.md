# FECTP wire specification, version 2 — post-quantum key agreement

**Normative.** Implemented in 0.4.0 behind `fectp-core`'s `post-quantum`
feature, which `fectp` and the C ABI enable. D90 in `DECISIONS.md` records
why it is shaped as it is and what review changed.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be
interpreted as in RFC 2119.

This document describes only what version 2 changes. Everything it does not
mention is as in `SPEC.md` version 1, and section numbers below refer to that
document.

## 1. What this is for

The threat is *harvest now, decrypt later*. Someone records version-1 traffic
today and keeps it until a quantum computer can solve X25519; then every
public-key session they kept opens. That adversary is passive today and needs
nothing from the endpoints now except the recording.

Version 2 makes a public-key session's keys depend on ML-KEM-768 (FIPS 203)
as well as X25519, so a recording stays closed unless both are broken.

### 1.1 What it does not change

- **Authentication stays X25519.** An adversary with a quantum computer *at
  handshake time* can still impersonate a peer whose static key it has solved.
  Defending against that needs post-quantum identities, which means
  KEM-sized static keys (1,184 bytes rather than 32) and a different key
  distribution story. That is out of scope here, as it is for the hybrid key
  exchanges now deployed in TLS, SSH and Signal.
- **Static keys stay 32 bytes.** Nobody who distributes a responder's public
  key today has to change how they do it.
- **0-RTT data in a full handshake is not protected by ML-KEM** (§3.4).
- **Pre-shared-key mode needs nothing.** `NNpsk0` already mixes the
  pre-shared key into every session key, so a recording of a pre-shared-key
  session does not open by breaking X25519 alone, provided the secret has
  real entropy (32 random bytes or more). Pre-shared-key mode therefore stays
  in version 1 (§3.8).
- **Resumption needs nothing.** Its key is derived from the session it
  resumes (§4.6). A ticket from a version-2 session carries that session's
  protection into the resumed one.

## 2. Why the design is shaped as it is

### 2.1 The size problem

Version 1 keeps every handshake frame within 1,200 bytes, so that it crosses
an IPv6 minimum-MTU path without fragmenting. ML-KEM-768 sizes:

| item | bytes |
|---|---|
| encapsulation key (`ek`) | 1,184 |
| ciphertext (`ct`) | 1,088 |
| shared secret | 32 |
| decapsulation key, expanded / as seed | 2,400 / 64 |

An `ek` cannot travel inside any authenticated frame: 14 bytes of header plus
1,184 plus a 16-byte tag is 1,214. Only a ciphertext fits. So the first flight
has to be two datagrams, and the design question is how to split it without
making the responder hold unauthenticated state.

ML-KEM-512 would fit in one frame (`ek` 800, `ct` 768), at the cost of 0-RTT
room falling from 1,082 to 282 bytes and of using the parameter set nobody
else deploys. Raising the 1,200-byte ceiling would fragment on exactly the
paths it exists for. Neither is proposed.

### 2.2 The split

Message 1 stays one authenticated frame. The `ek` follows in a second frame
that carries no tag at all, because message 1 has already committed to it:

```
-> HandshakeInit   header || e || s || payload{caps, H(ek), 0-RTT}   authenticated
-> KemKey          header || ek                                      checked against H(ek)
<- HandshakeResponse  header || ct || e || payload{caps, data}
```

The responder authenticates `HandshakeInit` exactly as in version 1, and only
then holds anything. A `KemKey` is accepted only when its hash matches the
commitment in a handshake that has already authenticated, so a stranger can
neither make the responder buffer bytes nor make it run ML-KEM.

### 2.3 How the KEM result enters the keys

The pattern is `IKpsk2`: version 1's `IK` with a pre-shared key mixed in at
the end of message 2. The pre-shared key is not pre-shared; it is the ML-KEM
shared secret, which the responder learns by encapsulating to `ek` and the
initiator by decapsulating `ct`.

This keeps the handshake a standard Noise pattern, checkable against existing
Noise libraries. It is the pattern WireGuard uses with the same primitives,
and Rosenpass's approach to post-quantum WireGuard is to feed a KEM-derived
key into that same slot; here the KEM runs inside the handshake rather than
beside it.

Because `psk` is mixed into the chaining key alongside the four Diffie-Hellman
results, the session keys are secret if **either** X25519 **or** ML-KEM-768
holds against the adversary in question.

## 3. The protocol

### 3.1 Versioning

`version` is `2` in the header of every frame of a version-2 session,
handshake and data alike. A session's version is fixed by its first frame and
never changes.

The type table is version 1's, with one addition:

| `type` | meaning |
|---|---|
| 14 | `KemKey` — the initiator's ML-KEM encapsulation key (§3.3) |

Types 10–13 stay retired.

**There is no negotiation and no fallback.** The initiator decides which
version it speaks to a peer. An initiator configured for version 2 MUST NOT
retry in version 1 when a version-2 handshake fails: a fallback an attacker
can trigger by dropping frames is a downgrade. A responder MAY accept both
versions and MAY be configured to refuse version 1. A version-1 responder
discards version-2 frames under the existing rule (§3.1), and the initiator's
handshake times out.

### 3.2 Suite

```
Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s    (full handshake)
Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s   (resumption and pre-shared-key mode, unchanged)
KEM: ML-KEM-768 (FIPS 203)
```

The full-handshake protocol name is 37 bytes and is hashed, as in §2.1. The
prologue is the 14-byte `HandshakeInit` header as in §4.1; it carries
`version = 2`, so a version-2 transcript can never match a version-1 one or
anyone else's use of the same pattern.

Two labels are new:

```
ek_commit = BLAKE2s-256("fectp/2 kem key" || ek)
psk       = BLAKE2s-256("fectp/2 kem" || K || ct)
```

where `K` is the 32-byte ML-KEM shared secret. Hashing `ct` into `psk` binds
the ciphertext into the key schedule even though it is not in the transcript.
ML-KEM is believed not to need this; it costs one BLAKE2s pass over 1,088
bytes and removes the question.

### 3.3 Message 1 — `HandshakeInit` and `KemKey`

The initiator generates a fresh ML-KEM-768 key pair for each handshake
(retransmissions of the same handshake reuse it) and computes `ek_commit`.

```
HandshakeInit = header(14) || e(32) || EncryptAndHash(s)(48)
              || EncryptAndHash(caps || ek_commit || application_data)(N+56)
KemKey        = header(14) || ek(1184)
```

Noise token processing for `HandshakeInit`:

1. `e` — write `e.public`; `MixHash(e.public)`; **`MixKey(e.public)`**
2. `es` — `MixKey(DH(e, rs))`
3. `s` — `EncryptAndHash(s.public)`
4. `ss` — `MixKey(DH(s, rs))`
5. payload — `EncryptAndHash(caps || ek_commit || application_data)`

Step 1's `MixKey` is the psk-pattern rule already required in §4.7; it applies
to every `e` token of `IKpsk2`, including this one, although the `psk` token
itself comes only in message 2.

`HandshakeInit` is `150 + len(application_data)` bytes, so 0-RTT data is at
most 1,050 bytes (version 1: 1,082). A receiver MUST reject a shorter frame.
`KemKey` is exactly 1,198 bytes and MUST be rejected at any other length. Its
`session_id` is the handshake's; its `sequence` is 0 as for every handshake
frame (§3.4).

The initiator SHOULD send `HandshakeInit` before `KemKey`, and retransmits
both together.

### 3.4 What 0-RTT data gets

`application_data` in `HandshakeInit` is encrypted under keys derived from
`es` and `ss` only. ML-KEM has not run yet. It therefore has version 1's 0-RTT
properties exactly (§4.4.1) **and is not protected against a recording**.
Implementations MUST document this, and a caller who wants 0-RTT data that a
future quantum computer cannot read should send it in a resumed session from a
version-2 ticket, whose key already depends on ML-KEM.

### 3.5 What a responder does

On `HandshakeInit`: process it as in version 1. If it authenticates, keep the
handshake state, the initiator's address and `session_id`, and `ek_commit`,
and wait for `KemKey`. Do not send message 2 yet. A responder MUST bound how
many handshakes wait like this and how long each waits, and SHOULD bound how
many one source address may hold whatever its port, so that one sender cannot
push others out. The reference implementation holds 64, at most 8 per IP
address, for 10 seconds each.

On `KemKey`:

1. Find the pending handshake by `(source address, session_id)`. None → discard.
2. `BLAKE2s-256("fectp/2 kem key" || ek)` must equal `ek_commit`. Otherwise
   discard the frame and keep waiting; the real one may still arrive.
3. Run the FIPS 203 §7.2 encapsulation-key check. If it fails, the
   authenticated initiator sent a malformed key: discard the pending
   handshake.
4. Encapsulate with fresh randomness to get `(ct, K)`; compute `psk`.
5. Write message 2 (§3.6) and complete the session.

A `KemKey` that arrives before its `HandshakeInit` is discarded. Holding it
would be exactly the unauthenticated buffering this design exists to avoid;
the initiator's retransmission recovers it, and back-to-back datagrams are
seldom reordered.

A repeated `HandshakeInit` or `KemKey` for a handshake already answered is
handled as a repeated version-1 `HandshakeInit` is — never by handshaking
again — with one restriction. Message 2 is at least 1,158 bytes, so a
responder that sends it again MUST do so only in answer to a frame at least
that long: in practice a repeated `KemKey`, which a retransmitting initiator
sends with every `HandshakeInit`. Answering a repeated `HandshakeInit`, or any
shorter frame naming the session, would let a sender who forges a victim's
address buy over a kilobyte for each 14 bytes it sends.

### 3.6 Message 2 — `HandshakeResponse`

```
HandshakeResponse = header(14) || ct(1088) || e(32)
                  || EncryptAndHash(caps || application_data)(N+24)
```

Token processing:

1. `e` — write `e.public`; `MixHash(e.public)`; `MixKey(e.public)`
2. `ee` — `MixKey(DH(e, re))`
3. `se` — as in §4.5
4. `psk` — `MixKeyAndHash(psk)`
5. payload — `EncryptAndHash(caps || application_data)`

The initiator reads `ct` first, decapsulates it with the key pair it generated
for this handshake, computes `psk`, and then processes the Noise message. A
`ct` an attacker altered decapsulates (by ML-KEM's implicit rejection) to an
unrelated `K`, so the payload fails to authenticate and the frame is
discarded like any other forgery; the initiator keeps waiting.

The frame is `1158 + len(application_data)` bytes, so a responder's data in
message 2 is at most **42 bytes** (version 1: 1,130). A receiver MUST reject a
frame shorter than 1,158 bytes.

`Split()`, resumption keys and tickets follow §4.5.1 and §4.6 unchanged.

### 3.7 Amplification and cost

The responder sends at most 1,200 bytes, and only after receiving at least
1,348 (150 + 1,198), so the handshake does not amplify.

A stranger costs the responder what version 1 already costs: two X25519
operations to reject a `HandshakeInit`. ML-KEM runs only for a handshake that
has authenticated and whose `KemKey` matches its commitment.

### 3.8 Resumption and pre-shared-key mode

Resumption is unchanged in layout and processing, with `version = 2` in the
header. A responder MUST redeem a ticket only in the version of the session
that issued it: a version-1 ticket offered in a version-2 `ResumeInit` would
yield a session labelled post-quantum whose key is not. A ticket stored outside
the implementation therefore has to keep its version with it.

Pre-shared-key mode (`SPEC.md` §1.2.1) has no version 2. It needs none (§1.1),
and a second spelling of the same handshake would only be a second thing to
get wrong. Its frames carry `version = 1`.

## 4. Constants added or changed

| name | version 1 | version 2 |
|---|---|---|
| `VERSION` | 1 | 2 |
| `KEM_EK_LEN` | — | 1184 |
| `KEM_CT_LEN` | — | 1088 |
| `KemKey` frame | — | 1198 |
| Minimum valid `HandshakeInit` frame | 118 | 150 |
| Minimum valid `HandshakeResponse` frame | 70 | 1158 |
| 0-RTT limit, full handshake | 1082 | 1050 |
| Responder data in message 2 | 1130 | 42 |
| 0-RTT limit, resumption / pre-shared key | 1122 | 1122 |

## 5. Choosing an ML-KEM implementation

Measured on 2026-12-04. Flash is a bare-metal `thumbv7em-none-eabihf` image
built like `crates/footprint` (fat LTO, `opt-level = "z"`, `--gc-sections`)
that generates a key pair from a seed, checks and encapsulates to the
encapsulation key, and decapsulates, minus the same image without them.
Stack is the deepest byte a calibrated stack-painting probe found overwritten
on x86-64 (`opt-level = "z"`; an empty function measures 0 and an 8 KiB local
array 8,264). The stack figures are host figures: Cortex-M frames differ, but
the bulk of both libraries' stack is polynomial arrays whose size does not
depend on the target.

| | `ml-kem` 0.3.4 (RustCrypto) | `libcrux-ml-kem` 0.0.12 (Cryspen) |
|---|---|---|
| flash added | **14.4 KiB** | 39.7 KiB |
| stack: key pair from seed | 33.4 KB | 32.2 KB |
| stack: check + encapsulate | 36.7 KB | 63.0 KB |
| stack: key pair + decapsulate | 40.7 KB | 41.9 KB |
| `unsafe` in the crate itself | none | 63 sites; 193 in `libcrux-intrinsics` |
| `no_std` without `alloc` | yes | yes |
| correctness argument | tests and KATs | formally verified (hax/F\*) |
| MSRV | 1.87 (`ml-kem` 0.3.3: 1.85) | not declared |
| maturity | 0.x, same family as this crate's other primitives | 0.0.x |

**Recommendation: `ml-kem`.** It is a third of the flash, has no `unsafe` of
its own, comes from the project that already supplies ChaCha20-Poly1305 and
BLAKE2s here, and offers `DecapsulationKey::from_seed` and
`encapsulate_deterministic`, so randomness can come from the `rand_core` 0.6
generator FECTP already takes rather than forcing a `rand_core` upgrade on
every caller. Its own dependency on `rand_core` 0.10 is compiled but unused.
(0.5.0 moved FECTP to `rand_core` 0.10 as well, for `x25519-dalek` 3 — D91.
The deterministic entry points stay, for the seed.)
`libcrux` is the stronger correctness argument and should be reconsidered if
it reaches a stable release with a declared MSRV and a smaller footprint.

### 5.1 What the measurements rule out

**Version 2 does not fit the microcontroller FECTP targets.** Either library
needs 32–63 KB of stack for one operation. The README's target is a device
with 32 KiB of RAM, and version 1's whole session is 358 bytes. Stack-optimised
ML-KEM implementations in C exist; neither Rust crate is one.

So ML-KEM is behind a Cargo feature of `fectp-core` that is off by default.
A `no_std` build without it speaks version 1 — and pre-shared-key mode, which
already resists a recording (§1.1) — at 24,368 bytes of flash in 0.4.0, 460 more than
0.3.2 measured on the same compiler: the version every frame and ticket now
carries. With it the same image is 40,464 bytes, ML-KEM-768 and version 2's
paths adding 16,060. `fectp` and the C ABI enable it; `crates/footprint`
measures both configurations.

## 6. Where it is implemented and tested

- `fectp-core`, behind `post-quantum`: `Initiator::post_quantum`,
  `write_kem_key`, `Responder::accepts_kem_key` and
  `write_response_with_kem_key`, and the `IKpsk2` processing in
  `noise/handshake.rs`, validated against `snow` in both roles
  (`tests/interop.rs`).
- [test-vectors-v2.txt](test-vectors-v2.txt): a whole version-2 handshake from
  fixed seeds, byte for byte, replayed by `tests/vectors_v2.rs`.
- `fectp`: `PostQuantum` on `Endpoint` and `Connection::connect_post_quantum`,
  with loss and reordering of the two opening frames tested over a relay.
- The C ABI: `fectp_initiator_new_post_quantum` and the calls beside it, and
  the same in both bindings.

## 7. Decisions taken

- **The default.** In 0.4.0 an initiator speaks version 1 unless asked for
  version 2, and a responder accepts both. A later release can make version 2
  the default once deployed peers understand it; the opposite order would
  break every 0.3.x responder an upgraded initiator talks to.
- **MSRV 1.87 for everyone**, not only with the feature: `fectp` enables it,
  and one declared MSRV is simpler to keep honest than two.
- **No ML-KEM-512 for constrained peers.** It does not fix the stack, which is
  the actual obstacle there.
