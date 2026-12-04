# FECTP wire specification, version 1

Normative specification of the Fast Encrypted Compressed Transport Protocol.
This document defines what goes on the wire. It is written so that an
independent implementation, in any language, interoperates with any other
conforming implementation.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be
interpreted as in RFC 2119.

## 1. Scope and conventions

FECTP runs over an unreliable, unordered datagram transport that preserves
datagram boundaries. UDP is the expected substrate.

FECTP provides optional per-message retransmission (§5.5). It does not
provide ordering, and of path MTU discovery it provides only the probe
(§5.8.7).

- All multi-byte integers are **little-endian**.
- Byte offsets are zero-based and inclusive of the start, exclusive of the end.
- "Frame" means one datagram payload.
- `||` denotes concatenation.

### 1.1 Versioning

The version number appears in every frame header. A receiver MUST reject a
frame whose version it does not implement.

Version 1 defines two handshakes: the full `IK` handshake of §4.4–§4.5 and
the resumption handshake of §4.7–§4.8. Both are fixed per version.

The cipher suite is fixed per version, not negotiated. A new suite is a new
protocol version, not a negotiated option within version 1. This removes
downgrade negotiation from the protocol entirely.

Version 2, which mixes ML-KEM-768 into the full handshake, is defined in
[SPEC-v2.md](SPEC-v2.md) as the changes it makes to this document. An
implementation MAY speak both; which one it opens a session in is its own
choice, and there is no fallback from one to the other.

### 1.2 Security modes

**Every session is encrypted.** There is no mode that is not, and no way for a
caller to ask for one. What a session chooses is who is authenticated, not
whether the bytes are protected.

| mode | pre-shared | authenticates | handshake |
|---|---|---|---|
| Public key | the responder's public key | each peer separately | `IK`, four DH each (§4.4) |
| Pre-shared key | one secret, both sides | membership of the group holding it | `NNpsk0`, one DH each (§4.7) |

**The mode is fixed when the session is built and never appears on the wire as
something to agree on.** A peer MUST implement exactly one mode per session and
MUST NOT offer a choice between them. A protocol that negotiates its own
security level is a protocol an attacker can talk down to the weakest option;
there is deliberately no field here to rewrite.

The two modes are kept apart by their frame types, which are disjoint: a
pre-shared-key responder receiving `HandshakeInit` sees a type it does not
accept, and a public-key responder receiving `ResumeInit` has no ticket to
match it against. Neither has to *decide* anything.

#### 1.2.1 Pre-shared-key mode

Identical on the wire to resumption (§4.7, §4.8), because it is the same
handshake — `NNpsk0` with a key both sides already hold. Only the provenance of
the key differs, and one consequence follows from it:

```
psk = BLAKE2s-256("fectp/1 psk" || secret)
```

`secret` may be any length. The `ticket_id` is derived from `psk` exactly as in
§4.6, so a responder finds it the same way.

**A configured pre-shared key MUST NOT be consumed on redemption**, unlike a
resumption ticket, which MUST be. It is long-lived by definition; a responder
that spent it would refuse the peer's next connection.

That exemption removes the only thing answering replay, and nothing replaces
it. §4.9 explains why the handshake itself cannot: message 1 is accepted before
the responder has contributed anything to it. So a captured message 1 replayed
from an address the responder has not already filed a session against is
accepted again, with two consequences:

- Its 0-RTT payload reaches the application a second time. A caller MUST treat
  0-RTT data in this mode as replayable without limit, beyond the caveats of
  §4.4.1, and MUST NOT carry anything whose repetition matters.
- Each copy costs a session, so a party that does **not** hold the key can make
  a responder allocate them — which it cannot otherwise do at all, since it
  cannot author a handshake. A responder MUST bound its session table (§7) and
  SHOULD evict sessions that have never carried an authenticated frame before
  those that have, or replayed copies displace working peers.

A pre-shared key is symmetric: every holder can impersonate every other holder.
It is appropriate within one administrative domain and inappropriate across
several, where public-key mode gives each peer a distinct identity.

## 2. Cryptographic suite

Version 1 uses the Noise Protocol Framework with two patterns over one set
of primitives:

```
Noise_IK_25519_ChaChaPoly_BLAKE2s        (full handshake)
Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s   (resumption)
```

- **DH**: X25519. `DHLEN` = 32.
- **AEAD**: ChaCha20-Poly1305 (RFC 8439). `TAGLEN` = 16, `KEYLEN` = 32.
- **Hash**: BLAKE2s-256. `HASHLEN` = 32, block length 64.

BLAKE2s rather than BLAKE2b is required, not preferred: BLAKE2b's 64-bit words
cost a large constant factor on 32-bit microcontrollers, and both peers must
agree on the hash for their transcripts to match.

### 2.1 Protocol name

The protocol name is the 33 ASCII bytes:

```
4E 6F 69 73 65 5F 49 4B 5F 32 35 35 31 39 5F 43 68 61 43 68 61 50 6F 6C 79 5F 42 4C 41 4B 45 32 73
"Noise_IK_25519_ChaChaPoly_BLAKE2s"
```

It is 33 bytes, which exceeds `HASHLEN`, so per the Noise specification the
initial transcript hash is `h = BLAKE2s-256(protocol_name)`. Implementations
MUST NOT zero-pad it.

The resumption name is the 37 ASCII bytes of
`"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"`, likewise hashed.

### 2.2 HKDF

`HKDF(chaining_key, ikm, 2)` is as defined by the Noise specification, using
HMAC-BLAKE2s (RFC 2104, block length 64):

```
temp_key = HMAC(chaining_key, ikm)
output1  = HMAC(temp_key, 0x01)
output2  = HMAC(temp_key, output1 || 0x02)
```

The HMAC construction is required. BLAKE2's native keyed mode MUST NOT be
substituted.

### 2.3 Nonce construction

The 96-bit AEAD nonce is four zero bytes followed by the 64-bit counter in
little-endian order:

```
nonce = 00 00 00 00 || counter[8, little-endian]
```

A counter value of 2^64 − 1 is reserved and MUST NOT be used. A sender that
reaches it MUST terminate the session rather than reuse a nonce.

## 3. Frame header

Every frame begins with a fixed 14-byte header.

| offset | size | field |
|---|---|---|
| 0 | 1 | `version` (high 4 bits) \| `type` (low 4 bits) |
| 1 | 1 | `flags` |
| 2 | 4 | `session_id`, u32 |
| 6 | 8 | `sequence`, u64 |

The header is fixed-size and contains no length fields. Parsing an
attacker-supplied frame therefore involves no length arithmetic before
authentication. Implementations SHOULD preserve this property.

### 3.1 Version and type

`version` MUST be `1` for this specification. A receiver MUST reject any other
value, unless it also implements [version 2](SPEC-v2.md), which adds type 14.

| `type` | meaning |
|---|---|
| 1 | `HandshakeInit` — Noise message 1 |
| 2 | `HandshakeResponse` — Noise message 2 |
| 3 | `Data` — post-handshake application data |
| 4 | `Close` — orderly shutdown |
| 5 | `Ack` — acknowledges received reliable messages (§5.7) |
| 6 | `ResumeInit` — resumption message 1 (§4.7) |
| 7 | `ResumeResponse` — resumption message 2 (§4.8) |
| 8 | `PathChallenge` — asks an address to prove it can receive (§5.8) |
| 9 | `PathResponse` — echoes a challenge token back (§5.8) |

All other values are reserved. A receiver MUST reject them.

Ids 10–13 carried an unencrypted mode in an earlier draft of this document.
They stay retired rather than being handed to something new: an implementation
built against that draft would otherwise find its unauthenticated frames
accepted under a meaning nobody checked. A receiver MUST reject them like any
other reserved value.

### 3.2 Flags

| bit | name | meaning |
|---|---|---|
| 0x01 | `COMPRESSED` | The plaintext begins with a codec header (§6). |
| 0x02 | `RELIABLE` | The plaintext carries a message identifier (§5.4). |
| 0x04 | `PADDED` | The plaintext is length-prefixed and padded (§5.3). |
| 0x08 | `FRAGMENT` | The plaintext carries a fragment descriptor (§5.5). |
| 0x10–0x80 | — | Reserved. |

A receiver MUST reject a frame with any reserved flag bit set. Flags describe
what the sender already did to this frame, so a receiver that ignored an
unrecognised one would decode the payload incorrectly.

### 3.3 Session identifier

`session_id` demultiplexes concurrent sessions arriving on one socket. The
initiator chooses it, SHOULD choose it at random, and both peers use the same
value in both directions for the life of the session.

A receiver MUST reject a `Data`, `Close`, `Ack`, `PathChallenge`, or
`PathResponse` frame whose `session_id` does not match the session's.

`session_id` demultiplexes; it does not authenticate. Because the initiator
chooses it, two initiators can choose the same value, so an implementation that
finds a session by identifier alone MAY find more than one and MUST let the
AEAD tag decide which — an identifier that matches and a tag that does not is
someone else's traffic, or nobody's. This matters for §5.8, where a frame
arrives from an address that names no session.

A server serving many peers on one socket SHOULD key its session table on
the **pair** `(source address, session_id)`. The identifier alone is chosen
by the initiator and two initiators may pick the same value; the pair cannot
collide. A peer that changes address is therefore not found by the pair, and
§5.8 says what a receiver may do about that.

`session_id` is not a security mechanism; it is a routing hint. Authentication
comes from the AEAD, so a misrouted frame fails to decrypt rather than
reaching the wrong session.

### 3.4 Sequence

For `Data`, `Close`, and `Ack` frames, `sequence` is the AEAD nonce counter
(§2.3) and MUST start at 0 and increase by one per frame sent, independently
in each direction.

A retransmission is a new frame and MUST therefore carry a new `sequence`.
Reusing the original would reuse the nonce. This is exactly why reliable
messages need their own identifier (§5.4): the receiver cannot recognise a
retransmission from the header.

For handshake frames `sequence` MUST be 0 on send. A receiver MUST ignore its
value on handshake frames.

The counter is explicit rather than implicit because datagrams are lost and
reordered; an implicit counter would desynchronise.

## 4. Handshake

The IK pattern:

```
IK:
  <- s
  ...
  -> e, es, s, ss
  <- e, ee, se
```

The initiator MUST know the responder's static public key before connecting.
Obtaining it is out of scope; FECTP has no certificate authority and performs
no key discovery.

### 4.1 Prologue

Both peers MUST use, as the Noise prologue, the **exact 14 header bytes of the
`HandshakeInit` frame** as they appear on the wire.

The initiator uses the header it is about to send. The responder uses the
header it received. This binds the version, frame type, and session id into
both transcripts: an attacker who rewrites those bytes causes the handshake to
fail authentication rather than succeed under altered parameters.

### 4.2 Handshake payload

The payload of both handshake messages MUST be:

```
capability_block (8 bytes)  ||  application_data (0 or more bytes)
```

A receiver MUST reject a handshake message whose decrypted payload is shorter
than 8 bytes.

### 4.3 Capability block

| offset | size | field |
|---|---|---|
| 0 | 1 | `cap_flags` |
| 1 | 1 | reserved |
| 2 | 2 | `max_frame_size`, u16 |
| 4 | 2 | `codecs`, u16 |
| 6 | 2 | reserved |

| `cap_flags` bit | meaning |
|---|---|
| 0x01 | `ZSTD` — this peer can decompress Zstandard. |
| 0x02 | `RELIABLE` — this peer implements the reliability layer. |
| 0x04 | `PMTU_PROBE` — this peer answers path MTU probes (§5.8.7). |

`max_frame_size` is the largest frame, header included, that this peer is
willing to receive. A sender MUST NOT emit a frame larger than the peer's
advertised value. On constrained devices this is set by available memory, not
by the path MTU.

`codecs` is a bitmap of decodable codecs (§6.2, §6.3).

Senders MUST set reserved fields to zero. Receivers MUST ignore them, so that a
later version may define them without breaking version-1 peers.

This differs deliberately from the header flags of §3.2, which MUST be
rejected when unrecognised. The distinction is that header flags describe
processing already applied to the frame in hand, where a misunderstanding
corrupts data, whereas capability fields advertise what a peer *can* do, where
ignoring an unknown field is safe.

The capability block travels inside the **encrypted** handshake payload. It
MUST NOT be moved into the header. Encrypted, an attacker who tampers with it
can only cause a decryption failure, never force a weaker configuration.

### 4.4 Message 1 — `HandshakeInit`

```
frame = header(14) || e(32) || EncryptAndHash(s)(48) || EncryptAndHash(payload)(N+16)
```

| offset (within the Noise message) | size | content |
|---|---|---|
| 0 | 32 | initiator ephemeral public key, cleartext |
| 32 | 48 | initiator static public key, encrypted (32 + 16 tag) |
| 80 | N+16 | payload, encrypted |

Noise token processing, in order:

1. `e` — generate ephemeral keypair; write public key; `MixHash(e.public)`
2. `es` — `MixKey(DH(e, rs))`
3. `s` — `EncryptAndHash(s.public)`
4. `ss` — `MixKey(DH(s, rs))`
5. payload — `EncryptAndHash(payload)`

Total frame size is `118 + len(application_data)`: 14 header + 96 Noise
overhead + 8 mandatory capability block. A receiver MUST reject a frame shorter
than 118 bytes. (Noise parsing itself fails below 110; the further 8 bytes are
the capability block of §4.3, which is mandatory.)

The responder learns and authenticates the initiator's static public key from
step 3; no separate client authentication step exists.

#### 4.4.1 0-RTT data

`application_data` in message 1 reaches the responder in one flight, before the
handshake completes. This is the protocol's main latency advantage over
TLS 1.3, which requires a prior session for 0-RTT.

It carries weaker guarantees than post-handshake data and implementations MUST
document this:

- **No forward secrecy.** It is protected only by the responder's static key.
  Compromise of that key later exposes it.
- **Replayable.** There is no replay protection on message 1. An attacker who
  captures the frame can resend it.

Applications MUST NOT put non-idempotent requests in 0-RTT data. A responder
that cannot tolerate replay MUST ignore 0-RTT data.

### 4.5 Message 2 — `HandshakeResponse`

```
frame = header(14) || e(32) || EncryptAndHash(payload)(N+16)
```

Token processing, in order:

1. `e` — generate ephemeral keypair; write public key; `MixHash(e.public)`
2. `ee` — `MixKey(DH(e, re))`
3. `se` — responder computes `MixKey(DH(e, rs))`; initiator computes
   `MixKey(DH(s, re))`
4. payload — `EncryptAndHash(payload)`

Total frame size is `70 + len(application_data)`: 14 header + 48 Noise
overhead + 8 mandatory capability block. A receiver MUST reject a frame shorter
than 70 bytes. (Noise parsing itself fails below 62.)

The `HandshakeResponse` header MUST carry the same `session_id` as message 1.
A receiver MUST reject one that does not.

#### 4.5.1 Split

After message 2, both peers call `Split()`:

```
(k1, k2) = HKDF(chaining_key, empty, 2)
```

- The **initiator** sends with `k1` and receives with `k2`.
- The **responder** sends with `k2` and receives with `k1`.

Both directions start their nonce counters at 0.

### 4.6 Resumption keys and tickets

At the end of **any** completed handshake — full or resumed — both peers derive
the same resumption key from the final chaining key:

```
resumption_key = HKDF(chaining_key, "fectp/1 resumption", 2).output1
```

The label domain-separates this from `Split`, which feeds HKDF an empty input,
so the resumption key and the transport keys are independent: recovering one
reveals nothing about the other.

The **ticket identifier** is derived from the key, not assigned:

```
ticket_id = BLAKE2s-256("fectp/1 ticket-id" || resumption_key)[0..8]
```

Deriving rather than assigning means the two cannot drift apart and no separate
index is needed. The identifier travels in the clear, because a responder must
know which key to try before it can decrypt anything; it is a one-way function
of the key, so it discloses nothing, and §4.7 binds it into the transcript.

A responder SHOULD also give a ticket a lifetime and refuse it afterwards.
Bounding only the *number* held does not bound how long one is worth stealing:
a responder that sees few peers keeps a ticket until enough others arrive to
push it out, which on a quiet device is indefinitely. The lifetime is local
policy and appears nowhere on the wire; an initiator whose ticket is refused
falls back to a full handshake, which it must be able to do in any case.

**Tickets are single use.** A responder MUST remove a ticket when it is
redeemed, and MUST refuse a second redemption. Allowing reuse would let an
attacker replay a captured resumption request.

A responder MAY forget tickets at any time — it MUST bound how many it holds,
or a peer could grow its memory without limit. A resumption naming an unknown
ticket cannot be authenticated, so the responder MUST simply discard the frame.
The initiator will time out and SHOULD fall back to a full handshake.

### 4.7 Resumption message 1 — `ResumeInit`

```
frame = header(14) || ticket_id(8) || e(32) || EncryptAndHash(payload)(N+16)
```

The pattern is `NNpsk0`, with `resumption_key` as the pre-shared key:

```
NNpsk0:
  -> psk, e
  <- e, ee
```

The prologue MUST be the **22 bytes of the header and ticket identifier** as
they appear on the wire, so both are bound into the transcript.

Token processing, in order:

1. `psk` — `MixKeyAndHash(resumption_key)`
2. `e` — generate ephemeral; write public key; `MixHash(e.public)`; then
   **`MixKey(e.public)`**
3. payload — `EncryptAndHash(payload)`

Step 2's `MixKey` is required by the Noise specification for any pattern using
a pre-shared key, and is easy to omit. An implementation that omits it produces
a key schedule no conforming peer agrees with, while appearing self-consistent.

Total frame size is `78 + len(application_data)`: 14 header + 8 identifier + 48
Noise overhead + 8 capability block. A receiver MUST reject a shorter frame.

Payload layout and the capability block are as in §4.2 and §4.3.

0-RTT data carries the caveats of §4.4.1, for the same reasons.

### 4.8 Resumption message 2 — `ResumeResponse`

```
frame = header(14) || e(32) || EncryptAndHash(payload)(N+16)
```

Token processing:

1. `e` — generate ephemeral; write public key; `MixHash(e.public)`;
   `MixKey(e.public)`
2. `ee` — `MixKey(DH(e, re))`
3. payload — `EncryptAndHash(payload)`

Total frame size is `70 + len(application_data)`. The header MUST carry the
same `session_id` as message 1.

`Split()` is as in §4.5.1 of the full handshake: the initiator sends with `k1`.

### 4.9 Why resumption is worth a second handshake

The full `IK` handshake performs four Diffie-Hellman operations per peer.
On a 32-bit microcontroller that is on the order of a hundred milliseconds, and
it is paid again after every reset — the single largest latency cost the
protocol has on constrained hardware.

`NNpsk0` performs **one**. Authentication comes from the ticket, which a
previous authenticated handshake established, so identities remain bound
transitively.

Forward secrecy is retained: both peers contribute fresh ephemerals and `ee`
mixes them, so an attacker who later obtains a stored resumption key still
cannot decrypt a recorded session without an ephemeral private key.

What resumption does **not** provide is protection against a compromised
ticket being used to impersonate, before it is redeemed. A ticket is key
material and MUST be stored as such.

Nor does the handshake itself resist replay. Message 1 is accepted before the
responder has contributed anything to it, so nothing in the cryptography
distinguishes a first copy from a second. The single-use rule of §4.6 is what
answers that, and it is a rule about a responder's state rather than a property
of the construction — which is why §1.2.1, where that rule does not apply, has
to answer it differently.

## 5. Data frames

```
frame = header(14) || AEAD_encrypt(key, nonce, aad, plaintext) || tag(16)
```

- `aad` is the **complete 14-byte header**, exactly as transmitted.
- `nonce` is derived from `header.sequence` per §2.3.

Because the whole header is authenticated data, modifying any header byte
causes authentication to fail. Implementations MUST NOT reduce the AAD to a
subset of the header.

### 5.1 Replay protection

A receiver MUST maintain a replay window of at least 64 sequence numbers below
the highest accepted value, and MUST reject:

- a sequence number already accepted, and
- a sequence number more than the window size below the highest accepted.

A receiver MUST NOT update the window until the frame has authenticated.
Checking the window before decryption is permitted as a cheap filter, but
updating it before authentication would let a forged frame advance the window
and lock out legitimate traffic.

Out-of-order frames within the window MUST be accepted; the transport reorders
by nature.

### 5.2 Handling of rejected frames

A receiver MUST silently discard, and continue receiving, any frame that fails
to parse, fails authentication, replays, or belongs to another session.

Such frames MUST NOT be surfaced to the application as errors. Anyone can send
arbitrary bytes to an open port; treating a forged frame as a session error
would hand an off-path attacker a denial of service.

### 5.3 Padding

When `PADDED` is set, the plaintext (before encryption, and before the codec
header if any) is:

```
length(2, u16) || payload || zero_padding
```

padded with zero bytes to a multiple of **64** bytes. `length` is the byte
length of `payload` alone.

A receiver MUST reject a padded frame whose plaintext is shorter than 2 bytes,
or whose `length` field exceeds the available plaintext. A receiver SHOULD NOT
verify that the padding bytes are zero.

Padding is per-frame and per-direction. A sender MAY enable or disable it at
any time; the receiver follows the flag.

Padding narrows length leakage from one byte to 64 bytes. It does **not**
defeat CRIME- or BREACH-style attacks, which rely on the attacker influencing
plaintext compressed alongside a secret and observing the change in compressed
size. The defence against those is §6.5.

### 5.4 Plaintext layout

The decrypted plaintext of a `Data`, `Close`, or `Ack` frame is:

```
[ pad_len : u16 ]?          present when PADDED
[ message_id : u32 ]?       present when RELIABLE
[ fragment : 8 bytes ]?     present when FRAGMENT
[ codec_header : 4 bytes ]? present when COMPRESSED
body
[ zero padding ]?           present when PADDED
```

Every part is present only when its header flag is set, and they appear in
exactly this order. A receiver MUST peel them in the same order.

`pad_len` counts the bytes between itself and the padding — the message
identifier, fragment descriptor and codec header included, since padding is
outermost and hides the total.

An implementation that sets no flags therefore transmits the application
payload with no per-frame overhead beyond the header and tag.

### 5.5 Reliable messages

When `RELIABLE` is set, the plaintext carries a `message_id`: a `u32` assigned
by the sender, starting at 0 and increasing by one per reliable message, per
direction.

**Identifiers wrap**, and every comparison between two of them is modulo 2^32:
the one a shorter distance ahead is the later one. A session therefore does not
end at the 2^32nd reliable message. An implementation that compares them as
plain integers agrees with this everywhere except at the wrap, where it decides
that every new identifier is four billion old — and refuses all of them, for the
rest of the session. Version 1 of this document did not say so, and the
implementation that wrote it had the bug.

Reliability is **per message and optional**. A sender MAY mix reliable and
unreliable frames freely on one session.

A sender MUST NOT send reliably to a peer that did not advertise `CAP_RELIABLE`
(§4.3); such a peer will never acknowledge, so every message would be
retransmitted until abandoned.

**Delivery is unordered.** A receiver MUST deliver each message as it arrives
and MUST NOT hold one back waiting for a lower identifier. Ordering would mean
head-of-line blocking, which this protocol exists to avoid. An application
needing order must sequence its own payloads.

A receiver MUST:

1. Acknowledge every reliable message it authenticates, **including duplicates**
   — a duplicate arrives precisely because the sender has not heard back.
2. Deduplicate on `message_id`, over a window of at least 64 identifiers below
   the highest seen, and deliver each message to the application exactly once.
3. Treat an identifier older than that window as already delivered. Handing the
   application a duplicate is the worse failure.

A sender MUST:

4. Not issue a `message_id` more than `ACK_WINDOW` ahead of its oldest
   unacknowledged one.

Rule 4 is what makes rules 2 and 3 safe, and it is easy to get wrong. An
acknowledgement can only name identifiers within `ACK_WINDOW` of the highest
seen (§5.7), and by rule 3 a receiver discards anything older. A sender that
runs further ahead than the window has therefore put its own outstanding
message beyond rescue: no acknowledgement can mention it, and its
retransmissions are discarded as stale rather than delivered. It is lost
however many retries remain.

Bounding how many messages are unacknowledged *at once* does not achieve this,
which is the trap. One stuck message occupies one slot while the others keep
cycling, so a sender with a 32-message limit will still run hundreds of
identifiers past it. The bound has to be on the distance between identifiers,
not on how many are outstanding.

A sender SHOULD:

5. Retransmit an unacknowledged message after a timeout, with exponential
   backoff, and abandon it after a bounded number of attempts.
6. Derive that timeout from measured round trips (RFC 6298 is suitable) and
   ignore samples from retransmitted messages, whose acknowledgement is
   ambiguous (Karn's algorithm).
7. Bound how many messages may be unacknowledged at once. This caps memory.
8. Bound it again by what the path has shown it can carry, opening small and
   widening only as acknowledgements arrive. The memory bound is a property of
   the sender's host and says nothing about the path; treating it as flow
   control means offering a full window to a link that may not take it, and
   whatever the bottleneck cannot buffer is dropped. Measured, that was 46% of
   everything sent on a 1 Mbit/s link.

Points 5 to 8 are sender-side quality of implementation: they are not
observable by a conforming receiver, and this specification does not fix an
algorithm for point 8. Point 4 is not — a receiver conforming to
rules 2 and 3 will silently fail to deliver what a sender violating it sends.

Point 5 has a corollary that is not observable on the wire either, and is worth
stating because an implementation of this document got it wrong: **a sender
that abandons a message MUST report that to its application.** Abandoning is
the one outcome that turns a reliable send into an unreliable one, and an
application that is not told has been given a guarantee that was quietly
withdrawn — it cannot retry what it does not know was lost. A sender whose
"flush" or equivalent reports success for an abandoned message is worse than
one with no reliability at all, which at least does not promise. The
implementation here reported it for a fragmented message and not for a single
one, because the record was consumed by an unrelated path before the reporting
one read it; see D63. Both of its front ends satisfy this now: `Connection`
reports through `flush`, and `Endpoint` raises `Event::Sent` with `delivered`
false. Success is reported only for a message that needed splitting — an
endpoint's event queue is unbounded, and one event per reliable send would let
a fast sender grow it without limit — so for a single message the absence of an
event is the success. What this section requires is that the *failure* is never
silent, and it is not.

### 5.6 Fragmented messages

A message larger than the frame limit MAY be split across several frames. The
descriptor present when `FRAGMENT` is set is:

| offset | size | field |
|---|---|---|
| 0 | 4 | `message`, u32 |
| 4 | 2 | `index`, u16 |
| 6 | 2 | `count`, u16 |

All fields are little-endian. `message` identifies the logical message; it is
unrelated to `message_id`, which identifies this individual frame to the
reliability layer. `index` is the fragment's position, counting from zero, and
`count` is how many fragments the message was cut into.

A sender:

1. MUST set `RELIABLE` on every fragment. A message missing one fragment is
   entirely undeliverable, so fragments that could be lost without recovery
   would make fragmentation useless.
2. MUST use the same `message` and `count` on every fragment of one message,
   and MUST NOT reuse a `message` value while any fragment of the previous
   message bearing it may still be in flight.
3. MUST make every fragment except the last the same length, so that a receiver
   can place a fragment from its index alone.
4. MUST NOT emit a `count` of zero, or greater than 4096.

A receiver:

1. MUST reject a descriptor whose `count` is zero, whose `count` exceeds 4096,
   or whose `index` is not less than `count`.
2. MUST bound both the number of messages it is reassembling at once and the
   total bytes it holds for them, and MUST NOT let a peer's `count` decide an
   allocation without applying that bound. A conforming implementation refuses
   to reassemble a message above an implementation-defined ceiling; this
   specification requires the ceiling to exist, not its value.
3. MUST discard a fragment whose `count` disagrees with one already recorded
   for that `message`.
4. MUST deliver the reassembled message only once every fragment has arrived,
   and MUST deliver it as a single message.
5. MAY discard a partial reassembly at any time — for instance on a timeout or
   under memory pressure. Doing so loses the message, which the reliability
   layer will not repair, since each fragment was acknowledged on arrival.

Point 5 is the cost of this design and is stated rather than hidden: fragments
are acknowledged individually, so a sender learns that every piece arrived, not
that the receiver still holds them all.

### 5.7 Acknowledgements

An `Ack` frame's body is a 12-byte block:

| offset | size | field |
|---|---|---|
| 0 | 4 | `highest`, u32 — highest `message_id` received |
| 4 | 8 | `bitmap`, u64 |

Bit `i` of `bitmap` set means `highest - 1 - i` was also received, with the
subtraction wrapping as §5.5 requires. An acknowledgement therefore reports
`highest` plus the 64 identifiers below it.

The report is **selective, not cumulative**: one gap does not withhold
acknowledgement of everything behind it, so only genuinely missing messages are
resent.

A sender MUST treat an identifier more than 64 below `highest` as
unacknowledged rather than as delivered, since the block cannot report it.

`Ack` frames MUST NOT be acknowledged, and MUST NOT set `RELIABLE`. Each one
restates the whole receive window, so a lost acknowledgement is repaired by the
next one.

A receiver SHOULD acknowledge promptly. Delaying acknowledgements to batch them
saves bandwidth at the cost of retransmission latency; version 1 does not
specify a delay algorithm.

### 5.8 Address changes

A peer's address can change without its session ending: a NAT re-creates an
expired mapping on a new port, a host moves between networks. A receiver MAY
support following such a change. One that does MUST follow this section; one
that does not MUST treat frames from an unknown address as it treats any other
traffic it has no session for.

#### 5.8.1 What authentication does and does not establish

A frame that opens proves that whoever sent it holds the session's keys. **It
does not establish where that peer is.** An attacker on the path can forward a
genuine frame with a source address of its choosing, and a receiver that moved
the session on the strength of the tag alone would then be sending the session
to an address of the attacker's choice — a third party who never asked for it,
at a volume the attacker does not have to pay for.

A receiver therefore MUST NOT change the address it sends a session to on the
basis of an authenticated frame alone.

#### 5.8.2 The exchange

```
-> PathChallenge : header(14) || seal(token[8])
<- PathResponse  : header(14) || seal(token[8])
```

Both are sealed like any other frame (§5) and consume sequence numbers from the
same space, so the replay window of §5.1 covers them. Neither is padded: they
are the same size in each direction, which is what keeps the exchange from
amplifying. Neither carries `FLAG_RELIABLE`, `FLAG_FRAGMENT`, or
`FLAG_COMPRESSED`; a receiver MUST reject one that does. The one exception is
a `PathChallenge` carrying `FLAG_PADDED`, which is a path MTU probe and is
§5.8.7's; a `PathResponse` is never padded.

`token` MUST be 8 bytes and MUST be unpredictable to anyone who has not seen
the challenge. A responder MUST echo the token unchanged, and MUST send its
`PathResponse` to the address the challenge arrived from — answering anywhere
else would defeat the point of asking.

#### 5.8.3 What a receiver does

On an authenticated frame for session S arriving from an address S is not
filed under:

1. The frame is processed normally. It is genuine, and refusing genuine data
   during a migration would make the mechanism useless.
2. The receiver MUST NOT send to the new address anything except a
   `PathChallenge`. In particular any acknowledgement the frame provoked is
   withheld until the address is validated; the peer repeats the message, and
   the repeat is acknowledged once it is.
3. The receiver SHOULD send a `PathChallenge` to the new address, with a fresh
   token, and MUST bound how many it will send: this is the one thing an
   unvalidated address can cause to be sent to it.
4. The session keeps using its existing address until the challenge is
   answered.

On a `PathResponse` arriving from the address that was challenged, carrying the
token that was sent to it, the receiver MAY move the session to that address.
Both conditions are required. A response from a different address, or with a
different token, MUST NOT move anything.

#### 5.8.4 After a move

A retransmission timer and a congestion window are not specified here — how
fast to send is an implementation's own decision — but whatever an
implementation has learned about timing and capacity, it learned on the path
that produced it. A receiver that moves a session MUST discard those estimates
and begin again from whatever it uses for a path it knows nothing about. Applying a window earned on one path to another is a burst the
new path never agreed to carry.

Messages in flight stay in flight. They are retimed against the initial
estimate, which is conservative, so the first thing to happen on a new path is
a measurement rather than a guess.

#### 5.8.5 A challenge to an address already in use

A peer MAY send a `PathChallenge` to the address a session is already using.
The responder MUST answer it exactly as it answers any other, and the sender
MUST NOT treat the answer as changing anything: the address is the one already
on file, so there is nothing to move.

This exists because sending it is the point. A NAT maps an inside address to an
outside one when something is sent out and forgets the mapping when nothing has
been for a while; once it is forgotten, inbound datagrams have nowhere to go.
Only outbound traffic refreshes a mapping, so a peer with quiet periods needs
something to send, and a frame that is already defined, already authenticated,
38 bytes, and answered — refreshing the mapping in both directions from one
exchange — is that something.

How often, and whether at all, is not specified: it depends on equipment this
document cannot see. An implementation that sends these SHOULD make the
interval configurable and SHOULD default to not sending them, since a
battery-powered peer that wakes, reports and sleeps is worse off for being kept
awake.

#### 5.8.6 What this does not defend against

An attacker already on the path can drop, delay, or forward traffic whatever
this section says; validation does not change that, and is not meant to. What
it removes is the ability to point the session at a **third party** — an
address the attacker does not control and cannot answer for.

#### 5.8.7 A challenge padded to a size

A path MTU probe is a `PathChallenge` with `FLAG_PADDED` set, its plaintext
padded (§5.3) so the whole frame is the size being tested:

```
-> PathChallenge : header(14) || seal(len=8 || token[8] || zeros)   any size
<- PathResponse  : header(14) || seal(token[8])                       38 bytes
```

The answer is an ordinary `PathResponse`, and it proves that a frame of the
probe's size crossed the path. The padding need not end on a §5.3 block
boundary: a probe is exactly the size it tests.

A sender MUST NOT send a probe to a peer whose capability block lacks
`PMTU_PROBE`, and MUST NOT send one larger than the peer's `max_frame_size`.
Before this bit was assigned, a receiver rejected any padded challenge without
answering, which a sender cannot tell from the path losing it; the bit is how
a sender knows the silence means something. A receiver that advertises the bit
MUST accept a padded challenge whose length prefix states exactly 8 bytes, and
answer it as §5.8.2 answers any challenge. It MUST still reject a padded
`PathResponse`: the response is the small half of the exchange, and padding it
would let 38 bytes ask for more.

A probe is sent to the address the session is using, so §5.8.5 applies to its
answer: nothing moves. What sizes to probe, how often, and what to conclude
from silence are not specified; a lost probe proves nothing, since loss is not
only about size.

### 5.9 Key replacement

A session's keys are replaced as its sequence counter advances. Nothing is
signalled and nothing is negotiated: **which key a frame uses follows from the
sequence number in its own header**, so both peers compute it from the same
value and cannot disagree about it.

```
generation = sequence / REKEY_INTERVAL
```

`REKEY_INTERVAL` is 65,536. Generation 0 uses the key the handshake produced.
Each generation after that is derived from the one before with the Noise
`REKEY` function:

```
REKEY(k) = first 32 bytes of ENCRYPT(k, 2^64-1, zerolen, zeros[32])
```

The two directions are independent: each side derives its send key from its own
counter, and its receive key from the counter in the frame in front of it.

**The counter itself is never reset.** It is the nonce (§2.3), and a nonce
reused under any key would be fatal; each generation therefore covers a
disjoint span of nonce values. A sender that reaches 2^64 − 1 MUST terminate the
session (§2.3) — replacing keys does not lift that.

#### 5.9.1 What this is for, and what it is not

This is not required for the safety of ChaCha20-Poly1305, which is sound far
past 65,536 frames. It bounds what one key is worth. An attacker who extracts a
key from a device holds the traffic since the last replacement; everything
earlier was encrypted under keys that no longer exist anywhere, because
`REKEY` is one-way and the old key is destroyed when it is replaced.

It does **not** protect traffic sent *after* the compromise, and it does not
help if the peer's long-term identity key is taken — that yields new sessions,
not old ones.

#### 5.9.2 What a receiver does

A receiver keeps the key for the generation it is on, and the one before it.

- A frame in the current generation opens with the current key.
- A frame one generation back opens with the retained key. This is what lets
  frames reordered across a boundary arrive; the replay window (§5.1) is
  narrower than a generation, so the two never disagree about a frame's fate.
- A frame more than one generation back MUST be refused. That key is gone,
  which is the point of replacing it.
- A frame in a later generation is opened with a key derived forward from the
  current one. **A receiver MUST bound how far forward it will derive** and
  SHOULD allow at least 4 generations; beyond that the frame MUST be refused
  without deriving anything.

**Nothing about the session may change until the frame authenticates.** The
sequence number is in the clear, so anyone can name any generation; a receiver
that adopted a derived key before checking the tag would discard the key
actually in use, and a stranger able to guess a session identifier could end
any session with one datagram. A derived key is a candidate until the tag
verifies, and only then replaces the current one.

A jump of more than one generation means the peer sent at least 65,536 frames
that all went missing. A receiver that catches up across such a gap MUST NOT
retain a key for the generation it skipped: it never derived one, and holding a
key it cannot account for would widen the window it is meant to be closing.

## 6. Payload coding

When `COMPRESSED` is set, a 4-byte codec header precedes the body at the
position given in §5.4. When it is clear, there is no codec header and coding
costs nothing.

### 6.1 Codec header

| offset | size | field |
|---|---|---|
| 0 | 1 | `transform` (low 4 bits) \| `entropy` (high 4 bits) |
| 1 | 1 | `param` |
| 2 | 2 | `original_len`, u16 |

`original_len` is the length of the application payload before any coding. A
payload longer than 65535 bytes MUST NOT be coded; send it uncoded.

Encoding order is transform first, then entropy stage. Decoding reverses that.

A receiver MUST reject an unknown `transform` or `entropy` id, and MUST verify
that reversing the coding yields exactly `original_len` bytes.

### 6.2 Transforms

| id | name | `codecs` bit | `param` |
|---|---|---|---|
| 0 | none | — | 0 |
| 1 | i16 delta | 0x02 | channel count |
| 2 | i32 delta | 0x04 | channel count |
| 3 | byte transpose | 0x08 | element size |

**Transforms MUST be lossless.** Every transform reproduces its input byte for
byte. Lossy coding is outside this protocol.

#### 6.2.1 Delta transforms (ids 1, 2)

Let `W` be 2 for id 1 and 4 for id 2, and `C` = `param`.

`C` MUST be at least 1, and the input length MUST be a multiple of `C * W`. A
transform MUST refuse other inputs rather than guess at the layout. Let
`S = len / (C * W)`.

Encoding, for each channel `c` from 0 to `C-1`, in order:

```
prev = 0
for s in 0 .. S:
    v    = signed little-endian W-byte value at offset (s*C + c) * W,
           sign-extended to 32 bits
    d    = v - prev            (wrapping, 32-bit)
    prev = v
    emit LEB128(zigzag(d))
```

where `zigzag(v) = (v << 1) XOR (v >> 31)`, with `>>` an arithmetic shift,
result interpreted as unsigned.

Decoding reverses this, wrapping identically. A decoder MUST reject input with
bytes remaining after `C * S` values have been read.

Wrapping arithmetic is required, not incidental: it makes the transform total,
so that inputs such as alternating `i16::MIN`/`i16::MAX` round-trip exactly.

#### 6.2.2 LEB128

Unsigned base-128, least significant group first; the high bit of each byte is
a continuation flag. A `u32` occupies at most 5 bytes.

An encoder MUST emit the shortest encoding of a value.

A decoder MUST reject an encoding longer than 5 bytes, any final byte whose
bits would overflow a `u32`, and any encoding that is not the shortest for the
value it carries — that is, a final byte of `0x00` preceded by at least one
continuation byte. Without that last rule `[0x80, 0x00]` and `[0x00]` both mean
zero, so a value has two spellings and two implementations can agree on the
value while disagreeing about the bytes.

#### 6.2.3 Byte transpose (id 3)

`param` is the element size `E`, which MUST be at least 1. Let
`n = len / E` and `body = n * E`.

```
w = 0
for b in 0 .. E:
    for e in 0 .. n:
        out[w] = in[e*E + b]
        w += 1
out[body .. len] = in[body .. len]        # trailing partial element, verbatim
```

Output length always equals input length. This transform changes no sizes; it
groups equivalent byte positions so that a following entropy stage has runs to
find. It is therefore useless without an entropy stage, and a sender SHOULD NOT
select it when the peer has not advertised one.

### 6.3 Entropy stages

| id | name | `codecs` bit |
|---|---|---|
| 0 | none | — |
| 1 | Zstandard | 0x01 |

Zstandard payloads MUST be complete, standard Zstandard frames. The compression
level is a sender-side choice: a receiver MUST accept any valid frame. The
reference implementation uses level 1; it previously used −4 (`--fast=4`),
which measured worse end to end on every payload shape tested.

### 6.4 Sender obligations

A sender:

- MUST NOT use a transform or entropy stage whose `codecs` bit the peer has not
  advertised. The receiver would have no way to reverse it.
- MUST NOT emit a coded payload that is not smaller than the uncoded one; the
  4-byte codec header counts toward this comparison.
- SHOULD skip coding entirely for payloads already in an entropy-coded
  container format. Recognising JPEG, PNG, GIF, ZIP, gzip, Zstandard, LZ4,
  bzip2, xz, Ogg, FLAC, ID3, ISO base media (`ftyp` at offset 4), and RIFF/WEBP
  by magic number is sufficient in practice.
- SHOULD skip generic compression for payloads below about 1 KiB, where the
  saving does not repay the overhead.

None of these are observable by the receiver; they are quality-of-implementation
rules that a conforming receiver need not verify.

### 6.5 Compression and confidentiality

Every payload MUST be coded independently. Implementations MUST NOT share a
compression context, dictionary, or prediction state between messages.

This is a security requirement, not a simplification. A shared context makes
the compressed size of one message depend on the content of another, which is
precisely the condition CRIME and BREACH exploit: an attacker who influences
part of a payload learns about a secret compressed alongside it. Independent
coding is the actual defence; the padding of §5.3 only coarsens the signal.

It is also what keeps the protocol usable over a lossy datagram transport,
where cross-message state would mean one dropped datagram corrupts every
message after it.

## 7. Security requirements

A conforming implementation MUST:

1. Never send a session to an address that has not answered a challenge for
   it (§5.8). An authenticated frame says who sealed it, not where they are.
1. Reject unknown protocol versions, frame types, and reserved header flag
   bits.
2. Use the complete frame header as AEAD associated data on data frames.
3. Never reuse a nonce. Terminate the session on counter exhaustion.
4. Never advance the replay window before a frame authenticates.
5. Silently discard frames that fail any check (§5.2).
6. Compare authentication tags in constant time. The AEAD implementation is
   normally responsible for this.
7. Code each payload independently (§6.5).
8. Treat 0-RTT data as replayable and lacking forward secrecy (§4.4.1).
9. Give every retransmission a fresh `sequence`, never reusing a nonce
   (§3.4).
10. Deduplicate reliable messages on `message_id` so that a retransmission
    never reaches the application twice (§5.5).
11. Redeem each resumption ticket at most once, and bound how many are
    held (§4.6). A *configured* pre-shared key is exempt: it is long-lived
    and MUST NOT be consumed (§1.2.1).
12. Run exactly one security mode per session, and never offer a choice
    between them on the wire (§1.2).
12. Bound the session table, and in pre-shared-key mode expect a replayed
    opening frame to reach it (§1.2.1).
13. Apply `MixKey` as well as `MixHash` to ephemeral public keys in the
    resumption pattern (§4.7).

A conforming implementation SHOULD:

14. Use a constant-time X25519 implementation.
15. Zeroise key material when it goes out of scope — resumption keys and
    configured pre-shared keys included.
16. Avoid variable-length parsing of unauthenticated input.

## 8. Constants

| name | value |
|---|---|
| `VERSION` | 1 |
| `HEADER_LEN` | 14 |
| `DHLEN`, `KEYLEN`, `HASHLEN` | 32 |
| `TAGLEN` | 16 |
| BLAKE2s block length | 64 |
| `CAPS_LEN` | 8 |
| Data-frame overhead (header + tag) | 30 |
| `PATH_TOKEN_LEN` | 8 |
| `REKEY_INTERVAL` | 65536 |
| Generations a receiver derives forward | 4 (minimum) |
| Generations a receiver retains | 2 (current and previous) |
| `PathChallenge` / `PathResponse` frame | 38 |
| `CODEC_HEADER_LEN` | 4 |
| `PAD_BLOCK` | 64 |
| `REPLAY_WINDOW` | 64 (minimum) |
| Message 1 Noise overhead | 96 |
| Message 2 Noise overhead | 48 |
| Minimum valid `HandshakeInit` frame | 118 |
| Minimum valid `HandshakeResponse` frame | 70 |
| Maximum coded payload | 65535 |
| `ACK_BLOCK_LEN` | 12 |
| `MESSAGE_ID_LEN` | 4 |
| Acknowledgement / dedup window | 64 (minimum) |
| `TICKET_ID_LEN` | 8 |
| Resumption key length | 32 |
| Resumption Noise overhead (each message) | 48 |
| Minimum valid `ResumeInit` frame | 78 |
| Minimum valid `ResumeResponse` frame | 70 |

## 9. Interoperability

The handshake is standard Noise. An implementation in another language SHOULD
use an existing Noise library — `noise-c`, `noiseprotocol` (Python),
`flynn/noise` (Go), `snow` (Rust), and others implement
`Noise_IK_25519_ChaChaPoly_BLAKE2s` — and implement only §3 through §6 itself.
That is three fixed-size binary layouts and the transforms.

The reference implementation validates its handshake against `snow` in both
roles; see `crates/fectp-core/tests/interop.rs`. A new implementation SHOULD do
the same before testing against FECTP itself, so that a handshake bug is not
mistaken for a framing bug.

### 9.1 Conformance checklist

An implementation is conforming if it:

- completes a handshake in both roles against the reference implementation,
- exchanges data frames in both directions,
- rejects every single-bit mutation of a data frame header,
- rejects a replayed data frame,
- accepts data frames delivered out of order within the replay window,
- round-trips every transform it advertises, byte for byte, including
  alternating extreme values,
- resumes from a ticket, and refuses that ticket a second time,
- refuses to complete a handshake with a peer in a different mode (§1.2),
- falls back to uncoded payloads towards a peer advertising `codecs = 0`,
- acknowledges reliable messages, duplicates included, and delivers each to
  the application exactly once,
- delivers a reliable message that arrives after a later one, rather than
  holding it back.

The reference test suite covers each of these; see `crates/fectp-core/tests/`
and `crates/fectp/tests/`.

### 9.2 Test vectors

[test-vectors.txt](test-vectors.txt) is fixed inputs and the exact bytes the
reference implementation produces for them: frame headers for every type and
flag, varints at every length boundary, codec headers, the structural
transforms, a full handshake from fixed keys and recorded ephemerals, the data
frames that handshake's session seals, and the frame that lands on the rekey
boundary. The format is comments, `[name]`, and `key = value`, so reading it
needs no parser library.

An implementation MAY check itself against these before testing against the
reference implementation, which localises a fault to one layout rather than to
a handshake. They are generated from the reference implementation and therefore
say what it produces, not that it is correct; §3 through §6 above remain the
normative text.

Two things they cannot cover, stated because a list of vectors invites the
assumption that it is exhaustive:

- **Entropy-coded payloads.** Zstandard output depends on the encoder's version
  and level, so pinning those bytes would pin a dependency rather than this
  protocol. The structural transforms are pinned; the entropy stage is checked
  by round-trip.
- **Anything a receiver cannot observe.** §5.5 notes that abandonment of a
  reliable message is not visible on the wire, so a sender that reports
  delivery wrongly produces byte-identical traffic. No vector distinguishes it.

## 10. Not specified in version 1

These are absent by omission and remain to be defined:

- **Ordering.** Deliberately absent, not merely unspecified; see §5.5.
- **Delayed acknowledgement.** Acknowledgements are sent per message; no
  batching algorithm is defined.
- **When and what to probe.** The probe path MTU discovery uses is specified
  (§5.8.7); the search is not. Which sizes to try, when, and how to tell a path
  that stopped carrying large frames from one that is losing everything are
  each implementation's own.
- **Key distribution.** Obtaining the responder's static public key is out of
  scope. So is distributing the first ticket, which falls out of the full
  handshake.
- **Close semantics.** The `Close` frame type is assigned; its payload and
  state machine are not defined.

## Appendix A. Rendezvous and relay

Optional. Nothing in §1–§9 depends on it, and a peer that implements none of
it is a conforming version-1 peer. It lets two peers that are each behind a NAT
reach one another, through a third party both can reach: directly if their NATs
allow a hole to be punched, through that party if they do not.

The rendezvous is an ordinary FECTP peer in public-key mode, and everything
between it and a client travels as reliable messages (§5.5) on an ordinary
session. **Nothing here changes a frame.** What is defined is the content of
those messages, four datagrams that are not FECTP frames, and what each party
does.

### A.1 Registration

A client registers by sending `REGISTER`. That message is an authenticated
frame from the client, so it proves what a completed handshake does not: that
whoever is at the session's address holds the session's keys. A rendezvous
MUST NOT register a client, or send it any message of this appendix, before it
has; until an authenticated frame has arrived from the session at all, it
sends nothing but the handshake response. Completing a handshake needs only
the rendezvous's public key and one datagram, whose source address may be
anybody's.

A client's registration is done when `OBSERVED` arrives, and it MUST NOT send
`INTRODUCE` before then. Reliable messages are not ordered (§5.5), and a
request that overtook its registration would be ignored.

A registered client is known by its static key (§4.4) and its *observed
address*: the session's address (§5.8), which is where the client's NAT maps
it for this destination. The rendezvous answers `REGISTER` with `OBSERVED`,
telling the client that address.

### A.2 Messages

Each message is one reliable message on the session between a client and the
rendezvous. Byte 0 is the kind; the rest is the body. A receiver MUST ignore a
message of a kind it does not know, so that kinds may be added, and MUST ignore
one whose body is the wrong length for its kind.

An address is encoded as `family(1) || ip || port(2, LE)`, where `family` is 4
with a 4-byte `ip` or 6 with a 16-byte one.

| kind | direction | name | body |
|---|---|---|---|
| 0x01 | client → rendezvous | `REGISTER` | empty |
| 0x02 | client → rendezvous | `INTRODUCE` | `key[32]` |
| 0x03 | client → rendezvous | `RELAY` | `key[32]` |
| 0x81 | rendezvous → client | `OBSERVED` | `addr` |
| 0x82 | rendezvous → client | `INTRODUCTION` | `key[32] \|\| addr` |
| 0x83 | rendezvous → client | `UNAVAILABLE` | `key[32] \|\| reason(1)` |
| 0x84 | rendezvous → client | `RELAY_OFFER` | `key[32] \|\| addr \|\| token[16]` |
| 0x04 | client → rendezvous | `JOIN` | `tag[16] \|\| certificate[16]` |
| 0x05 | client → rendezvous | `LEAVE` | `tag[16]` |
| 0x85 | rendezvous → client | `MEMBERS` | `tag[16] \|\| (key[32] \|\| certificate[16])*` |

`reason` is 0 when the key is not registered here, 1 when this rendezvous will
not introduce the pair, 2 when it will not relay for it, and 3 when the key's
holder did not ask for this client in time.

### A.3 Introduction

**Both parties must ask.** A rendezvous introduces clients `A` and `B` only
when `A` has sent `INTRODUCE` naming `B`, `B` has sent `INTRODUCE` naming `A`,
and the two requests are within a window the rendezvous chooses. Then it sends
each an `INTRODUCTION` naming the other's key and observed address, once per
pair however many requests arrived. A request is held for the window even if
the key it names has not registered yet, so two parties starting at once do
not depend on whose registration lands first. One whose counterpart does not
come in time is answered with `UNAVAILABLE`: reason 3 if the key is
registered, 0 if it is not.

A rendezvous MUST bound how many requests one source address may make, and
answers one over its bound with `UNAVAILABLE` reason 1. Per address rather
than per client: keys cost nothing, so one address can register many.

Asking is consent. An introduction tells each party where the other is and has
each send to the other, and a NAT that kept one of them unreachable no longer
does once it has. Neither side should be able to bring that about alone.

**The roles follow from the keys.** The party whose key is smaller, compared
as unsigned bytes from the first, starts the handshake; the other waits. Each
party works this out for itself, so the rendezvous cannot stall a pair by
telling both to wait.

On `INTRODUCTION`, a client that did not ask for that key, or already has a
session or a handshake under way with it, MUST ignore it. Otherwise both
parties send a punch (A.5) to the other's address, and the starting party then
begins a full handshake (§4.4) to it, naming the key it was given, and
retransmits it as it would any other. The waiting party accepts an opening
frame as it accepts any other; it SHOULD treat the resulting session as the
introduction only if the key the handshake authenticated is the one it was
introduced to.

The punch is what makes this work through a port-restricted NAT: it opens the
sender's NAT to the other's address, so the other's next datagram is let in.
The starting party's own opening frame does the same for it.

A client SHOULD bound how many introductions it acts on at once. Each one has
it send to an address a rendezvous chose, and a rendezvous is not trusted with
anything else.

### A.4 Relay

A handshake that does not complete — one party's NAT gives each destination
its own mapping, so no address the rendezvous observed is of any use — can be
carried through the rendezvous instead.

The starting party sends `RELAY` naming the other, once per introduction. A
rendezvous that will relay for a pair it introduced recently allocates two UDP
ports, one for each party, and sends each a `RELAY_OFFER`: the other's key,
the address of *its own* port, and a token of 16 random bytes for that port
alone. It allocates at most once per pair; a second `RELAY` for the same pair
has the offers sent again. Otherwise it answers `UNAVAILABLE` reason 2: to
**both** parties when it refuses a pair it did introduce — each is waiting on
the relay, and the one that did not ask would otherwise hear only its own
deadline — and to the asker alone for a pair it did not introduce recently,
or with reason 0 if the other has gone. A request over the per-address bound
is answered to the asker alone, with reason 1: telling the other side too
would turn a flood of requests into a flood of messages to whoever they
named. A client MUST ignore a `RELAY_OFFER` for a key it has no
introduction with.

A port is advertised at an address clients can send to. A rendezvous bound to
a wildcard address MUST be told what that address is, and MUST refuse to relay
until it has, rather than advertise one nobody can reach. One bound to a
specific address but reached through a NAT of its own SHOULD be told too; it
cannot tell on its own that the address it is bound to is not the one clients
see.

**A port records its party's address only once the address has proved it can
receive there, and that it holds the token.** A hello (A.5) draws a check,
sent to the hello's source address and no larger than the hello, carrying a
nonce. An answer from that address, carrying that nonce and a MAC over it
keyed by the port's token, records the address — the party's first, or a new
one when its NAT has moved it, in which case the old address hears nothing
more. The nonce MUST be unpredictable and MUST be one the port sent to the
address the answer comes from; a port SHOULD derive it from a secret and that
address rather than keep a record, so that forged hellos have nothing to
overwrite while a real answer is on its way.

The token itself never crosses the wire on this path. Seeing every answer a
party sends gives an observer nothing it can answer a check of its own with,
so following a party to a new address is safe. Without the check, anyone
holding a token — which is anyone who asked for a relay — could claim a
forged source address and have the other party's traffic sent there.

Version 0.3.1 of the reference implementation bound with the token in the
clear, and a port SHOULD still honour that bind — 0x42, then a proof echoing
the nonce — for a first address. Once it has, the token is anybody's on the
path, and the port MUST NOT record another address for the life of the
allocation, nor answer a hello. A client whose hellos draw no check MAY fall
back to it, since a port that does not know hellos is one of that version.

Once both have recorded an address, a datagram from one party is sent on,
unchanged, from the *other* port to the other party's address. Anything else
that arrives is discarded.

The starting party then begins a full handshake to its port's address, and the
two run an ordinary session through it. **The relay sees only ciphertext**: the
session is between the two parties' keys, and the rendezvous holds neither.

A rendezvous MUST bound the number of allocations it holds, in total and per
source address, the rate at which each allocation forwards, and how often a
port sends checks. It MUST release an allocation that has forwarded nothing
for a period it chooses; datagrams it discarded do not count as activity.

### A.5 Datagrams that are not frames

Byte 0 of each is 0xF0 — version 15, which no version-1 receiver implements —
so a FECTP receiver sent one rejects it as it would any frame of a version it
does not implement (§1.1). The punch is rejected even sooner, being shorter
than a header.

```
punch  : 0xF0 || 0x50                            (2 bytes)   client → peer
hello  : 0xF0 || 0x45 || random[16]              (18 bytes)  client → relay port
check  : 0xF0 || 0x43 || nonce[16]               (18 bytes)  relay port → client
answer : 0xF0 || 0x46 || nonce[16] || mac[16]    (34 bytes)  client → relay port
bind   : 0xF0 || 0x42 || token[16]               (18 bytes)  client → relay port, 0.3.1
proof  : 0xF0 || 0x44 || nonce[16]               (18 bytes)  client → relay port, 0.3.1

mac = BLAKE2s("fectp relay answer" || token || nonce)[0..16]
```

BLAKE2s is not open to length extension, so a hash over the key and the
message is a MAC as it stands. The answer is larger than the check, but it
goes from the client to the port: nothing a third party sends makes it.

A punch carries nothing and is never answered; it exists to be sent. A client
answers a check only if it came from a relay port it was offered or has a
session through. It sends hellos until its session through the port is up,
up to a bound it chooses — an answer can be lost, and the port checks again
on the next hello — and then again from time to time for as long as the
session lasts, and whenever it has had to resend through the port: that is
how a port finds out its party has moved.

### A.7 Groups

A client can find the keys to ask for by sharing a secret with them. The
secret never reaches the rendezvous; two values derived from it do the work:

```
tag         = BLAKE2s("fectp group tag"    || secret)[0..16]
group key   = BLAKE2s("fectp group key"    || secret)
certificate = BLAKE2s("fectp group member" || group key || static key)[0..16]
```

A client joins a group by sending `JOIN` with the group's tag and its own
certificate, and leaves it with `LEAVE`. The rendezvous files the client's
static key — the one the handshake authenticated — with the certificate under
the tag, and whenever the group changes sends every member `MEMBERS`: the tag
and every member's key and certificate. A client MUST NOT send `JOIN` before
its registration is done (A.1).

**A client MUST check every certificate it is sent** against the group key,
and treat a key whose certificate does not check out as not a member. The
rendezvous sees the tag and the certificates but not the group key, so it
cannot make a certificate for a key of its own choosing, and the check is what
stops it adding one to a group. It can leave a member out, and it learns which
keys share a group.

The secret MUST be at least 16 bytes and SHOULD be random. The rendezvous
holds the tag and may try guesses against it; a secret it guesses gives it the
group key, and with that it can certify any key. Anyone holding the secret is
a member, and there is no removing one but replacing the secret.

A rendezvous MUST bound how many members a group may have — `MEMBERS` goes to
every member whenever the group changes, so the bound is on every such
message — and how many groups one client may be in. A `MEMBERS` longer than a
receiver's bound is ignored, as a body of the wrong length is.

What a client does with a member it has found is its own affair. The
reference implementation raises it to the application, which asks for an
introduction (A.3) — and since each member finds the others the same way,
both sides of every pair ask.

### A.6 What this does not provide

- **Privacy of addresses between the pair.** Once both have asked for each
  other, each learns where the other is. A rendezvous may further restrict
  which pairs it introduces.
- **Hearing of a move before the party speaks.** A port follows a party to a
  new address when the party next proves it, which it does when it next has
  to resend, or on its periodic hello. Until then the other side's traffic
  goes to the old address and is resent like any loss. A port of version
  0.3.1, or one whose party fell back to that version's bind, does not follow
  at all.
- **A relay that cannot observe.** Integrity and confidentiality hold end to
  end, but a relay sees who talks to whom, when, and how much, and can drop or
  delay anything.
- **A rendezvous that cannot lie.** It can give a wrong address, or none, and
  so deny a pair their session. It cannot impersonate either party: the
  handshake authenticates the key each asked for.

## Licence

BSD 3-Clause. This specification may be implemented freely, without royalty or
patent licence.
