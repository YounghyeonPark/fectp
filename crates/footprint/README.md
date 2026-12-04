# What FECTP costs on a microcontroller

The project was scoped around running on a 32-bit MCU, and that premise went
unchecked for a long time. What the design notes carried was a pre-link upper
bound — the core's own code at ~21 KiB plus ~95 KiB of crypto dependencies —
which reads as about 116 KiB and would rule the protocol out on many parts.

It is not a number anyone can plan with. Most of `curve25519-dalek` is never
reached, and the linker discards it.

This crate links a real image and measures what survives.

```bash
cargo build --release && python size.py
cargo build --release --features baseline && python size.py   # the same image, protocol removed
cargo build --release --features post-quantum && python size.py   # version 2's handshake instead
```

| | flash |
|---|---|
| full protocol | 24,392 bytes |
| baseline | 36 bytes |
| **FECTP** | **24,356 bytes (23.8 KiB)** |
| with `post-quantum` | 40,488 bytes; ML-KEM-768 adds 16,096 (15.7 KiB) |

The estimate was five times too pessimistic.

Both figures move when the protocol does, and the decision records keep the
value each was measured at rather than the value today: 23,608 before D67 added
the long-term secret's wipe, 23,852 after it, 23,896 since D75 wiped resumption
keys too, and 23,946 since D76 made the long-term key a trait so a secure
element can hold it. Fifty bytes for that last one — the error paths a
fallible Diffie-Hellman needs — on a part where the whole protocol is 9% of the
flash.

Version 2 (D90) moved it again, and the compiler moved too. The same commit
before version 2 measures 23,908 on rustc 1.100 rather than the 23,946 above,
so version 2's cost in an image without the feature is 460 bytes: the protocol
version every frame and ticket now carries and checks. A first cut cost 1,122,
because the `IKpsk2` processing was compiled in and only switched off at run
time; it is now behind the feature and folds away.

0.5.0 (D91) moved X25519 to `x25519-dalek` 3 and `curve25519-dalek` 5.1, and
the image came out 12 bytes smaller: 24,356 against 24,368, on the same
compiler. The `post-quantum` image grew 24, to 40,488.

The `post-quantum` image measures **flash only**. ML-KEM-768 needs 32–63 KB of
stack for one operation, more than the 32 KiB of RAM this image's part has,
so it links but would not run there. That is why the feature is off by
default.

## How it is measured

`main.rs` drives a full public-key handshake in both roles, seals and opens a
data frame, and exercises the codec header, writing the result to a volatile
address — otherwise the optimiser would notice the work is unobserved and
delete the code being measured.

The profile is `opt-level = "z"`, fat LTO, `panic = "abort"` and
`--gc-sections`. Those are not incidental: without them the figure is the
pre-link bound again.

`link.x` describes a plausible Cortex-M4F, not any particular part. Where the
regions sit does not change how much code survives.

The random number generator is a deterministic stand-in and is **not usable for
anything real**. A microcontroller takes entropy from its own hardware, and
linking a vendor HAL in would measure the board rather than the protocol.

## Why it is outside the workspace

It only links for a bare-metal target, so `cargo build --workspace` on a host
would try to link it and fail. Its profile also has to differ from the
workspace's, which is the whole point.

## RAM

Flash is half the question. For the other half:

```bash
cargo run -p fectp-core --example sizes
```

358 bytes of session state, 1,414 with the reliable-delivery queue, plus the
buffers the caller supplies. The core allocates nothing, so that is the whole
answer.
