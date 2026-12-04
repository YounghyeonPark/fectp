/**
 * FECTP from TypeScript, over the C ABI in `crates/ffi`.
 *
 * The sans-IO session layer: payloads in, frames out, and back again. It does
 * no I/O, so **you** own the socket — `node:dgram`, `Deno.listenDatagram`,
 * `Bun.udpSocket` — the thread and the event loop. Nothing here blocks, owns a
 * thread, or hands you memory to free. That is the trade `docs/OTHER-LANGUAGES.md`
 * argues for, and it is why none of this is `async`.
 *
 * **Not audited.** Nothing in this project has been reviewed by someone who
 * breaks protocols for a living.
 *
 * ## Runtimes
 *
 * TypeScript is not what decides where this runs; the runtime under it is. The
 * types are compiled away, and what matters is whether the host can load a
 * shared library and open a UDP socket. A browser can do neither, which is why
 * `OTHER-LANGUAGES.md` rules it out — the missing piece is the socket, not the
 * code, so WebAssembly does not change it.
 *
 * Only the loading differs between server runtimes, and it is the one function
 * below marked as such. Node has no FFI of its own and uses `koffi`; Deno has
 * `Deno.dlopen` and Bun has `bun:ffi`, both built in, and either would replace
 * `load()` without touching anything else. Node is what is written and tested
 * here because Node is what this repository has.
 *
 * ## The secret key
 *
 * There is no way to read a private key out of an {@link Identity}, and the C
 * ABI exports no such call for this to wrap. Bytes handed to a JavaScript
 * runtime cannot be wiped: a `Buffer` may be copied by the garbage collector,
 * the old copy is not cleared, and it may reach swap. Keep the handle, not the
 * bytes.
 *
 * Better still, the key never has to be here at all. {@link Identity.fromKey}
 * takes a public key and a function that performs the Diffie-Hellman with the
 * private half — a secure element, an HSM, a TPM, reached through whatever
 * library talks to it — and FECTP calls that function and never sees the key.
 */

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** Length of a public or secret key, in bytes. */
export const KEY_LEN = 32;

/** Protocol version 2, whose handshake mixes ML-KEM-768 in with X25519. */
export const VERSION_2 = 2;

/** A version-2 `KemKey` frame is always exactly this long. */
export const KEM_KEY_FRAME_LEN = 1198;

const OK = 0;
const ERR_NULL = -1;
const ERR_BUFFER = -2;
const ERR_PROTOCOL = -3;
const ERR_PANIC = -4;
const ERR_TOO_LARGE = -5;
const ERR_KEY = -6;

/** Room for a frame and a handshake's overhead; the wrapper's scratch size. */
const SCRATCH = 65535;

/** Something the library refused. */
export class FectpError extends Error {}

/**
 * A frame was malformed, failed to authenticate, or arrived out of turn.
 *
 * Ordinary rather than exceptional: anyone can send bytes to a socket, so this
 * is a datagram to discard and not a fault in the program.
 */
export class ProtocolError extends FectpError {}

/** An output buffer was too small. Nothing was written to it. */
export class BufferTooSmall extends FectpError {}

/**
 * A panic was caught inside FECTP, which is a bug in FECTP.
 *
 * Thrown separately so it cannot be mistaken for a protocol error and retried;
 * the handle it happened on is unusable.
 */
export class InternalPanic extends FectpError {}

/**
 * The key function given to {@link Identity.fromKey} failed.
 *
 * The device was busy, locked or absent, or the function threw — in which case
 * what it threw is this error's `cause`. The handshake it happened in is over;
 * the identity is not, and may be used again.
 */
export class KeyUnavailable extends FectpError {}

/** Where the shared library is: named, packaged, or built in a checkout. */
function libraryPath(): string {
  const named = process.env.FECTP_LIBRARY;
  if (named) return named;

  const name = process.platform === "win32"
    ? "fectp.dll"
    : process.platform === "darwin"
    ? "libfectp.dylib"
    : "libfectp.so";

  // Installed from npm this runs as dist/fectp.js, and the libraries sit in
  // prebuilds/ beside dist/. From a checkout it runs as fectp.ts itself.
  const here = dirname(fileURLToPath(import.meta.url));
  const packageRoot = basename(here) === "dist" ? resolve(here, "..") : here;
  // macOS ships one library for both architectures.
  const arch = process.platform === "darwin" ? "universal" : process.arch;
  const packaged = join(packageRoot, "prebuilds", `${process.platform}-${arch}`, name);
  if (existsSync(packaged)) return packaged;

  const root = resolve(packageRoot, "..", "..");
  for (const profile of ["release", "debug"]) {
    const candidate = join(root, "target", profile, name);
    if (existsSync(candidate)) return candidate;
  }
  throw new FectpError(
    `${name} was not found under ${join(root, "target")}. Build it with ` +
      "`cargo build -p fectp-ffi --release`, or set FECTP_LIBRARY to its path.",
  );
}

/**
 * Binds the C ABI.
 *
 * **The one runtime-specific function.** Node has no FFI of its own, so this
 * uses `koffi`. On Deno this would be `Deno.dlopen` and on Bun `bun:ffi`, both
 * built in and needing no dependency; everything below this line is the same
 * either way.
 *
 * Every signature is declared rather than inferred. A guessed one is wrong
 * silently, and only on some platforms.
 */
function load() {
  const require = createRequire(import.meta.url);
  const koffi = require("koffi");
  const lib = koffi.load(libraryPath());

  const ptr = "void *";
  const u8 = "uint8_t *";
  // A `void **` is marshalled to a temporary unless its direction is declared,
  // so what the library writes back never reaches the caller. `inout` for the
  // handle slot, which is read and then nulled; `out` for the session, which
  // is only written.
  const slot = koffi.inout(koffi.pointer(ptr));
  const outPtr = koffi.out(koffi.pointer(ptr));
  // The context is declared as an integer of pointer width rather than a
  // pointer, which is the same thing to the ABI and lets it carry a plain key
  // number instead of an address JavaScript would have to invent.
  const dhFn = koffi.proto(
    "int32_t fectp_dh_fn(intptr_t context, const uint8_t *peer_public, uint8_t *shared)",
  );
  const releaseFn = koffi.proto("void fectp_release_fn(intptr_t context)");
  return {
    koffi,
    dhFn: koffi.pointer(dhFn),
    releaseFn: koffi.pointer(releaseFn),
    identityFromKey: lib.func(
      "fectp_identity_from_key",
      ptr,
      [u8, koffi.pointer(dhFn), "intptr_t", koffi.pointer(releaseFn)],
    ),
    identityGenerate: lib.func("fectp_identity_generate", ptr, []),
    identityFromSecret: lib.func("fectp_identity_from_secret", ptr, [u8]),
    identityPublic: lib.func("fectp_identity_public", "intptr_t", [ptr, u8]),
    identityFree: lib.func("fectp_identity_free", "void", [ptr]),

    initiatorNew: lib.func("fectp_initiator_new", ptr, [ptr, u8, "uint32_t", "uint16_t"]),
    initiatorNewPostQuantum: lib.func(
      "fectp_initiator_new_post_quantum",
      ptr,
      [ptr, u8, "uint32_t", "uint16_t"],
    ),
    initiatorWriteKemKey: lib.func("fectp_initiator_write_kem_key", "intptr_t", [ptr, u8, "size_t"]),
    initiatorWriteInit: lib.func(
      "fectp_initiator_write_init",
      "intptr_t",
      [ptr, u8, "size_t", u8, "size_t"],
    ),
    initiatorReadResponse: lib.func(
      "fectp_initiator_read_response",
      "intptr_t",
      [slot, u8, "size_t", u8, "size_t", outPtr],
    ),
    initiatorFree: lib.func("fectp_initiator_free", "void", [ptr]),

    responderNew: lib.func("fectp_responder_new", ptr, [ptr, "uint16_t"]),
    responderReadInit: lib.func(
      "fectp_responder_read_init",
      "intptr_t",
      [ptr, u8, "size_t", u8, "size_t"],
    ),
    responderWriteResponse: lib.func(
      "fectp_responder_write_response",
      "intptr_t",
      [slot, u8, "size_t", u8, "size_t", outPtr],
    ),
    responderVersion: lib.func("fectp_responder_version", "intptr_t", [ptr]),
    responderAcceptsKemKey: lib.func(
      "fectp_responder_accepts_kem_key",
      "intptr_t",
      [ptr, u8, "size_t"],
    ),
    responderWriteResponseWithKemKey: lib.func(
      "fectp_responder_write_response_with_kem_key",
      "intptr_t",
      [slot, u8, "size_t", u8, "size_t", u8, "size_t", outPtr],
    ),
    responderFree: lib.func("fectp_responder_free", "void", [ptr]),

    sessionSeal: lib.func("fectp_session_seal", "intptr_t", [ptr, u8, "size_t", u8, "size_t"]),
    sessionOpen: lib.func("fectp_session_open", "intptr_t", [ptr, u8, "size_t", u8, "size_t"]),
    sessionVersion: lib.func("fectp_session_version", "intptr_t", [ptr]),
    sessionFree: lib.func("fectp_session_free", "void", [ptr]),
  };
}

const lib = load();

/**
 * Keys FECTP may still call, by the number it was given as a context. An entry
 * leaves only when FECTP says it is done with that key — after the identity and
 * every handshake begun from it have gone.
 */
const heldKeys = new Map<number, (peerPublic: Uint8Array) => Uint8Array>();
let nextKey = 1;

/**
 * What a key function threw, until the call that triggered it turns it into
 * {@link KeyUnavailable}. Nothing may be thrown across C; this is how it gets
 * to the caller anyway. One slot is enough: JavaScript runs one call at a time.
 */
let keyFailure: unknown = undefined;

/** Exposed for the binding's own tests, to see what is still held. */
export const _heldKeyCount = (): number => heldKeys.size;

// The two C functions every key held outside JavaScript goes through: made
// once and kept for the life of the module. A callback unregistered while C
// still holds its address is a crash at some later call, so none is made per
// key.
const dhTrampoline = lib.koffi.register(
  (context: number | bigint, peerPublic: unknown, shared: unknown): number => {
    try {
      const dh = heldKeys.get(Number(context));
      if (!dh) throw new FectpError("no key is registered under this context");
      const peer = Uint8Array.from(lib.koffi.decode(peerPublic, "uint8_t", KEY_LEN));
      const result = dh(peer);
      if (result.length !== KEY_LEN) {
        throw new RangeError(`a key function must return ${KEY_LEN} bytes, not ${result.length}`);
      }
      lib.koffi.encode(shared, "uint8_t", Array.from(result), KEY_LEN);
      // The one copy this wrapper can reach.
      result.fill(0);
      return 0;
    } catch (failure) {
      keyFailure = failure;
      return 1;
    }
  },
  lib.dhFn,
);

const releaseTrampoline = lib.koffi.register(
  (context: number | bigint): void => {
    heldKeys.delete(Number(context));
  },
  lib.releaseFn,
);

/** Turns a negative return into the error it stands for. */
function check(code: number): number {
  if (code >= 0) return code;
  switch (code) {
    case ERR_BUFFER:
      throw new BufferTooSmall("the output buffer was too small; nothing was written");
    case ERR_PROTOCOL:
      throw new ProtocolError("the frame was rejected: malformed, unauthentic, or out of turn");
    case ERR_NULL:
      throw new FectpError("a required argument was missing, or a handle had been consumed");
    case ERR_PANIC:
      throw new InternalPanic("a panic was caught inside FECTP; this handle is unusable");
    case ERR_TOO_LARGE:
      throw new FectpError("a length did not fit the platform's word size");
    case ERR_KEY: {
      const cause = keyFailure;
      keyFailure = undefined;
      throw new KeyUnavailable("the key function failed; this handshake is over", { cause });
    }
    default:
      throw new FectpError(`unrecognised error code ${code}`);
  }
}

/**
 * An owned pointer, freed exactly once.
 *
 * Freeing twice is the defect this exists to make unreachable, and it is the
 * one every hand-written binding eventually has. A flag decides, not whether
 * the pointer looks null: a pointer cleared by one path and freed by another is
 * the same bug in a different hat. There is no finaliser — JavaScript gives no
 * usable one — so a caller closes, or lets the process end.
 */
abstract class Handle {
  #ptr: unknown | null;
  readonly #free: (p: unknown) => void;

  protected constructor(ptr: unknown, free: (p: unknown) => void) {
    if (!ptr) throw new FectpError("FECTP refused to create the handle");
    this.#ptr = ptr;
    this.#free = free;
  }

  /** The pointer, for passing back in. */
  protected get raw(): unknown {
    if (this.#ptr === null) {
      throw new FectpError("this handle has already been closed or consumed");
    }
    return this.#ptr;
  }

  /** Gives the pointer up, so something else owns it from here. */
  protected take(): unknown {
    const ptr = this.raw;
    this.#ptr = null;
    return ptr;
  }

  /** Frees it. Calling twice does nothing the second time. */
  close(): void {
    if (this.#ptr !== null) {
      const ptr = this.#ptr;
      this.#ptr = null;
      this.#free(ptr);
    }
  }

  /** So `using` frees it at the end of a block, where the runtime supports it. */
  [Symbol.dispose](): void {
    this.close();
  }
}

function scratch(size = SCRATCH): Buffer {
  return Buffer.alloc(size);
}

/** A long-term X25519 identity. The secret cannot be read back out. */
export class Identity extends Handle {
  private constructor(ptr: unknown) {
    super(ptr, lib.identityFree);
  }

  /** A fresh identity from the operating system's randomness. */
  static generate(): Identity {
    return new Identity(lib.identityGenerate());
  }

  /**
   * Restores an identity from 32 stored secret bytes.
   *
   * FECTP wipes the copy it makes. What you pass is yours, and a JavaScript
   * runtime gives you no way to wipe it — which is the argument for keeping
   * the handle instead and never having the bytes here at all.
   */
  static fromSecret(secret: Uint8Array): Identity {
    if (secret.length !== KEY_LEN) {
      throw new RangeError(`a secret is ${KEY_LEN} bytes, not ${secret.length}`);
    }
    return new Identity(lib.identityFromSecret(Buffer.from(secret)));
  }

  /**
   * An identity whose private key FECTP never sees.
   *
   * `publicKey` is the key's 32-byte public half. `dh` performs X25519 with the
   * private half: it is given the peer's 32-byte public key and returns the
   * 32-byte shared secret, synchronously, twice per handshake on each side.
   * The result is wiped after it is copied.
   *
   * Throwing from `dh`, or returning the wrong length, ends the handshake with
   * {@link KeyUnavailable}, whose `cause` is what was thrown.
   *
   * `dh` is held until FECTP says it is done with it — which may be after this
   * identity is closed, if a handshake begun from it is still running.
   */
  static fromKey(publicKey: Uint8Array, dh: (peerPublic: Uint8Array) => Uint8Array): Identity {
    if (publicKey.length !== KEY_LEN) {
      throw new RangeError(`a public key is ${KEY_LEN} bytes, not ${publicKey.length}`);
    }
    if (typeof dh !== "function") throw new TypeError("dh must be a function");
    const number = nextKey++;
    heldKeys.set(number, dh);
    const ptr = lib.identityFromKey(Buffer.from(publicKey), dhTrampoline, number, releaseTrampoline);
    if (!ptr) {
      // Refused, so FECTP will never release it; that is ours to do.
      heldKeys.delete(number);
    }
    return new Identity(ptr);
  }

  /** The 32-byte public key, which peers need in order to reach you. */
  get publicKey(): Uint8Array {
    const out = scratch(KEY_LEN);
    check(lib.identityPublic(this.raw, out));
    return new Uint8Array(out);
  }
}

/** An established session. */
export class Session extends Handle {
  /** @internal */
  constructor(ptr: unknown) {
    super(ptr, lib.sessionFree);
  }

  /** 1, or {@link VERSION_2} if the keys depend on ML-KEM-768 as well. */
  get version(): number {
    return check(lib.sessionVersion(this.raw));
  }

  /** Encrypts a payload into a frame to put on the wire. */
  seal(payload: Uint8Array = new Uint8Array()): Uint8Array {
    const out = scratch();
    const n = check(lib.sessionSeal(this.raw, Buffer.from(payload), payload.length, out, out.length));
    return new Uint8Array(out.subarray(0, n));
  }

  /**
   * Decrypts a frame from the wire.
   *
   * Throws {@link ProtocolError} for a frame that does not authenticate, which
   * is a datagram to drop rather than a fault to report.
   */
  open(frame: Uint8Array): Uint8Array {
    const out = scratch();
    const n = check(lib.sessionOpen(this.raw, Buffer.from(frame), frame.length, out, out.length));
    return new Uint8Array(out.subarray(0, n));
  }
}

/**
 * The side that starts a handshake.
 *
 * With `postQuantum` it speaks protocol version 2, which mixes ML-KEM-768 into
 * the keys. The opening flight is then two frames — {@link writeInit} and
 * {@link writeKemKey} — sent together and resent together. A peer that does
 * not speak version 2 does not answer, and nothing falls back to version 1.
 */
export class Initiator extends Handle {
  constructor(
    identity: Identity,
    peerPublic: Uint8Array,
    sessionId: number,
    maxFrame = 1200,
    postQuantum = false,
  ) {
    if (peerPublic.length !== KEY_LEN) {
      throw new RangeError(`a public key is ${KEY_LEN} bytes, not ${peerPublic.length}`);
    }
    super(
      (postQuantum ? lib.initiatorNewPostQuantum : lib.initiatorNew)(
        (identity as unknown as { raw: unknown }).raw,
        Buffer.from(peerPublic),
        sessionId,
        maxFrame,
      ),
      lib.initiatorFree,
    );
  }

  /** The opening frame, carrying `payload` inside the handshake. */
  writeInit(payload: Uint8Array = new Uint8Array()): Uint8Array {
    const out = scratch();
    const n = check(
      lib.initiatorWriteInit(this.raw, Buffer.from(payload), payload.length, out, out.length),
    );
    return new Uint8Array(out.subarray(0, n));
  }

  /**
   * A version-2 handshake's second frame, after {@link writeInit}: always
   * {@link KEM_KEY_FRAME_LEN} bytes, the same each time. Throws
   * {@link ProtocolError} for a version-1 initiator, or before the opening
   * frame has been written.
   */
  writeKemKey(): Uint8Array {
    const out = scratch(KEM_KEY_FRAME_LEN);
    const n = check(lib.initiatorWriteKemKey(this.raw, out, out.length));
    return new Uint8Array(out.subarray(0, n));
  }

  /**
   * Reads the peer's reply, producing a session.
   *
   * **Consumes this initiator**, whether it succeeds or not: a handshake
   * cannot be retried from a half-read state. Using it again throws.
   */
  readResponse(frame: Uint8Array): { session: Session; payload: Uint8Array } {
    const slot = [this.take()];
    const out = scratch();
    const session: unknown[] = [null];
    const n = check(
      lib.initiatorReadResponse(slot, Buffer.from(frame), frame.length, out, out.length, session),
    );
    return { session: new Session(session[0]), payload: new Uint8Array(out.subarray(0, n)) };
  }
}

/** The side that answers a handshake. */
export class Responder extends Handle {
  constructor(identity: Identity, maxFrame = 1200) {
    super(
      lib.responderNew((identity as unknown as { raw: unknown }).raw, maxFrame),
      lib.responderFree,
    );
  }

  /** Reads an opening frame, returning any payload it carried. */
  readInit(frame: Uint8Array): Uint8Array {
    const out = scratch();
    const n = check(
      lib.responderReadInit(this.raw, Buffer.from(frame), frame.length, out, out.length),
    );
    return new Uint8Array(out.subarray(0, n));
  }

  /**
   * The version of the opening frame read: 1, or {@link VERSION_2}.
   *
   * A version-2 handshake is finished by {@link writeResponseWithKemKey} once
   * its `KemKey` frame has arrived; {@link writeResponse} refuses it.
   */
  get version(): number {
    return check(lib.responderVersion(this.raw));
  }

  /**
   * Whether `frame` is the `KemKey` this version-2 handshake waits for.
   *
   * Changes nothing: on `false` — a stray, forged or stale frame — keep
   * waiting, since the real one may still arrive.
   */
  acceptsKemKey(frame: Uint8Array): boolean {
    return check(lib.responderAcceptsKemKey(this.raw, Buffer.from(frame), frame.length)) === 1;
  }

  /**
   * The version-2 reply, answering `kemKey`, producing a session.
   *
   * **Consumes this responder**, so check `kemKey` with
   * {@link acceptsKemKey} first. The reply is 1,158 bytes plus `payload`:
   * 42 bytes of payload fit a 1,200-byte datagram.
   */
  writeResponseWithKemKey(
    kemKey: Uint8Array,
    payload: Uint8Array = new Uint8Array(),
  ): { session: Session; frame: Uint8Array } {
    const slot = [this.take()];
    const out = scratch();
    const session: unknown[] = [null];
    const n = check(
      lib.responderWriteResponseWithKemKey(
        slot,
        Buffer.from(kemKey),
        kemKey.length,
        Buffer.from(payload),
        payload.length,
        out,
        out.length,
        session,
      ),
    );
    return { session: new Session(session[0]), frame: new Uint8Array(out.subarray(0, n)) };
  }

  /**
   * The reply, producing a session.
   *
   * **Consumes this responder**, as {@link Initiator.readResponse} does.
   * Version 1 only: see {@link version}.
   */
  writeResponse(payload: Uint8Array = new Uint8Array()): { session: Session; frame: Uint8Array } {
    const slot = [this.take()];
    const out = scratch();
    const session: unknown[] = [null];
    const n = check(
      lib.responderWriteResponse(slot, Buffer.from(payload), payload.length, out, out.length, session),
    );
    return { session: new Session(session[0]), frame: new Uint8Array(out.subarray(0, n)) };
  }
}
