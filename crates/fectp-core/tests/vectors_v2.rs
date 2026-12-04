//! Test vectors for version 2, the full handshake with ML-KEM-768.
//!
//! A separate file from `docs/test-vectors.txt` because that one has to come
//! out the same from every build, and these exist only in one built with
//! `post-quantum`. Same purpose: fixed inputs and the exact frames they make,
//! so another implementation can check its version 2 byte for byte without a
//! Rust toolchain — and the same limit: generated from this implementation,
//! they pin its wire image; they cannot show it matches the specification.
//!
//! Every random byte the handshake draws is in the file, in the order it is
//! drawn, so the frames are reproducible:
//!
//! - the initiator draws the 64-byte ML-KEM seed (FIPS 203 `d || z`) and then
//!   its 32-byte X25519 ephemeral secret, while writing message 1;
//! - the responder draws the 32-byte encapsulation message `m` (FIPS 203
//!   `ML-KEM.Encaps_internal`) and then its X25519 ephemeral, while writing
//!   message 2.
//!
//! Regenerate with `FECTP_WRITE_VECTORS=1 cargo test -p fectp-core
//! --features post-quantum --test vectors_v2`.
#![cfg(feature = "post-quantum")]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use fectp_core::frame::HEADER_LEN;
use fectp_core::keys::Keypair;
use fectp_core::session::{Capabilities, Initiator, Responder, INITIATOR_PQ_OVERHEAD};
use rand_core::{TryCryptoRng, TryRng};

const INITIATOR_SECRET: [u8; 32] = [0x11; 32];
const RESPONDER_SECRET: [u8; 32] = [0x22; 32];
const SESSION_ID: u32 = 0x5eed_face;
const ZERO_RTT: &[u8] = b"fectp/2 zero-rtt";
const REPLY: &[u8] = b"fectp/2 reply";
const DATA: &[u8] = b"fectp/2 data frame payload";

/// The randomness the initiator draws: ML-KEM seed, then X25519 ephemeral.
fn initiator_randomness() -> Vec<u8> {
    (0..96u32).map(|i| (0x40 + i * 7) as u8).collect()
}

/// The randomness the responder draws: ML-KEM `m`, then X25519 ephemeral.
fn responder_randomness() -> Vec<u8> {
    (0..64u32).map(|i| (0x80 + i * 11) as u8).collect()
}

fn caps() -> Capabilities {
    Capabilities {
        flags: fectp_core::session::CAP_RELIABLE,
        max_frame_size: 1200,
        codecs: fectp_core::codec::CODECS_CORE,
    }
}

/// Hands out exactly the bytes it was given, and fails loudly past them.
struct Recorded {
    bytes: Vec<u8>,
    at: usize,
}

impl Recorded {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, at: 0 }
    }

    fn drained(&self) -> bool {
        self.at == self.bytes.len()
    }
}

impl TryRng for Recorded {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        assert!(
            self.at + dest.len() <= self.bytes.len(),
            "the handshake drew more randomness than the vector records"
        );
        dest.copy_from_slice(&self.bytes[self.at..self.at + dest.len()]);
        self.at += dest.len();
        Ok(())
    }
}

impl TryCryptoRng for Recorded {}

/// The whole handshake from recorded randomness, and the frames it makes.
struct Run {
    message_1: Vec<u8>,
    kem_key: Vec<u8>,
    message_2: Vec<u8>,
    data_from_responder: Vec<u8>,
    ticket_id: [u8; 8],
}

fn run(initiator_rng: Vec<u8>, responder_rng: Vec<u8>) -> Run {
    let client_key = Keypair::from_secret(INITIATOR_SECRET);
    let server_key = Keypair::from_secret(RESPONDER_SECRET);
    let server_public = *server_key.public();

    let mut irng = Recorded::new(initiator_rng);
    let mut initiator =
        Initiator::post_quantum(client_key, server_public, SESSION_ID, caps()).expect("initiator");
    let mut message_1 = vec![0u8; INITIATOR_PQ_OVERHEAD + ZERO_RTT.len()];
    let n = initiator
        .write_init(&mut irng, ZERO_RTT, &mut message_1)
        .expect("message 1");
    message_1.truncate(n);
    assert!(irng.drained(), "the initiator drew less than recorded");
    let mut kem_key = vec![0u8; 1200];
    let n = initiator.write_kem_key(&mut kem_key).expect("kem key");
    kem_key.truncate(n);

    let mut responder = Responder::new(server_key, caps());
    let mut early = vec![0u8; 1200];
    let n = responder.read_init(&message_1, &mut early).expect("read 1");
    assert_eq!(&early[..n], ZERO_RTT);

    let mut rrng = Recorded::new(responder_rng);
    let mut message_2 = vec![0u8; 1200];
    let (mut server, n) = responder
        .write_response_with_kem_key(&mut rrng, &kem_key, REPLY, &mut message_2)
        .expect("message 2");
    message_2.truncate(n);
    assert!(rrng.drained(), "the responder drew less than recorded");

    let mut reply = vec![0u8; 1200];
    let (mut client, n) = initiator
        .read_response(&message_2, &mut reply)
        .expect("read 2");
    assert_eq!(&reply[..n], REPLY);

    let mut data_from_responder = vec![0u8; 256];
    let n = server
        .seal(DATA, 0, &mut data_from_responder)
        .expect("seal");
    data_from_responder.truncate(n);
    let mut opened = data_from_responder.clone();
    let got = client.open(&mut opened).expect("open");
    assert_eq!(&opened[HEADER_LEN..HEADER_LEN + got.len], DATA);

    assert_eq!(client.resumption_ticket(), server.resumption_ticket());
    Run {
        message_1,
        kem_key,
        message_2,
        data_from_responder,
        ticket_id: *client.resumption_ticket().id(),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn render(run: &Run) -> String {
    let fields: [(&str, Vec<u8>); 13] = [
        ("initiator_secret", INITIATOR_SECRET.to_vec()),
        ("responder_secret", RESPONDER_SECRET.to_vec()),
        ("session_id_le", SESSION_ID.to_le_bytes().to_vec()),
        ("capabilities", {
            let mut c = [0u8; 8];
            caps().encode_into(&mut c).expect("caps");
            c.to_vec()
        }),
        ("initiator_randomness", initiator_randomness()),
        ("responder_randomness", responder_randomness()),
        ("zero_rtt", ZERO_RTT.to_vec()),
        ("reply", REPLY.to_vec()),
        ("message_1", run.message_1.clone()),
        ("kem_key", run.kem_key.clone()),
        ("message_2", run.message_2.clone()),
        ("data_from_responder", run.data_from_responder.clone()),
        ("ticket_id", run.ticket_id.to_vec()),
    ];
    let mut out = String::from(
        "# FECTP version 2 test vectors (docs/SPEC-v2.md). Generated by\n\
         # crates/fectp-core/tests/vectors_v2.rs; do not edit by hand.\n\
         #\n\
         # Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s with psk = BLAKE2s(\"fectp/2 kem\" || K || ct),\n\
         # K and ct from ML-KEM-768. initiator_randomness is the 64-byte ML-KEM seed (d || z)\n\
         # then the 32-byte X25519 ephemeral secret; responder_randomness is the 32-byte\n\
         # encapsulation message m then the X25519 ephemeral secret. Secrets are given before\n\
         # X25519 clamps them. data_from_responder is the responder's first data frame,\n\
         # sequence 0, carrying \"fectp/2 data frame payload\". ticket_id identifies the\n\
         # resumption key both sides derive; the key itself is not printed.\n\
         # One field per line: name, a colon, lowercase hex.\n\n",
    );
    for (name, bytes) in fields {
        let _ = writeln!(out, "{name}: {}", hex(&bytes));
    }
    out
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors-v2.txt")
}

fn in_the_repository() -> bool {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .is_dir()
}

fn read_field(text: &str, name: &str) -> Vec<u8> {
    let prefix = format!("{name}: ");
    let line = text
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no {name} in the vectors"));
    unhex(line[prefix.len()..].trim())
}

#[test]
fn the_file_is_what_this_implementation_produces() {
    if !in_the_repository() {
        return;
    }
    let generated = render(&run(initiator_randomness(), responder_randomness()));
    if std::env::var_os("FECTP_WRITE_VECTORS").is_some() {
        fs::write(path(), &generated).expect("write");
        return;
    }
    let committed = fs::read_to_string(path())
        .expect("docs/test-vectors-v2.txt is missing; generate it with FECTP_WRITE_VECTORS=1");
    for line in generated
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let name = line.split(':').next().expect("name");
        assert_eq!(
            hex(&read_field(&committed, name)),
            line[name.len() + 2..],
            "{name} differs from the committed vectors: the version-2 wire image changed"
        );
    }
}

/// The other direction: the file's frames, fed to peers that never made them.
#[test]
fn the_file_replays() {
    if !in_the_repository() {
        return;
    }
    let text = fs::read_to_string(path()).expect("read the vectors");
    let get = |name| read_field(&text, name);

    // The responder reads the file's message 1 and accepts the file's KemKey,
    // then from the file's randomness writes exactly the file's message 2.
    let server_key = Keypair::from_secret(get("responder_secret").try_into().unwrap());
    let stated = Capabilities::decode_from(&get("capabilities")).expect("caps");
    let mut responder = Responder::new(server_key, stated);
    let mut early = vec![0u8; 1200];
    let n = responder
        .read_init(&get("message_1"), &mut early)
        .expect("the file's message 1 reads");
    assert_eq!(early[..n], get("zero_rtt")[..]);
    assert!(responder.accepts_kem_key(&get("kem_key")));
    let mut message_2 = vec![0u8; 1200];
    let (_, n) = responder
        .write_response_with_kem_key(
            &mut Recorded::new(get("responder_randomness")),
            &get("kem_key"),
            &get("reply"),
            &mut message_2,
        )
        .expect("message 2");
    assert_eq!(message_2[..n], get("message_2")[..]);

    // The initiator, from the file's randomness, writes the file's first
    // flight and reads the file's message 2 into a session that opens the
    // file's data frame.
    let client_key = Keypair::from_secret(get("initiator_secret").try_into().unwrap());
    let server_public = *Keypair::from_secret(get("responder_secret").try_into().unwrap()).public();
    let session_id = u32::from_le_bytes(get("session_id_le").try_into().unwrap());
    let mut initiator =
        Initiator::post_quantum(client_key, server_public, session_id, stated).expect("initiator");
    let mut message_1 = vec![0u8; 1200];
    let n = initiator
        .write_init(
            &mut Recorded::new(get("initiator_randomness")),
            &get("zero_rtt"),
            &mut message_1,
        )
        .expect("message 1");
    assert_eq!(message_1[..n], get("message_1")[..]);
    let mut kem_key = vec![0u8; 1200];
    let n = initiator.write_kem_key(&mut kem_key).expect("kem key");
    assert_eq!(kem_key[..n], get("kem_key")[..]);

    let mut reply = vec![0u8; 1200];
    let (mut client, n) = initiator
        .read_response(&get("message_2"), &mut reply)
        .expect("the file's message 2 reads");
    assert_eq!(reply[..n], get("reply")[..]);
    let mut frame = get("data_from_responder");
    let opened = client
        .open(&mut frame)
        .expect("the file's data frame opens");
    assert_eq!(
        &frame[HEADER_LEN..HEADER_LEN + opened.len],
        b"fectp/2 data frame payload"
    );
    assert_eq!(client.resumption_ticket().id()[..], get("ticket_id")[..]);
}
