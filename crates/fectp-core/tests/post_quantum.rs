//! Version 2: the full handshake with ML-KEM-768 mixed in.
//!
//! `interop.rs` checks the Noise layer of this handshake against `snow`; this
//! checks the frames around it — the commitment in message 1, the `KemKey`
//! that follows, the ciphertext in front of message 2 — and that a version-2
//! session and its tickets stay version 2. The specification these follow is
//! `docs/SPEC-v2.md`.
#![cfg(feature = "post-quantum")]

use fectp_core::frame::{FrameType, Header, HEADER_LEN, VERSION, VERSION_2};
use fectp_core::session::{
    INITIATOR_PQ_OVERHEAD, KEM_CT_LEN, KEM_KEY_FRAME_LEN, RESPONDER_PQ_OVERHEAD,
};
use fectp_core::{
    Capabilities, Error, Initiator, Keypair, Responder, ResumeInitiator, ResumeResponder,
    ResumptionTicket, Session,
};
use getrandom::SysRng;
use rand_core::UnwrapErr;

const SESSION_ID: u32 = 0x0BAD_F00D;
const DATAGRAM: usize = 1200;

struct FirstFlight {
    init: Vec<u8>,
    kem_key: Vec<u8>,
}

fn keys() -> (Keypair, Keypair) {
    (
        Keypair::from_secret([0x11; 32]),
        Keypair::from_secret([0x22; 32]),
    )
}

fn caps() -> Capabilities {
    Capabilities::minimal(DATAGRAM as u16)
}

/// An initiator and the two frames of its first flight.
fn first_flight(zero_rtt: &[u8]) -> (Initiator, FirstFlight) {
    let (client, server) = keys();
    let mut initiator =
        Initiator::post_quantum(client, *server.public(), SESSION_ID, caps()).expect("initiator");
    let mut init = vec![0u8; DATAGRAM];
    let n = initiator
        .write_init(&mut UnwrapErr(SysRng), zero_rtt, &mut init)
        .expect("write init");
    init.truncate(n);
    let mut kem_key = vec![0u8; DATAGRAM];
    let n = initiator
        .write_kem_key(&mut kem_key)
        .expect("write kem key");
    kem_key.truncate(n);
    (initiator, FirstFlight { init, kem_key })
}

fn responder_after(init: &[u8]) -> (Responder, Vec<u8>) {
    let (_, server) = keys();
    let mut responder = Responder::new(server, caps());
    let mut plain = vec![0u8; DATAGRAM];
    let n = responder.read_init(init, &mut plain).expect("read init");
    plain.truncate(n);
    (responder, plain)
}

fn connect(zero_rtt: &[u8], reply: &[u8]) -> (Session, Session, Vec<u8>) {
    let (initiator, flight) = first_flight(zero_rtt);
    let (responder, early) = responder_after(&flight.init);
    assert_eq!(early, zero_rtt);
    assert!(responder.accepts_kem_key(&flight.kem_key));

    let mut response = vec![0u8; DATAGRAM];
    let (server, n) = responder
        .write_response_with_kem_key(
            &mut UnwrapErr(SysRng),
            &flight.kem_key,
            reply,
            &mut response,
        )
        .expect("write response");
    response.truncate(n);

    let mut plain = vec![0u8; DATAGRAM];
    let (client, got) = initiator
        .read_response(&response, &mut plain)
        .expect("read response");
    assert_eq!(&plain[..got], reply);
    (client, server, response)
}

#[test]
fn the_frames_are_the_sizes_the_spec_gives() {
    let (_, flight) = first_flight(b"");
    assert_eq!(flight.init.len(), 150, "SPEC-v2 §3.3: 150 + 0-RTT");
    assert_eq!(flight.kem_key.len(), 1198, "SPEC-v2 §3.3: exactly 1,198");
    assert_eq!(INITIATOR_PQ_OVERHEAD, 150);
    assert_eq!(KEM_KEY_FRAME_LEN, 1198);
    assert_eq!(RESPONDER_PQ_OVERHEAD, 1158, "SPEC-v2 §3.6: 1,158 + data");

    let (_, _, response) = connect(b"", b"");
    assert_eq!(response.len(), 1158);

    for frame in [&flight.init, &flight.kem_key, &response] {
        assert_eq!(Header::decode(frame).expect("header").version, VERSION_2);
    }
}

#[test]
fn everything_fits_one_datagram_at_the_limits_and_no_further() {
    let zero_rtt = vec![7u8; DATAGRAM - INITIATOR_PQ_OVERHEAD];
    let reply = vec![9u8; DATAGRAM - RESPONDER_PQ_OVERHEAD];
    assert_eq!(zero_rtt.len(), 1050);
    assert_eq!(reply.len(), 42);
    let (_, _, response) = connect(&zero_rtt, &reply);
    assert_eq!(response.len(), DATAGRAM);

    // One byte more does not fit the caller's datagram-sized buffer.
    let (_, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);
    let mut out = vec![0u8; DATAGRAM];
    assert_eq!(
        responder
            .write_response_with_kem_key(
                &mut UnwrapErr(SysRng),
                &flight.kem_key,
                &[0; 43],
                &mut out
            )
            .err(),
        Some(Error::BufferTooSmall)
    );
}

#[test]
fn a_version_2_session_carries_data_both_ways_in_version_2_frames() {
    let (mut client, mut server, _) = connect(b"hello", b"hi");
    assert_eq!(client.version(), VERSION_2);
    assert_eq!(server.version(), VERSION_2);
    assert_eq!(client.remote_static(), keys().1.public());
    assert_eq!(server.remote_static(), keys().0.public());

    let mut frame = [0u8; 256];
    let n = client.seal(b"up", 0, &mut frame).expect("seal");
    assert_eq!(Header::decode(&frame[..n]).unwrap().version, VERSION_2);
    let opened = server.open(&mut frame[..n]).expect("open");
    assert_eq!(&frame[HEADER_LEN..HEADER_LEN + opened.len], b"up");

    let n = server.seal(b"down", 0, &mut frame).expect("seal");
    let opened = client.open(&mut frame[..n]).expect("open");
    assert_eq!(&frame[HEADER_LEN..HEADER_LEN + opened.len], b"down");
}

#[test]
fn a_frame_relabelled_with_the_other_version_is_refused() {
    let (mut client, mut server, _) = connect(b"", b"");
    let mut frame = [0u8; 64];
    let n = client.seal(b"x", 0, &mut frame).expect("seal");
    frame[0] = (VERSION << 4) | (frame[0] & 0x0f);
    assert_eq!(server.open(&mut frame[..n]).err(), Some(Error::BadHeader));
}

#[test]
fn only_the_committed_kem_key_is_accepted() {
    let (_, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);

    // Another handshake's key, correctly framed for this session.
    let (_, other) = first_flight(b"");
    assert!(!responder.accepts_kem_key(&other.kem_key));

    // This key, one bit changed.
    let mut altered = flight.kem_key.clone();
    altered[HEADER_LEN + 600] ^= 0x01;
    assert!(!responder.accepts_kem_key(&altered));

    // This key, wrong length either way.
    assert!(!responder.accepts_kem_key(&flight.kem_key[..KEM_KEY_FRAME_LEN - 1]));
    let mut longer = flight.kem_key.clone();
    longer.push(0);
    assert!(!responder.accepts_kem_key(&longer));

    // This key under another session id.
    let mut moved = flight.kem_key.clone();
    moved[2..6].copy_from_slice(&(SESSION_ID ^ 1).to_le_bytes());
    assert!(!responder.accepts_kem_key(&moved));

    // None of that cost the responder anything: the real one still works.
    assert!(responder.accepts_kem_key(&flight.kem_key));
    let mut out = vec![0u8; DATAGRAM];
    assert!(responder
        .write_response_with_kem_key(&mut UnwrapErr(SysRng), &flight.kem_key, b"", &mut out)
        .is_ok());
}

#[test]
fn a_refused_kem_key_ends_the_handshake_rather_than_answering_it() {
    let (_, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);
    let (_, other) = first_flight(b"");
    let mut out = vec![0u8; DATAGRAM];
    assert_eq!(
        responder
            .write_response_with_kem_key(&mut UnwrapErr(SysRng), &other.kem_key, b"", &mut out)
            .err(),
        Some(Error::HandshakeState)
    );
}

#[test]
fn a_version_2_handshake_cannot_be_answered_as_version_1() {
    let (_, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);
    assert_eq!(responder.version(), VERSION_2);
    let mut out = vec![0u8; DATAGRAM];
    assert_eq!(
        responder
            .write_response(&mut UnwrapErr(SysRng), b"", &mut out)
            .err(),
        Some(Error::HandshakeState)
    );
}

#[test]
fn a_kem_key_before_message_1_is_written_does_not_exist() {
    let (client, server) = keys();
    let initiator =
        Initiator::post_quantum(client, *server.public(), SESSION_ID, caps()).expect("initiator");
    assert_eq!(
        initiator.write_kem_key(&mut [0u8; DATAGRAM]).err(),
        Some(Error::HandshakeState)
    );
}

#[test]
fn the_kem_key_is_the_same_bytes_every_time_it_is_written() {
    let (initiator, flight) = first_flight(b"");
    let mut again = vec![0u8; DATAGRAM];
    let n = initiator.write_kem_key(&mut again).expect("again");
    assert_eq!(&again[..n], &flight.kem_key[..]);
}

#[test]
fn an_altered_ciphertext_is_refused_by_the_initiator() {
    let (initiator, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);
    let mut response = vec![0u8; DATAGRAM];
    let (_, n) = responder
        .write_response_with_kem_key(&mut UnwrapErr(SysRng), &flight.kem_key, b"", &mut response)
        .expect("response");
    response.truncate(n);
    response[HEADER_LEN + KEM_CT_LEN / 2] ^= 0x80;
    let mut plain = vec![0u8; DATAGRAM];
    assert_eq!(
        initiator.read_response(&response, &mut plain).err(),
        Some(Error::Decrypt)
    );
}

#[test]
fn a_version_1_response_does_not_finish_a_version_2_handshake() {
    let (initiator, flight) = first_flight(b"");
    let (responder, _) = responder_after(&flight.init);
    let mut response = vec![0u8; DATAGRAM];
    let (_, n) = responder
        .write_response_with_kem_key(&mut UnwrapErr(SysRng), &flight.kem_key, b"", &mut response)
        .expect("response");
    response.truncate(n);
    response[0] = (VERSION << 4) | (response[0] & 0x0f);
    let mut plain = vec![0u8; DATAGRAM];
    assert_eq!(
        initiator.read_response(&response, &mut plain).err(),
        Some(Error::BadHeader)
    );
}

#[test]
fn message_1_is_bound_to_version_2() {
    // Relabelled as version 1, the same bytes are an `IK` message the
    // responder reads under a different protocol name and prologue, and it
    // fails to authenticate rather than starting a version-1 session.
    let (_, flight) = first_flight(b"");
    let mut init = flight.init.clone();
    init[0] = (VERSION << 4) | (init[0] & 0x0f);
    let (_, server) = keys();
    let mut responder = Responder::new(server, caps());
    let mut plain = vec![0u8; DATAGRAM];
    assert_eq!(
        responder.read_init(&init, &mut plain).err(),
        Some(Error::Decrypt)
    );
}

#[test]
fn a_version_2_ticket_resumes_into_version_2() {
    let (client, server, _) = connect(b"", b"");
    let ticket = client.resumption_ticket();
    assert_eq!(ticket.version(), VERSION_2);
    assert_eq!(ticket, server.resumption_ticket());

    let (resumed_client, resumed_server) =
        resume(ticket.clone(), &server.resumption_ticket()).expect("a version-2 ticket resumes");
    assert_eq!(resumed_client.version(), VERSION_2);
    assert_eq!(resumed_server.version(), VERSION_2);
    assert_eq!(resumed_client.resumption_ticket().version(), VERSION_2);

    // Stored as 32 bytes and rebuilt without the version, it asks for a
    // version-1 resumption the responder's version-2 ticket refuses.
    let bare = ResumptionTicket::from_key(*ticket.key());
    assert_eq!(bare.version(), VERSION);
    assert_eq!(
        resume(bare, &server.resumption_ticket()).err(),
        Some(Error::BadHeader)
    );

    // Stored with it, it resumes.
    let kept = ResumptionTicket::from_key_and_version(*ticket.key(), ticket.version())
        .expect("version 2 is spoken here");
    assert!(resume(kept, &server.resumption_ticket()).is_ok());
}

#[test]
fn a_version_1_ticket_cannot_buy_a_version_2_session() {
    // The responder holds a version-1 ticket; the initiator presents its key
    // relabelled as version 2.
    let v1 = ResumptionTicket::from_key([0x42; 32]);
    let posing = ResumptionTicket::from_key_and_version([0x42; 32], VERSION_2).expect("v2");
    assert_eq!(resume(posing, &v1).err(), Some(Error::BadHeader));
}

#[test]
fn an_unspoken_version_is_not_a_ticket() {
    assert_eq!(
        ResumptionTicket::from_key_and_version([0; 32], 3).err(),
        Some(Error::UnsupportedVersion)
    );
}

/// Resumes with `ticket` against a responder holding `held`.
fn resume(ticket: ResumptionTicket, held: &ResumptionTicket) -> Result<(Session, Session), Error> {
    let (client, server) = keys();
    let mut initiator = ResumeInitiator::new(ticket, *server.public(), SESSION_ID, caps())?;
    let mut init = vec![0u8; DATAGRAM];
    let n = initiator.write_init(&mut UnwrapErr(SysRng), b"", &mut init)?;
    assert_eq!(
        Header::decode(&init[..n])?.frame_type,
        FrameType::ResumeInit
    );

    let mut responder = ResumeResponder::new(caps(), *client.public());
    let mut plain = vec![0u8; DATAGRAM];
    responder.read_init(held, &init[..n], &mut plain)?;
    let mut response = vec![0u8; DATAGRAM];
    let (server_session, m) =
        responder.write_response(&mut UnwrapErr(SysRng), b"", &mut response)?;
    let (client_session, _) = initiator.read_response(&response[..m], &mut plain)?;
    Ok((client_session, server_session))
}
