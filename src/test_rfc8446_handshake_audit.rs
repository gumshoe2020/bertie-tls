//! RFC 8446 P5, M1: the handshake spec (`rfc8446_handshake_spec.rs`) against
//! RFC 8448 §3 and against bertie.
//!
//! - Vectors: the spec transcript at each §4.4.1 point against the values RFC
//!   8448 prints; bertie's client and server driven through the RFC trace as
//!   far as bertie accepts it; bertie's client and server driven through a
//!   full handshake with each other, every state's transcript checked against
//!   the spec.
//! - Transition matrix: for each bertie state, every handshake kind injected
//!   as the next message, plus missing, duplicated, reordered, split and
//!   coalesced deliveries, application data and change_cipher_spec records.
//!   Each row prints `ROW|state|case|RFC lines|spec|bertie|class`; class is
//!   `agree`, `stricter` (spec accepts, bertie rejects: not a deviation) or
//!   `DEVIATION` (spec rejects, bertie accepts).
//!
//! The five `deviation_*` tests keep the names P5 run 1 gave them (D1–D5);
//! since #116 (4e55b24) they check that spec and bertie agree.
//!
//! A child module of tls13handshake, so that it reaches the state internals.

use super::rfc8446_handshake_spec::{self as spec, ClientState as C, ServerState as S};
use super::*;
use crate::std::{format, string::String, vec::Vec};
use crate::test_tls13traces_internal as rfc;
use crate::tls13api::{Client, Server};
use crate::tls13crypto::{
    hash, AeadAlgorithm, HashAlgorithm, KemScheme,
    SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519,
};
use crate::tls13formats::rfc8446_spec as p3;
use crate::tls13record::{encrypt_with_application_keys, encrypt_with_handshake_keys};
use rand::{CryptoRng, RngCore};

const ALGS: Algorithms = SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;
const RFC_ALGS: Algorithms = Algorithms::new(
    HashAlgorithm::SHA256,
    AeadAlgorithm::Aes128Gcm,
    SignatureScheme::RsaPssRsaSha256,
    KemScheme::X25519,
    false,
    false,
);

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

fn hd(m: &[u8]) -> HandshakeData {
    HandshakeData(Bytes::from_slice(m))
}

fn raw(h: &HandshakeData) -> Vec<u8> {
    h.0.declassify()
}

// ---------------------------------------------------------------------------
// Randomness: deterministic, so that a handshake can be replayed.

/// A deterministic generator (xorshift64).
struct DetRng(u64);
impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            *b = self.next_u64() as u8;
        }
    }
}
impl CryptoRng for DetRng {}

/// Serves exactly the given bytes.
struct BytesRng(Vec<u8>);
impl RngCore for BytesRng {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0[..dest.len()]);
        self.0.drain(..dest.len());
    }
}
impl CryptoRng for BytesRng {}

// ---------------------------------------------------------------------------
// RFC 8448 §3 messages and printed values.

fn rfc_trace() -> [Vec<u8>; 7] {
    [
        hex(rfc::client_hello),
        hex(rfc::server_hello),
        hex(rfc::encrypted_extensions),
        hex(rfc::server_certificate),
        hex(rfc::server_certificate_verify),
        hex(rfc::server_finished),
        hex(rfc::client_finished),
    ]
}

/// "c hs traffic" hash, ClientHello...ServerHello (RFC 8448 line 287).
const RFC_HASH_HANDSHAKE: &str = "86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed
         d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8";
/// "c ap traffic" hash, ClientHello...server Finished (line 537).
const RFC_HASH_SERVER_FINISHED: &str = "96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a
         00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13";
/// "res master" hash, ClientHello...client Finished (line 725).
const RFC_HASH_CLIENT_FINISHED: &str = "20 91 45 a9 6e e8 e2 a1 22 ff 81 00 47 cc 95 26
         84 65 8d 60 49 e8 64 29 42 6d b8 7c 54 ad 14 3d";
/// The RSA private key of the RFC 8448 server is not needed: bertie's
/// server is driven only to its ServerHello on the RFC trace.
const RFC_SERVER_X25519_PRIV: &str = "b1 58 0e ea df 6d d5 89 b8 ef 4f 2d 56
52 57 8c c8 10 e9 98 01 91 ec 8d 05 83 08 ce a2 16 a2 1e";

fn sha256(b: &[u8]) -> Vec<u8> {
    hash(&HashAlgorithm::SHA256, &Bytes::from_slice(b))
        .unwrap()
        .declassify()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_tag(
        &HashAlgorithm::SHA256,
        &Bytes::from_slice(key),
        &Bytes::from_slice(data),
    )
    .unwrap()
    .declassify()
}

/// The end-entity certificate of a Certificate message with one entry:
/// header, empty request context, uint24 list length, uint24 cert length.
fn first_cert(certificate: &[u8]) -> Vec<u8> {
    let n = p3::uint24(&certificate[8..]);
    certificate[11..11 + n].to_vec()
}

fn public_key(cert: &[u8]) -> crate::tls13crypto::PublicVerificationKey {
    let cert = Bytes::from_slice(cert);
    let spki = verification_key_from_cert(&cert).unwrap();
    cert_public_key(&cert, &spki).unwrap()
}

/// The spec transcript of RFC 8448 §3 at each §4.4.1 point: the hashes RFC
/// 8448 prints, the printed server and client Finished (HMAC under the
/// printed finished keys), and the server's RSA-PSS CertificateVerify
/// signature over the spec signature input.
#[test]
fn rfc8448_spec_transcript_points() {
    let t = rfc_trace();
    let tx = [t[0].as_slice(), &t[1], &t[2], &t[3], &t[4], &t[5], &t[6]].concat();
    assert_eq!(spec::run_client(C::Start, &tx), Some(C::Connected));
    assert_eq!(spec::run_server(S::Start, &tx), Some(S::Connected));
    let ctx = |p| spec::context(&tx, p).unwrap();
    use spec::TranscriptPoint as P;

    let handshake = sha256(ctx(P::HandshakeKeys));
    assert_eq!(handshake, hex(RFC_HASH_HANDSHAKE));
    let client_finished_ctx = sha256(ctx(P::ClientFinished));
    assert_eq!(client_finished_ctx, hex(RFC_HASH_SERVER_FINISHED));
    assert_eq!(sha256(ctx(P::Resumption)), hex(RFC_HASH_CLIENT_FINISHED));

    let server_vd = hmac(&hex(rfc::sfk_str), &sha256(ctx(P::ServerFinished)));
    assert_eq!(server_vd, t[5][4..]);
    let client_vd = hmac(&hex(rfc::cfk_str), &client_finished_ctx);
    assert_eq!(client_vd, t[6][4..]);

    // CertificateVerify: 0f 00 00 84, scheme 08 04, uint16 length, signature.
    // RFC 8448 prints no hash at this point, and its server key is a 1024-bit
    // RSA key, which bertie's verifier refuses (supported_rsa_key_size), so
    // the signature over the spec input cannot be checked with bertie's
    // trusted primitive. The point is checked on a live ECDSA handshake in
    // `bertie_states_hold_the_spec_transcript`.
    let sigval =
        server_signature_input(Bytes::from_slice(&sha256(ctx(P::ServerSignature)))).unwrap();
    let pk = public_key(&first_cert(&t[3]));
    let checked = verify(
        &SignatureScheme::RsaPssRsaSha256,
        &pk,
        &sigval,
        &Bytes::from_slice(&t[4][8..]),
    );
    std::println!("VECTOR|ServerSignature|RSA-1024 verify: {checked:?}");
    assert_eq!(checked, Err(UNSUPPORTED_ALGORITHM));
    std::println!(
        "VECTOR|HandshakeKeys|{}|spec={}",
        hex_str(&hex(RFC_HASH_HANDSHAKE)),
        hex_str(&handshake)
    );
}

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// bertie's client on the RFC 8448 trace: its state holds the RFC
/// ClientHello and the client X25519 key; `put_server_hello` on the printed
/// ServerHello. The transcript bytes equal the spec's ClientHello...ServerHello
/// and the finished keys derived from it equal the printed ones. bertie then
/// rejects the printed EncryptedExtensions: it carries record_size_limit (28),
/// which bertie's ClientHello never offers (#111, Andrew 2026-11-29), so the
/// trace stops there.
#[test]
fn rfc8448_bertie_client_transcript() {
    let t = rfc_trace();
    let tx = Transcript::new(HashAlgorithm::SHA256)
        .add(&hd(&t[0]))
        .unwrap();
    let state = ClientPostClientHello(
        Bytes::from_slice(&t[0][6..38]),
        RFC_ALGS,
        ServerPubInfo {
            server_name: Bytes::from_slice(b"server"),
            certificate: None,
            public_key: None,
            session_ticket: None,
        },
        Bytes::from_hex(rfc::client_x25519_priv),
        None,
        tx,
    );
    assert_eq!(state.5.bytes(), t[0]);
    assert_eq!(
        spec::run_client(C::Start, &state.5.bytes()),
        Some(C::WaitSh)
    );
    let mut ks = TLSkeyscheduler::new();
    let (_cipher, state) = put_server_hello(&hd(&t[1]), state, &mut ks).unwrap();
    let both = [t[0].as_slice(), &t[1]].concat();
    assert_eq!(state.7.bytes(), both);
    assert_eq!(spec::run_client(C::Start, &both), Some(C::WaitEe));
    assert_eq!(sha256(&state.7.bytes()), hex(RFC_HASH_HANDSHAKE));
    assert_eq!(state.5.declassify(), hex(rfc::cfk_str));
    assert_eq!(state.6.declassify(), hex(rfc::sfk_str));
    let r = put_server_signature(&hd(&t[2]), &hd(&t[3]), &hd(&t[4]), state);
    assert!(matches!(r, Err(UNSUPPORTED)));
}

/// bertie's server on the RFC 8448 ClientHello, with the printed server
/// Random and X25519 key as its randomness: its ServerHello and transcript
/// against the RFC's.
#[test]
fn rfc8448_bertie_server_transcript() {
    let t = rfc_trace();
    let cert = first_cert(&t[3]);
    let db = ServerDB::new(
        Bytes::from_slice(b"server"),
        Bytes::from_slice(&cert),
        Bytes::zeroes(32),
        None,
    );
    let mut ks = TLSkeyscheduler::new();
    let (_c0, state) = put_client_hello(RFC_ALGS, &hd(&t[0]), db, &mut ks).unwrap();
    assert_eq!(state.transcript.bytes(), t[0]);
    assert_eq!(
        spec::run_server(S::Start, &state.transcript.bytes()),
        Some(S::Negotiated)
    );
    let mut rng = BytesRng([&t[1][6..38], &hex(RFC_SERVER_X25519_PRIV)].concat());
    let (sh, _cipher, state) = get_server_hello(state, &mut rng, &mut ks).unwrap();
    let sh = raw(&sh);
    std::println!("VECTOR|bertie server SH equals RFC 8448 SH: {}", sh == t[1]);
    assert_eq!(state.transcript.bytes(), [t[0].as_slice(), &sh].concat());
    assert_eq!(
        spec::run_server(S::Start, &state.transcript.bytes()),
        Some(S::SentServerHello)
    );
    if sh == t[1] {
        assert_eq!(sha256(&state.transcript.bytes()), hex(RFC_HASH_HANDSHAKE));
        assert_eq!(state.cfk.declassify(), hex(rfc::cfk_str));
        assert_eq!(state.sfk.declassify(), hex(rfc::sfk_str));
    }
}

// ---------------------------------------------------------------------------
// bertie client and server through a full handshake with each other.

fn server_name() -> Bytes {
    Bytes::from_slice(b"localhost")
}

fn db() -> ServerDB {
    ServerDB::new(
        server_name(),
        Bytes::from_slice(&rfc::ECDSA_P256_SHA256_CERT),
        Bytes::from_slice(&rfc::ECDSA_P256_SHA256_Key),
        None,
    )
}

/// Every step function's state holds the spec transcript of the messages
/// exchanged so far, in the spec state the mapping names; the Finished and
/// CertificateVerify values are the spec's at the §4.4.1 points.
#[test]
fn bertie_states_hold_the_spec_transcript() {
    let (mut crng, mut srng) = (DetRng(0x1234), DetRng(0x5678));
    let (mut cks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
    let check_c = |tx: &Transcript, msgs: &[&[u8]], s: C| {
        assert_eq!(tx.bytes(), spec::transcript(msgs));
        assert_eq!(spec::run_client(C::Start, &tx.bytes()), Some(s));
    };
    let check_s = |tx: &Transcript, msgs: &[&[u8]], s: S| {
        assert_eq!(tx.bytes(), spec::transcript(msgs));
        assert_eq!(spec::run_server(S::Start, &tx.bytes()), Some(s));
    };
    let (ch, _, cst) = client_init(ALGS, &server_name(), None, None, &mut crng, &mut cks).unwrap();
    let ch = raw(&ch);
    check_c(&cst.5, &[&ch], C::WaitSh);
    let (_, sst) = put_client_hello(ALGS, &hd(&ch), db(), &mut sks).unwrap();
    check_s(&sst.transcript, &[&ch], S::Negotiated);
    let (sh, _, sst) = get_server_hello(sst, &mut srng, &mut sks).unwrap();
    let sh = raw(&sh);
    check_s(&sst.transcript, &[&ch, &sh], S::SentServerHello);
    let (_, cst) = put_server_hello(&hd(&sh), cst, &mut cks).unwrap();
    check_c(&cst.7, &[&ch, &sh], C::WaitEe);
    let (cfk, sfk) = (cst.5.declassify(), cst.6.declassify());
    let (ee, sc, scv, sst) = get_server_signature(sst, &mut srng).unwrap();
    let (ee, sc, scv) = (raw(&ee), raw(&sc), raw(&scv));
    let upto_cv: [&[u8]; 5] = [&ch, &sh, &ee, &sc, &scv];
    check_s(&sst.6, &upto_cv, S::SentCertificateVerify);
    let cst = put_server_signature(&hd(&ee), &hd(&sc), &hd(&scv), cst).unwrap();
    check_c(&cst.7, &upto_cv, C::WaitFinished);
    let (sfin, _, sst) = get_server_finished(sst, &mut sks).unwrap();
    let sfin = raw(&sfin);
    let upto_sfin: [&[u8]; 6] = [&ch, &sh, &ee, &sc, &scv, &sfin];
    check_s(&sst.5, &upto_sfin, S::WaitFinished);
    let (_, cst) = put_server_finished(&hd(&sfin), cst, &mut cks).unwrap();
    check_c(&cst.6, &upto_sfin, C::RecvdFinished);
    let (cfin, cst) = get_client_finished(cst, &mut cks).unwrap();
    let cfin = raw(&cfin);
    let all: [&[u8]; 7] = [&ch, &sh, &ee, &sc, &scv, &sfin, &cfin];
    check_c(&cst.5, &all, C::Connected);
    let sst = put_client_finished(&hd(&cfin), sst, &mut sks).unwrap();
    check_s(&sst.4, &all, S::Connected);

    // The values bertie exchanged are the spec's at the §4.4.1 points.
    use spec::TranscriptPoint as P;
    let tx = spec::transcript(&all);
    let ctx = |p| sha256(spec::context(&tx, p).unwrap());
    assert_eq!(sfin[4..], hmac(&sfk, &ctx(P::ServerFinished)));
    assert_eq!(cfin[4..], hmac(&cfk, &ctx(P::ClientFinished)));
    let sig = parse_certificate_verify(&ALGS, &hd(&scv)).unwrap();
    let sigval = server_signature_input(Bytes::from_slice(&ctx(P::ServerSignature))).unwrap();
    let pk = public_key(&rfc::ECDSA_P256_SHA256_CERT);
    assert!(verify(&ALGS.signature(), &pk, &sigval, &sig).is_ok());
}

// ---------------------------------------------------------------------------
// Transition matrix harness.

/// A message of each kind: bertie's live message where the flow needs it,
/// else RFC 8448 bytes, else a minimal message of that type.
fn sample(which: usize) -> Vec<u8> {
    use spec::{
        CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_VERIFY, CLIENT_HELLO, ENCRYPTED_EXTENSIONS,
        END_OF_EARLY_DATA, FINISHED, HELLO_RETRY_REQUEST, KEY_UPDATE, MESSAGE_HASH,
        NEW_SESSION_TICKET, SERVER_HELLO,
    };
    let t = rfc_trace();
    match which {
        HELLO_RETRY_REQUEST => hex(spec::tests::RFC8448_HRR),
        k if k == CLIENT_HELLO as usize => t[0].clone(),
        k if k == SERVER_HELLO as usize => t[1].clone(),
        k if k == NEW_SESSION_TICKET as usize => hex(spec::tests::RFC8448_NST),
        k if k == END_OF_EARLY_DATA as usize => [5u8, 0, 0, 0].to_vec(),
        k if k == ENCRYPTED_EXTENSIONS as usize => t[2].clone(),
        k if k == CERTIFICATE as usize => t[3].clone(),
        // certificate_request_context empty; signature_algorithms(08 04).
        k if k == CERTIFICATE_REQUEST as usize => {
            [13u8, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 8, 4].to_vec()
        }
        k if k == CERTIFICATE_VERIFY as usize => t[4].clone(),
        k if k == FINISHED as usize => t[5].clone(),
        k if k == KEY_UPDATE as usize => [24u8, 0, 0, 1, 0].to_vec(),
        k if k == MESSAGE_HASH as usize => [[254u8, 0, 0, 32].as_slice(), &[0u8; 32]].concat(),
        k => [k as u8, 0, 0, 2, 0, 0].to_vec(),
    }
}

fn kind_name(kind: usize) -> String {
    match kind {
        0 => "type 0 (unassigned)".into(),
        1 => "ClientHello".into(),
        2 => "ServerHello".into(),
        256 => "HelloRetryRequest".into(),
        3 => "type 3 (unassigned)".into(),
        4 => "NewSessionTicket".into(),
        5 => "EndOfEarlyData".into(),
        8 => "EncryptedExtensions".into(),
        11 => "Certificate".into(),
        13 => "CertificateRequest".into(),
        15 => "CertificateVerify".into(),
        20 => "Finished".into(),
        24 => "KeyUpdate".into(),
        99 => "type 99 (unassigned)".into(),
        254 => "message_hash".into(),
        255 => "type 255 (unassigned)".into(),
        k => format!("type {k}"),
    }
}

/// Plaintext record of type `ct`.
fn plain(ct: u8, fragment: &[u8]) -> Bytes {
    let n = fragment.len();
    Bytes::from_slice(&[&[ct, 3, 3, (n >> 8) as u8, n as u8], fragment].concat())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Class {
    Agree,
    Stricter,
    Deviation,
}

struct Row {
    state: &'static str,
    case: String,
    rfc: &'static str,
    spec_ok: bool,
    bertie: Result<String, u8>,
    /// When both accept: bertie's state is the one the mapping names for the
    /// spec state.
    mapped: bool,
}

impl Row {
    fn class(&self) -> Class {
        match (self.spec_ok, self.bertie.is_ok()) {
            (true, false) => Class::Stricter,
            (false, true) => Class::Deviation,
            (true, true) if !self.mapped => Class::Deviation,
            _ => Class::Agree,
        }
    }
    fn print(&self) {
        let bertie = match &self.bertie {
            Ok(s) => format!("Ok({s})"),
            Err(e) => format!("Err({e})"),
        };
        std::println!(
            "ROW|{}|{}|{}|{}|{}|{:?}",
            self.state,
            self.case,
            self.rfc,
            if self.spec_ok { "accept" } else { "reject" },
            bertie,
            self.class()
        );
    }
}

/// Prints every row and returns the deviations.
fn report(rows: &[Row]) -> Vec<String> {
    rows.iter().for_each(Row::print);
    rows.iter()
        .filter(|r| r.class() == Class::Deviation)
        .map(|r| format!("{}: {}", r.state, r.case))
        .collect()
}

/// A client in Client0 and the server's side of the same handshake: the
/// ServerHello record, the four flight messages and the server's sender
/// states, all at sequence number 0.
struct ClientRun {
    client: Client,
    ch: Vec<u8>,
    ks: TLSkeyscheduler,
    sh: Vec<u8>,
    flight: [Vec<u8>; 4],
    server_hs: crate::tls13record::DuplexCipherStateH,
    server_app: crate::tls13record::DuplexCipherState1,
}

fn client_run() -> ClientRun {
    let (mut crng, mut srng) = (DetRng(0x1234), DetRng(0x5678));
    let (mut ks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
    let (ch_rec, client) =
        Client::connect(ALGS, &server_name(), None, None, &mut crng, &mut ks).unwrap();
    let ch = ch_rec.declassify()[5..].to_vec();
    let (sh, flight, _, server_hs, server_app, _) =
        server_init(ALGS, &hd(&ch), db(), &mut srng, &mut sks).unwrap();
    let mut rest = flight;
    let mut msgs = Vec::new();
    for _ in 0..4 {
        let (m, r) = rest.next_handshake_message().unwrap();
        msgs.push(raw(&m));
        rest = r;
    }
    ClientRun {
        client,
        ch,
        ks,
        sh: raw(&sh),
        flight: [
            msgs[0].clone(),
            msgs[1].clone(),
            msgs[2].clone(),
            msgs[3].clone(),
        ],
        server_hs,
        server_app,
    }
}

/// The spec client receiving handshake fragments record by record from
/// `state`: the outcome of the last record (state, or None for reject).
fn spec_client_records(mut state: C, records: &[Vec<u8>]) -> Option<C> {
    let mut pending: Vec<u8> = Vec::new();
    for r in records {
        let buf = [pending.as_slice(), r].concat();
        let (next, used) = spec::client_receive(state, &buf)?;
        state = next;
        pending = buf[used..].to_vec();
        if state == C::RecvdFinished {
            // The client sends its Finished in the same step.
            state = spec::client_step(state, spec::FINISHED as usize)?;
        }
    }
    Some(state)
}

fn spec_server_records(mut state: S, records: &[Vec<u8>]) -> Option<S> {
    let mut pending: Vec<u8> = Vec::new();
    for r in records {
        let buf = [pending.as_slice(), r].concat();
        let (next, used) = spec::server_receive(state, &buf)?;
        state = next;
        pending = buf[used..].to_vec();
    }
    Some(state)
}

const KINDS: [usize; 16] = spec::tests::ALL_KINDS;

/// One record delivered to bertie.
#[derive(Clone)]
enum Rec {
    /// Handshake bytes in a record protected under the peer's current keys.
    Hs(Vec<u8>),
    /// A protected record of another content type.
    Protected(ContentType, Vec<u8>),
    /// An unprotected record of the given type.
    Plain(u8, Vec<u8>),
}

fn hs_records(records: &[Vec<u8>]) -> Vec<Rec> {
    records.iter().cloned().map(Rec::Hs).collect()
}

fn describe_client(out: &Option<Bytes>, c: &Client) -> String {
    let v = match c {
        Client::Client0(..) => "Client0",
        Client::ClientH(..) => "ClientH",
        Client::Client1(..) => "Client1",
    };
    format!(
        "{v}{}",
        if out.is_some() {
            ", sends Finished"
        } else {
            ""
        }
    )
}

/// The client after the ServerHello, fed `records` (protected ones under the
/// server's handshake key); the outcome of the last record.
fn client_h(records: &[Rec]) -> Result<String, u8> {
    let mut run = client_run();
    let (_, mut client) = run
        .client
        .read_handshake(&plain(22, &run.sh), &mut run.ks)
        .unwrap();
    let mut st = run.server_hs;
    for (i, r) in records.iter().enumerate() {
        let rec = match r {
            Rec::Hs(m) => {
                let (rec, next) = encrypt_handshake(hd(m), 0, st).unwrap();
                st = next;
                rec
            }
            Rec::Protected(ct, m) => {
                let (rec, next) =
                    encrypt_with_handshake_keys(*ct, Bytes::from_slice(m), st).unwrap();
                st = next;
                rec
            }
            Rec::Plain(ct, m) => plain(*ct, m),
        };
        let (out, c) = client.read_handshake(&rec, &mut run.ks)?;
        if i + 1 == records.len() {
            return Ok(describe_client(&out, &c));
        }
        client = c;
    }
    unreachable!()
}

/// Both accept and bertie is where the mapping puts the spec state: Client1
/// (having sent its Finished) for Connected, ClientH otherwise.
fn client_h_mapped(spec_state: Option<C>, bertie: &Result<String, u8>) -> bool {
    match (spec_state, bertie) {
        (Some(C::Connected), Ok(b)) => b == "Client1, sends Finished",
        (Some(_), Ok(b)) => b == "ClientH",
        _ => true,
    }
}

fn client_h_row(
    state: &'static str,
    case: String,
    rfc: &'static str,
    records: Vec<Vec<u8>>,
) -> Row {
    let spec_state = spec_client_records(C::WaitEe, &records);
    let bertie = client_h(&hs_records(&records));
    Row {
        state,
        case,
        rfc,
        spec_ok: spec_state.is_some(),
        mapped: client_h_mapped(spec_state, &bertie),
        bertie,
    }
}

const H_STATES: [&str; 4] = [
    "client WaitEe (ClientH)",
    "client WaitCertCr (ClientH)",
    "client WaitCv (ClientH)",
    "client WaitFinished (ClientH)",
];
const H_EXPECTED: [usize; 4] = [8, 11, 15, 20];

/// The message of `kind` injected after `i` flight messages.
fn injected(flight: &[Vec<u8>; 4], i: usize, kind: usize) -> Vec<u8> {
    if kind == H_EXPECTED[i] {
        flight[i].clone()
    } else {
        sample(kind)
    }
}

/// Each kind as the next message, in a record of its own, after the flight
/// messages so far (each in its own record).
fn client_h_separate_rows() -> Vec<Row> {
    let flight = client_run().flight;
    let mut rows = Vec::new();
    for i in 0..4 {
        for k in KINDS {
            let mut records = flight[..i].to_vec();
            records.push(injected(&flight, i, k));
            rows.push(client_h_row(
                H_STATES[i],
                format!("{} in its own record", kind_name(k)),
                if k == 24 {
                    "1383–1386, 4229–4232"
                } else {
                    "1383–1386"
                },
                records,
            ));
        }
    }
    let [ee, cert, cv, _fin] = flight.clone();
    rows.push(client_h_row(
        H_STATES[1],
        "missing Certificate: CertificateVerify after EncryptedExtensions, own records".into(),
        "1383–1386",
        [ee.clone(), cv].to_vec(),
    ));
    rows.push(client_h_row(
        H_STATES[1],
        "duplicated EncryptedExtensions, own records".into(),
        "1383–1386",
        [ee.clone(), ee].to_vec(),
    ));
    rows.push(client_h_row(
        H_STATES[2],
        "duplicated Certificate, own records".into(),
        "1383–1386",
        [flight[0].clone(), cert.clone(), cert].to_vec(),
    ));
    rows
}

/// Each kind as the next message in ClientH, in a record without a Finished:
/// spec and bertie agree. P5 run 1 found D1 here (bertie buffered the
/// message until a Finished arrived); closed by #116 (4e55b24), whose
/// `check_server_flight` rejects it on the record that completes it. The
/// exact error codes are checked in `test_client_rejects`.
#[test]
fn deviation_client_buffers_unexpected_handshake_messages() {
    let deviations = report(&client_h_separate_rows());
    assert!(deviations.is_empty(), "{deviations:#?}");
}

/// Coalesced, missing, reordered, split and trailing-data deliveries of the
/// server flight, and non-handshake records, in ClientH. All agree with the
/// spec or are stricter; no deviation.
#[test]
fn client_handshake_records_matrix() {
    let flight = client_run().flight;
    let whole = flight.concat();
    let mut rows = Vec::new();
    // Each kind injected inside one record that also carries the rest of the
    // flight, Finished included.
    for i in 0..4 {
        for k in KINDS {
            if k == H_EXPECTED[i] {
                continue;
            }
            let m = sample(k);
            let one = [flight[..i].concat(), m, flight[i..].concat()].concat();
            rows.push(client_h_row(
                H_STATES[i],
                format!("{} coalesced with the rest of the flight", kind_name(k)),
                "1383–1386",
                [one].to_vec(),
            ));
        }
    }
    let [ee, cert, cv, fin] = flight.clone();
    let add = |case: &str, rfc: &'static str, records: Vec<Vec<u8>>| {
        client_h_row(H_STATES[0], case.into(), rfc, records)
    };
    rows.push(add(
        "whole flight in one record",
        "4335–4336",
        [whole.clone()].to_vec(),
    ));
    rows.push(add(
        "each flight message in its own record",
        "4335–4336",
        flight.to_vec(),
    ));
    let thirds = [whole.len() / 3, 2 * whole.len() / 3];
    rows.push(add(
        "flight split into three records mid-message",
        "4335–4336",
        [
            whole[..thirds[0]].to_vec(),
            whole[thirds[0]..thirds[1]].to_vec(),
            whole[thirds[1]..].to_vec(),
        ]
        .to_vec(),
    ));
    rows.push(add(
        "Finished split across two records",
        "4335–4336",
        [
            [ee.clone(), cert.clone(), cv.clone(), fin[..9].to_vec()].concat(),
            fin[9..].to_vec(),
        ]
        .to_vec(),
    ));
    rows.push(add(
        "trailing bytes after the Finished in its record",
        "4342–4348",
        [[whole.clone(), [4u8, 0].to_vec()].concat()].to_vec(),
    ));
    rows.push(add(
        "NewSessionTicket coalesced after the Finished",
        "4342–4348",
        [[whole.clone(), sample(4)].concat()].to_vec(),
    ));
    rows.push(add(
        "missing CertificateVerify (Finished after Certificate), one record",
        "1383–1386",
        [[ee.clone(), cert.clone(), fin.clone()].concat()].to_vec(),
    ));
    rows.push(add(
        "missing CertificateVerify (Finished after Certificate), own records",
        "1383–1386",
        [ee.clone(), cert.clone(), fin.clone()].to_vec(),
    ));
    rows.push(add(
        "reordered: CertificateVerify before Certificate, one record",
        "1383–1386",
        [[ee.clone(), cv.clone(), cert.clone(), fin.clone()].concat()].to_vec(),
    ));
    rows.push(add(
        "missing EncryptedExtensions, one record",
        "1383–1386",
        [[cert.clone(), cv.clone(), fin.clone()].concat()].to_vec(),
    ));
    rows.push(add(
        "Finished with altered verify_data",
        "3951–3953",
        [[ee.clone(), cert.clone(), cv.clone(), {
            let mut f = fin.clone();
            let n = f.len();
            f[n - 1] ^= 1;
            f
        }]
        .concat()]
        .to_vec(),
    ));
    // The altered Finished is a well-ordered flight: the spec relation
    // accepts it and the Finished check (3951–3953) rejects it.
    rows.last_mut().unwrap().spec_ok = false;
    rows.push(add(
        "CertificateVerify signature altered",
        "3931–3943",
        [[
            ee.clone(),
            cert.clone(),
            {
                let mut c = cv.clone();
                let n = c.len();
                c[n - 1] ^= 1;
                c
            },
            fin.clone(),
        ]
        .concat()]
        .to_vec(),
    ));
    rows.last_mut().unwrap().spec_ok = false;

    // Non-handshake records in ClientH.
    let mut other = |case: &str, rfc: &'static str, spec_ok: bool, records: Vec<Rec>| {
        rows.push(Row {
            state: H_STATES[0],
            case: case.into(),
            rfc,
            spec_ok,
            bertie: client_h(&records),
            mapped: true,
        });
    };
    other(
        "application data under the handshake key",
        "3955–3957, 4902–4904",
        spec::client_accepts_application_data(C::WaitEe),
        [Rec::Protected(
            ContentType::ApplicationData,
            b"early".to_vec(),
        )]
        .to_vec(),
    );
    other(
        "change_cipher_spec 0x01 (compatibility record) — stricter; interop",
        "4296–4300",
        spec::change_cipher_spec_dropped(spec::client_ccs_window(C::WaitEe), &[1]),
        [Rec::Plain(20, [1u8].to_vec())].to_vec(),
    );
    other(
        "change_cipher_spec 0x02",
        "4304–4306",
        spec::change_cipher_spec_dropped(spec::client_ccs_window(C::WaitEe), &[2]),
        [Rec::Plain(20, [2u8].to_vec())].to_vec(),
    );
    other(
        "plaintext handshake record (second ServerHello in the clear)",
        "4320–4322",
        false,
        [Rec::Plain(22, sample(2))].to_vec(),
    );
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
    // Documents current behaviour: the compatibility CCS record is rejected.
    let ccs = rows
        .iter()
        .find(|r| r.case.starts_with("change_cipher_spec 0x01"))
        .unwrap();
    assert_eq!(ccs.class(), Class::Stricter);

    // The application-data API before the handshake completes.
    let mut run = client_run();
    let (_, client) = run
        .client
        .read_handshake(&plain(22, &run.sh), &mut run.ks)
        .unwrap();
    assert!(matches!(
        client.read(&plain(23, b"x")),
        Err(INCORRECT_STATE)
    ));
}

/// The client before the ServerHello: each kind in a plaintext record, and
/// coalesced, split, application data and change_cipher_spec records.
#[test]
fn client_wait_sh_matrix() {
    let live_sh = client_run().sh;
    let mut rows = Vec::new();
    let mut add = |case: String, rfc: &'static str, spec_ok: bool, records: Vec<Bytes>| {
        let mut run = client_run();
        let mut client = run.client;
        let mut bertie = Err(0);
        for (i, r) in records.iter().enumerate() {
            match client.read_handshake(r, &mut run.ks) {
                Err(e) => {
                    bertie = Err(e);
                    break;
                }
                Ok((out, c)) => {
                    if i + 1 == records.len() {
                        bertie = Ok(describe_client(&out, &c));
                    }
                    client = c;
                }
            }
        }
        let mapped = !matches!(&bertie, Ok(b) if b != "ClientH" && b != "Client0");
        rows.push(Row {
            state: "client WaitSh (Client0)",
            case,
            rfc,
            spec_ok,
            bertie,
            mapped,
        });
    };
    for k in KINDS {
        let m = if k == 2 { live_sh.clone() } else { sample(k) };
        let spec_ok = spec::client_receive(C::WaitSh, &m).is_some();
        add(
            format!("{} in a plaintext record", kind_name(k)),
            if k == spec::HELLO_RETRY_REQUEST {
                "1383–1386; HRR dropped (6683)"
            } else {
                "1383–1386"
            },
            spec_ok,
            [plain(22, &m)].to_vec(),
        );
    }
    let ee = client_run().flight[0].clone();
    let sh_ee = [live_sh.clone(), ee].concat();
    add(
        "ServerHello and EncryptedExtensions in one plaintext record".into(),
        "4342–4348",
        spec::client_receive(C::WaitSh, &sh_ee).is_some(),
        [plain(22, &sh_ee)].to_vec(),
    );
    let tail = [live_sh.clone(), [8u8, 0].to_vec()].concat();
    add(
        "ServerHello followed by part of a message in its record".into(),
        "4342–4348",
        spec::client_receive(C::WaitSh, &tail).is_some(),
        [plain(22, &tail)].to_vec(),
    );
    add(
        "ServerHello split across two records — stricter; interop".into(),
        "4335–4336",
        spec_client_records(C::WaitSh, &[live_sh[..20].to_vec(), live_sh[20..].to_vec()]).is_some(),
        [plain(22, &live_sh[..20]), plain(22, &live_sh[20..])].to_vec(),
    );
    add(
        "change_cipher_spec 0x01 before the ServerHello — stricter; interop".into(),
        "4296–4300",
        spec::change_cipher_spec_dropped(spec::client_ccs_window(C::WaitSh), &[1]),
        [plain(20, &[1])].to_vec(),
    );
    add(
        "application data before the ServerHello".into(),
        "3955–3957, 4902–4904",
        spec::client_accepts_application_data(C::WaitSh),
        [plain(23, b"early")].to_vec(),
    );
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

// ---------------------------------------------------------------------------
// Client after the handshake.

/// The client in Client1, then one record from `make` (given the server's
/// application sender state); the outcome of Client::read.
fn client_connected(
    make: impl FnOnce(crate::tls13record::DuplexCipherState1) -> Bytes,
) -> Result<String, u8> {
    let mut run = client_run();
    let (_, client) = run
        .client
        .read_handshake(&plain(22, &run.sh), &mut run.ks)
        .unwrap();
    let (rec, _) = encrypt_handshake(hd(&run.flight.concat()), 0, run.server_hs).unwrap();
    let (out, client) = client.read_handshake(&rec, &mut run.ks).unwrap();
    assert!(out.is_some() && matches!(client, Client::Client1(..)));
    let (data, _) = client.read(&make(run.server_app))?;
    Ok(match data {
        Some(d) => format!(
            "Client1, application data {}",
            hex_str(&d.into_raw().declassify())
        ),
        None => "Client1, record ignored".into(),
    })
}

fn post_handshake_row(case: String, rfc: &'static str, m: Vec<u8>) -> Row {
    let spec_ok = spec::client_receive(C::Connected, &m).is_some();
    let bertie = client_connected(|st| {
        encrypt_with_application_keys(ContentType::Handshake, Bytes::from_slice(&m), st)
            .unwrap()
            .0
    });
    Row {
        state: "client Connected (Client1)",
        case,
        rfc,
        spec_ok,
        bertie,
        mapped: true,
    }
}

/// Every kind after the handshake: spec and bertie agree (only a complete
/// NewSessionTicket is accepted). P5 run 1 found D2 here (Client::read
/// ignored all handshake content); closed by #116 (4e55b24,
/// `check_new_session_tickets`). The NewSessionTicket fragment is stricter
/// (Client1 has no buffer; logged in #116).
#[test]
fn deviation_client_ignores_post_handshake_messages() {
    let mut rows = Vec::new();
    for k in KINDS {
        if k == spec::KEY_UPDATE as usize {
            continue;
        }
        let rfc = match k {
            1 => "1383–1386, 1530–1532",
            4 => "4053–4057 (allowed)",
            13 => "4211–4214",
            _ => "1383–1386",
        };
        rows.push(post_handshake_row(
            format!("{} after the handshake", kind_name(k)),
            rfc,
            sample(k),
        ));
    }
    rows.push(post_handshake_row(
        "NewSessionTicket then a ServerHello in one record".into(),
        "1383–1386",
        [sample(4), sample(2)].concat(),
    ));
    rows.push(post_handshake_row(
        "first half of a NewSessionTicket (fragment) — stricter; interop".into(),
        "4335–4336 (allowed)",
        sample(4)[..10].to_vec(),
    ));
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

/// KeyUpdate after the handshake: spec and bertie agree (both reject). P5
/// run 1 found D3 here (bertie ignored it without updating its keys); closed
/// by #116 (4e55b24). The configuration excludes KeyUpdate, so the relation
/// rejects it; the RFC edge would require the key change (4233–4234) and,
/// for update_requested, a KeyUpdate in reply (4250–4253); a request_update
/// other than 0 or 1 is an illegal_parameter (4246–4248).
#[test]
fn deviation_client_ignores_key_update() {
    let rows = [
        post_handshake_row(
            "KeyUpdate update_not_requested".into(),
            "4225–4234",
            [24u8, 0, 0, 1, 0].to_vec(),
        ),
        post_handshake_row(
            "KeyUpdate update_requested".into(),
            "4225–4234, 4250–4253",
            [24u8, 0, 0, 1, 1].to_vec(),
        ),
        post_handshake_row(
            "KeyUpdate request_update = 7".into(),
            "4246–4248",
            [24u8, 0, 0, 1, 7].to_vec(),
        ),
    ];
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

/// Non-handshake records after the handshake: application data is read, a
/// change_cipher_spec record is rejected. Both agree with the spec.
#[test]
fn client_connected_records() {
    let rows = [
        Row {
            state: "client Connected (Client1)",
            case: "application data".into(),
            rfc: "3955–3957",
            spec_ok: spec::client_accepts_application_data(C::Connected),
            bertie: client_connected(|st| {
                encrypt_with_application_keys(
                    ContentType::ApplicationData,
                    Bytes::from_slice(b"hi"),
                    st,
                )
                .unwrap()
                .0
            }),
            mapped: true,
        },
        Row {
            state: "client Connected (Client1)",
            case: "change_cipher_spec 0x01 after the server Finished".into(),
            rfc: "4307–4310, 4320–4322",
            spec_ok: spec::change_cipher_spec_dropped(spec::client_ccs_window(C::Connected), &[1]),
            bertie: client_connected(|_| plain(20, &[1])),
            mapped: true,
        },
    ];
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
    assert!(rows[0].bertie.as_ref().unwrap().ends_with("6869"));
}

// ---------------------------------------------------------------------------
// ServerHello rules that need the ClientHello (left to P5 by P3a).

/// The live ServerHello with `ext` appended to its extensions.
fn with_extension(sh: &[u8], ext: &[u8]) -> Vec<u8> {
    let mut m = [sh, ext].concat();
    let body = p3::uint24(&m[1..]) + ext.len();
    m[1..4].copy_from_slice(&[(body >> 16) as u8, (body >> 8) as u8, body as u8]);
    let at = 4 + 2 + 32 + 1 + m[38] as usize + 2 + 1;
    let list = p3::uint16(&m[at..]) + ext.len();
    m[at..at + 2].copy_from_slice(&[(list >> 8) as u8, list as u8]);
    m
}

fn hello_pair_row(case: String, rfc: &'static str, sh: Vec<u8>) -> Row {
    let mut run = client_run();
    let ch = p3::read(&run.ch).unwrap();
    let spec_ok = match p3::read(&sh) {
        Some(h) => !p3::receiver_must_reject(&h) && !spec::server_hello_must_reject_given(&ch, &h),
        None => false,
    };
    let bertie = run
        .client
        .read_handshake(&plain(22, &sh), &mut run.ks)
        .map(|(o, c)| describe_client(&o, &c));
    Row {
        state: "client WaitSh (Client0)",
        case,
        rfc,
        spec_ok,
        bertie,
        mapped: true,
    }
}

/// The unaltered live ServerHello passes both rule sets.
#[test]
fn server_hello_given_client_hello_controls() {
    let run = client_run();
    let row = hello_pair_row(
        "live ServerHello".into(),
        "1720–1726, 1988–1992",
        run.sh.clone(),
    );
    row.print();
    assert!(row.spec_ok && row.bertie.is_ok());
    // bertie sends a 32-byte zero legacy_session_id; the server echoes it.
    assert_eq!(run.ch[38], 32);
    assert_eq!(run.sh[38], 32);
}

/// A ServerHello whose legacy_session_id_echo differs from the
/// legacy_session_id bertie sent: spec and bertie agree (both reject). P5 run
/// 1 found D4 here; closed by #116 (4e55b24, `check_session_id_echo`).
#[test]
fn deviation_client_accepts_wrong_session_id_echo() {
    let mut sh = client_run().sh;
    sh[39] ^= 1;
    let rows = [hello_pair_row(
        "legacy_session_id_echo differs in one byte".into(),
        "1720–1726",
        sh,
    )];
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

/// A ServerHello carrying an extension the ClientHello did not offer: spec
/// and bertie agree (both reject). P5 run 1 found D5 here; closed by #116
/// (4e55b24, `check_server_hello_extensions_offered`).
#[test]
fn deviation_client_accepts_unsolicited_server_hello_extension() {
    let sh = client_run().sh;
    let rows = [
        hello_pair_row(
            "unknown extension 0xfe0d (empty) not offered".into(),
            "1988–1992",
            with_extension(&sh, &[0xfe, 0x0d, 0, 0]),
        ),
        hello_pair_row(
            "pre_shared_key (41) not offered".into(),
            "1988–1992",
            with_extension(&sh, &[0, 41, 0, 2, 0, 0]),
        ),
    ];
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

// ---------------------------------------------------------------------------
// Server.

fn describe_server(s: &Server) -> String {
    match s {
        Server::ServerH(..) => "ServerH".into(),
        Server::Server1(..) => "Server1".into(),
    }
}

fn live_client_hello_record() -> Bytes {
    let (mut crng, mut ks) = (DetRng(0x1234), TLSkeyscheduler::new());
    Client::connect(ALGS, &server_name(), None, None, &mut crng, &mut ks)
        .unwrap()
        .0
}

fn accept(records: &[Bytes]) -> Result<String, u8> {
    // Server::accept takes exactly one record; a second one cannot be given.
    let (mut srng, mut ks) = (DetRng(0x5678), TLSkeyscheduler::new());
    let (_, _, s) = Server::accept(ALGS, db(), &records[0], &mut srng, &mut ks)?;
    if records.len() > 1 {
        return Err(0);
    }
    Ok(describe_server(&s))
}

/// The server before the ClientHello.
#[test]
fn server_start_matrix() {
    let live = live_client_hello_record().declassify()[5..].to_vec();
    let mut rows = Vec::new();
    let mut add = |case: String, rfc: &'static str, spec_ok: bool, records: Vec<Bytes>| {
        let bertie = accept(&records);
        // Server::accept runs the whole flight; ServerH is WaitFinished.
        let mapped = !matches!(&bertie, Ok(b) if b != "ServerH");
        rows.push(Row {
            state: "server Start (accept)",
            case,
            rfc,
            spec_ok,
            bertie,
            mapped,
        });
    };
    for k in KINDS {
        let m = if k == 1 { live.clone() } else { sample(k) };
        add(
            format!("{} in a plaintext record", kind_name(k)),
            "1383–1386",
            spec::server_receive(S::Start, &m).is_some(),
            [plain(22, &m)].to_vec(),
        );
    }
    let ch_more = [live.clone(), sample(20)].concat();
    add(
        "ClientHello and a Finished in one record".into(),
        "4342–4348",
        spec::server_receive(S::Start, &ch_more).is_some(),
        [plain(22, &ch_more)].to_vec(),
    );
    add(
        "ClientHello split across two records — stricter; interop".into(),
        "4335–4336",
        spec_server_records(S::Start, &[live[..30].to_vec(), live[30..].to_vec()]).is_some(),
        [plain(22, &live[..30]), plain(22, &live[30..])].to_vec(),
    );
    add(
        "change_cipher_spec 0x01 before the ClientHello".into(),
        "4307–4310",
        spec::change_cipher_spec_dropped(spec::server_ccs_window(S::Start), &[1]),
        [plain(20, &[1])].to_vec(),
    );
    add(
        "application data before the ClientHello".into(),
        "4902–4904",
        spec::server_accepts_application_data(S::Start),
        [plain(23, b"early")].to_vec(),
    );
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}

/// A server in ServerH, the client's handshake sender state (sequence 0) of
/// the same handshake, and the client Finished it would send.
struct ServerRun {
    server: Server,
    ks: TLSkeyscheduler,
    client_hs: crate::tls13record::DuplexCipherStateH,
    cfin: Vec<u8>,
}

fn server_run() -> ServerRun {
    let start = || {
        let (mut crng, mut srng) = (DetRng(0x1234), DetRng(0x5678));
        let (mut cks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
        let (ch_rec, client) =
            Client::connect(ALGS, &server_name(), None, None, &mut crng, &mut cks).unwrap();
        let (sh_rec, sf_rec, server) =
            Server::accept(ALGS, db(), &ch_rec, &mut srng, &mut sks).unwrap();
        let (_, client) = client.read_handshake(&sh_rec, &mut cks).unwrap();
        (client, cks, server, sks, sf_rec)
    };
    // First run: the client Finished, read back with the server's key.
    let (client, mut cks, server, _, sf_rec) = start();
    let (cf_rec, _) = client.read_handshake(&sf_rec, &mut cks).unwrap();
    let Server::ServerH(_, _, server_hs, _) = server else {
        unreachable!()
    };
    let (cfin, _) = decrypt_handshake(&cf_rec.unwrap(), server_hs).unwrap();
    // Second, identical run: stop before the client's flight.
    let (client, _, server, ks, _) = start();
    let Client::ClientH(_, _, client_hs, _) = client else {
        unreachable!()
    };
    ServerRun {
        server,
        ks,
        client_hs,
        cfin: raw(&cfin),
    }
}

fn server_h(records: &[Rec]) -> Result<String, u8> {
    let run = server_run();
    let (mut server, mut st, mut sks) = (run.server, run.client_hs, run.ks);
    for (i, r) in records.iter().enumerate() {
        let rec = match r {
            Rec::Hs(m) => {
                let (rec, next) = encrypt_handshake(hd(m), 0, st).unwrap();
                st = next;
                rec
            }
            Rec::Protected(ct, m) => {
                let (rec, next) =
                    encrypt_with_handshake_keys(*ct, Bytes::from_slice(m), st).unwrap();
                st = next;
                rec
            }
            Rec::Plain(ct, m) => plain(*ct, m),
        };
        let s = server.read_handshake(&rec, &mut sks)?;
        if i + 1 == records.len() {
            return Ok(describe_server(&s));
        }
        server = s;
    }
    unreachable!()
}

/// The server after its flight (WaitFinished): each kind as the client's
/// next message, and split, coalesced and non-handshake records.
#[test]
fn server_wait_finished_matrix() {
    let cfin = server_run().cfin;
    let mut rows = Vec::new();
    let mut add = |case: String, rfc: &'static str, spec_ok: bool, records: Vec<Rec>| {
        let bertie = server_h(&records);
        let mapped = !matches!(&bertie, Ok(b) if b != "Server1" && b != "ServerH");
        rows.push(Row {
            state: "server WaitFinished (ServerH)",
            case,
            rfc,
            spec_ok,
            bertie,
            mapped,
        });
    };
    for k in KINDS {
        let m = if k == 20 { cfin.clone() } else { sample(k) };
        let rfc = match k {
            1 => "1383–1386, 1530–1532",
            11 | 15 => "1383–1386 (no CertificateRequest sent, 6755)",
            _ => "1383–1386",
        };
        add(
            format!("{} in its own record", kind_name(k)),
            rfc,
            spec::server_receive(S::WaitFinished, &m).is_some(),
            [Rec::Hs(m)].to_vec(),
        );
    }
    let mut bad = cfin.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    add(
        "client Finished with altered verify_data".into(),
        "3951–3953",
        false,
        [Rec::Hs(bad)].to_vec(),
    );
    add(
        "client Finished split across two records — stricter; interop".into(),
        "4335–4336",
        spec_server_records(S::WaitFinished, &[cfin[..9].to_vec(), cfin[9..].to_vec()]).is_some(),
        [Rec::Hs(cfin[..9].to_vec()), Rec::Hs(cfin[9..].to_vec())].to_vec(),
    );
    let fin_more = [cfin.clone(), sample(24)].concat();
    add(
        "client Finished and a KeyUpdate in one record".into(),
        "4342–4348",
        spec::server_receive(S::WaitFinished, &fin_more).is_some(),
        [Rec::Hs(fin_more)].to_vec(),
    );
    let empty_cert = [[11u8, 0, 0, 4, 0, 0, 0, 0].as_slice(), &cfin].concat();
    add(
        "empty client Certificate then Finished (no CertificateRequest sent)".into(),
        "1383–1386",
        spec::server_receive(S::WaitFinished, &empty_cert).is_some(),
        [Rec::Hs(empty_cert)].to_vec(),
    );
    add(
        "application data under the handshake key".into(),
        "3955–3957, 4902–4904",
        spec::server_accepts_application_data(S::WaitFinished),
        [Rec::Protected(
            ContentType::ApplicationData,
            b"early".to_vec(),
        )]
        .to_vec(),
    );
    add(
        "change_cipher_spec 0x01 (compatibility record) — stricter; interop".into(),
        "4296–4300",
        spec::change_cipher_spec_dropped(spec::server_ccs_window(S::WaitFinished), &[1]),
        [Rec::Plain(20, [1u8].to_vec())].to_vec(),
    );
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
    let live = rows
        .iter()
        .find(|r| r.case == "Finished in its own record")
        .unwrap();
    assert_eq!(live.bertie.as_deref(), Ok("Server1"));

    // The application-data API before the client Finished.
    let run = server_run();
    assert!(matches!(
        run.server.read(&plain(23, b"x")),
        Err(INCORRECT_STATE)
    ));
}

/// The server after the handshake: no handshake message is allowed (bertie
/// sent no CertificateRequest; KeyUpdate is outside the configuration).
#[test]
fn server_connected_matrix() {
    let mut rows = Vec::new();
    let mut add = |case: String, rfc: &'static str, spec_ok: bool, ct: ContentType, m: Vec<u8>| {
        let (mut crng, mut srng) = (DetRng(0x1234), DetRng(0x5678));
        let (mut cks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
        let (ch_rec, client) =
            Client::connect(ALGS, &server_name(), None, None, &mut crng, &mut cks).unwrap();
        let (sh_rec, sf_rec, server) =
            Server::accept(ALGS, db(), &ch_rec, &mut srng, &mut sks).unwrap();
        let (_, client) = client.read_handshake(&sh_rec, &mut cks).unwrap();
        let (cf_rec, client) = client.read_handshake(&sf_rec, &mut cks).unwrap();
        let server = server.read_handshake(&cf_rec.unwrap(), &mut sks).unwrap();
        let Client::Client1(_, c1) = client else {
            unreachable!()
        };
        let (rec, _) = encrypt_with_application_keys(ct, Bytes::from_slice(&m), c1).unwrap();
        let bertie = server.read(&rec).map(|(d, s)| {
            format!(
                "{}, {}",
                describe_server(&s),
                if d.is_some() {
                    "application data"
                } else {
                    "ignored"
                }
            )
        });
        rows.push(Row {
            state: "server Connected (Server1)",
            case,
            rfc,
            spec_ok,
            bertie,
            mapped: true,
        });
    };
    for k in KINDS {
        let m = sample(k);
        let rfc = match k {
            24 => "4225–4232 (KeyUpdate outside the configuration; stricter than the RFC edge)",
            1 => "1530–1532",
            _ => "1383–1386",
        };
        add(
            format!("{} after the handshake", kind_name(k)),
            rfc,
            spec::server_receive(S::Connected, &m).is_some(),
            ContentType::Handshake,
            m,
        );
    }
    add(
        "application data".into(),
        "3955–3957",
        spec::server_accepts_application_data(S::Connected),
        ContentType::ApplicationData,
        b"hi".to_vec(),
    );
    let deviations = report(&rows);
    assert!(deviations.is_empty(), "{deviations:#?}");
}
