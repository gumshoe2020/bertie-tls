//! RFC 8446 client rejects: the five client receive-side deviations (D1–D5)
//! of the P5 handshake audit (`test_rfc8446_handshake_audit.rs` on the P5
//! branch), with its inputs and case names.
//!
//! Each deviation test runs every row of the matching P5 audit test that the
//! audit's spec rejects, and asserts that bertie returns the expected `Err`
//! without panicking. A failure names the rows bertie still accepts. The rows
//! the spec accepts are the positive controls below, except one: a
//! NewSessionTicket split across two records after the handshake, which
//! bertie now rejects (stricter than the RFC; `Client1` has no buffer).
//!
//! A child module of tls13handshake, so that it reaches `server_init`.

use super::*;
use crate::std::{format, panic, string::String, vec::Vec};
use crate::test_tls13traces_internal as rfc;
use crate::tls13api::{Client, Server};
use crate::tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;
use crate::tls13record::{encrypt_handshake, encrypt_with_application_keys};
use rand::{CryptoRng, RngCore};

const ALGS: Algorithms = SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

fn hd(m: &[u8]) -> HandshakeData {
    HandshakeData(Bytes::from_slice(m))
}

fn raw(h: &HandshakeData) -> Vec<u8> {
    h.0.declassify()
}

fn uint16(b: &[u8]) -> usize {
    256 * b[0] as usize + b[1] as usize
}

fn uint24(b: &[u8]) -> usize {
    65536 * b[0] as usize + 256 * b[1] as usize + b[2] as usize
}

/// A deterministic generator (xorshift64), so that a handshake can be
/// replayed (the P5 audit's).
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

// ---------------------------------------------------------------------------
// The P5 audit's injected messages.

/// RFC 8448 §3, the NewSessionTicket (line 742).
const RFC8448_NST: &str = "04 00 00 c9 00 00 00 1e fa d6 aa
     c5 02 00 00 00 b2 2c 03 5d 82 93 59 ee 5f f7 af 4e c9 00 00 00
     00 26 2a 64 94 dc 48 6d 2c 8a 34 cb 33 fa 90 bf 1b 00 70 ad 3c
     49 88 83 c9 36 7c 09 a2 be 78 5a bc 55 cd 22 60 97 a3 a9 82 11
     72 83 f8 2a 03 a1 43 ef d3 ff 5d d3 6d 64 e8 61 be 7f d6 1d 28
     27 db 27 9c ce 14 50 77 d4 54 a3 66 4d 4e 6d a4 d2 9e e0 37 25
     a6 a4 da fc d0 fc 67 d2 ae a7 05 29 51 3e 3d a2 67 7f a5 90 6c
     5b 3f 7d 8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 97 b5 ae a6
     17 64 6f ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f 7d e6 50
     5e 5b fb c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 00 08 00 2a 00
     04 00 00 04 00";

/// RFC 8448 §5, the HelloRetryRequest (line 1656).
const RFC8448_HRR: &str = "02 00 00 ac 03 03 cf 21 ad 74 e5 9a 61
     11 be 1d 8c 02 1e 65 b8 91 c2 a2 11 16 7a bb 8c 5e 07 9e 09 e2
     c8 a8 33 9c 00 13 01 00 00 84 00 33 00 02 00 17 00 2c 00 74 00
     72 71 dc d0 4b b8 8b c3 18 91 19 39 8a 00 00 00 00 ee fa fc 76
     c1 46 b8 23 b0 96 f8 aa ca d3 65 dd 00 30 95 3f 4e df 62 56 36
     e5 f2 1b b2 e2 3f cc 65 4b 1b 5b 40 31 8d 10 d1 37 ab cb b8 75
     74 e3 6e 8a 1f 02 5f 7d fa 5d 6e 50 78 1b 5e da 4a a1 5b 0c 8b
     e7 78 25 7d 16 aa 30 30 e9 e7 84 1d d9 e4 c0 34 22 67 e8 ca 0c
     af 57 1f b2 b7 cf f0 f9 34 b0 00 2b 00 02 03 04";

/// The kind of a HelloRetryRequest: a server_hello with the special Random,
/// numbered past the HandshakeType bytes (the P5 spec's numbering).
const HELLO_RETRY_REQUEST: usize = 256;
const NEW_SESSION_TICKET: usize = 4;
const KEY_UPDATE: usize = 24;

/// Every message kind the P5 audit injects (its `ALL_KINDS`).
const KINDS: [usize; 16] = [
    0,
    1,
    2,
    HELLO_RETRY_REQUEST,
    3,
    NEW_SESSION_TICKET,
    5,
    8,
    11,
    13,
    15,
    20,
    KEY_UPDATE,
    99,
    254,
    255,
];

/// A message of each kind: RFC 8448 bytes where it has one, else a minimal
/// message of that type (the P5 audit's `sample`).
fn sample(kind: usize) -> Vec<u8> {
    match kind {
        HELLO_RETRY_REQUEST => hex(RFC8448_HRR),
        1 => hex(rfc::client_hello),
        2 => hex(rfc::server_hello),
        NEW_SESSION_TICKET => hex(RFC8448_NST),
        5 => [5u8, 0, 0, 0].to_vec(),
        8 => hex(rfc::encrypted_extensions),
        11 => hex(rfc::server_certificate),
        // certificate_request_context empty; signature_algorithms(08 04).
        13 => [13u8, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 8, 4].to_vec(),
        15 => hex(rfc::server_certificate_verify),
        20 => hex(rfc::server_finished),
        KEY_UPDATE => [24u8, 0, 0, 1, 0].to_vec(),
        254 => [[254u8, 0, 0, 32].as_slice(), &[0u8; 32]].concat(),
        k => [k as u8, 0, 0, 2, 0, 0].to_vec(),
    }
}

fn kind_name(kind: usize) -> String {
    match kind {
        0 => "type 0 (unassigned)".into(),
        1 => "ClientHello".into(),
        2 => "ServerHello".into(),
        HELLO_RETRY_REQUEST => "HelloRetryRequest".into(),
        3 => "type 3 (unassigned)".into(),
        NEW_SESSION_TICKET => "NewSessionTicket".into(),
        5 => "EndOfEarlyData".into(),
        8 => "EncryptedExtensions".into(),
        11 => "Certificate".into(),
        13 => "CertificateRequest".into(),
        15 => "CertificateVerify".into(),
        20 => "Finished".into(),
        KEY_UPDATE => "KeyUpdate".into(),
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

// ---------------------------------------------------------------------------
// Rows: one input, the error bertie must return, and what it did.

struct Row {
    state: &'static str,
    case: String,
    rfc: &'static str,
    expected: TLSError,
    /// `Ok(description)`, `Err(code)`, or `None` for a panic.
    bertie: Option<Result<String, TLSError>>,
}

/// Runs `f`, turning a panic into `None`.
fn outcome(f: impl FnOnce() -> Result<String, TLSError>) -> Option<Result<String, TLSError>> {
    panic::catch_unwind(panic::AssertUnwindSafe(f)).ok()
}

/// Prints every row and fails, naming the rows bertie still accepts, the
/// rows where it panicked and the rows with another error.
fn assert_rejected(rows: &[Row]) {
    let mut accepted = Vec::new();
    let mut panicked = Vec::new();
    let mut other = Vec::new();
    for r in rows {
        let name = format!("{}: {} ({})", r.state, r.case, r.rfc);
        match &r.bertie {
            Some(Ok(s)) => accepted.push(format!("{name} -> Ok({s})")),
            None => panicked.push(name),
            Some(Err(e)) if *e != r.expected => {
                other.push(format!("{name} -> Err({e}), expected Err({})", r.expected))
            }
            Some(Err(_)) => (),
        }
        std::println!("ROW|{}|{}|{}|{:?}", r.state, r.case, r.rfc, r.bertie);
    }
    assert!(
        accepted.is_empty() && panicked.is_empty() && other.is_empty(),
        "{} of {} rows still accepted: {accepted:#?}\npanicked: {panicked:#?}\nother error: {other:#?}",
        accepted.len(),
        rows.len()
    );
}

// ---------------------------------------------------------------------------
// bertie's client against bertie's server (deterministic randomness).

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

/// A client in Client0 and the server's side of the same handshake: the
/// ServerHello, the four flight messages and the server's sender states,
/// all at sequence number 0 (the P5 audit's `client_run`).
struct ClientRun {
    client: Client,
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

/// The client after the live ServerHello, fed `records` of handshake bytes
/// under the server's handshake key; the outcome of the last record.
fn client_h(records: &[Vec<u8>]) -> Result<String, TLSError> {
    let mut run = client_run();
    let (_, mut client) = run
        .client
        .read_handshake(&plain(22, &run.sh), &mut run.ks)
        .unwrap();
    let mut st = run.server_hs;
    for (i, m) in records.iter().enumerate() {
        let (rec, next) = encrypt_handshake(hd(m), 0, st).unwrap();
        st = next;
        let (out, c) = client.read_handshake(&rec, &mut run.ks)?;
        if i + 1 == records.len() {
            return Ok(describe_client(&out, &c));
        }
        client = c;
    }
    unreachable!()
}

/// The client in Client1, then one record from `make` (given the server's
/// application sender state); the outcome of Client::read.
fn client_connected(
    make: impl FnOnce(crate::tls13record::DuplexCipherState1) -> Bytes,
) -> Result<String, TLSError> {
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
            "Client1, application data {:02x?}",
            d.into_raw().declassify()
        ),
        None => "Client1, record ignored".into(),
    })
}

/// A handshake record carrying `m` under the server's application key.
fn post_handshake(m: &[u8]) -> Result<String, TLSError> {
    client_connected(|st| {
        encrypt_with_application_keys(ContentType::Handshake, Bytes::from_slice(m), st)
            .unwrap()
            .0
    })
}

/// The client in Client0 given the ServerHello `sh` in a plaintext record.
fn client_wait_sh(sh: &[u8]) -> Result<String, TLSError> {
    let mut run = client_run();
    run.client
        .read_handshake(&plain(22, sh), &mut run.ks)
        .map(|(o, c)| describe_client(&o, &c))
}

/// Offset of the extension list length in a ServerHello message: header,
/// legacy_version, random, legacy_session_id_echo, cipher_suite,
/// legacy_compression_method.
fn extensions_at(sh: &[u8]) -> usize {
    4 + 2 + 32 + 1 + sh[38] as usize + 2 + 1
}

/// The ServerHello `sh` with its extension list replaced by `exts`.
fn with_extensions(sh: &[u8], exts: &[u8]) -> Vec<u8> {
    let at = extensions_at(sh);
    let n = exts.len();
    let mut m = [&sh[..at], &[(n >> 8) as u8, n as u8], exts].concat();
    let body = m.len() - 4;
    m[1..4].copy_from_slice(&[(body >> 16) as u8, (body >> 8) as u8, body as u8]);
    m
}

/// The extensions of the ServerHello `sh`, each with its header.
fn extensions(sh: &[u8]) -> Vec<Vec<u8>> {
    let at = extensions_at(sh);
    let end = at + 2 + uint16(&sh[at..]);
    assert_eq!(end, sh.len());
    let mut out = Vec::new();
    let mut i = at + 2;
    while i < end {
        let n = 4 + uint16(&sh[i + 2..]);
        out.push(sh[i..i + n].to_vec());
        i += n;
    }
    out
}

/// The live ServerHello with `ext` appended to its extensions (the P5
/// audit's `with_extension`).
fn with_extension(sh: &[u8], ext: &[u8]) -> Vec<u8> {
    with_extensions(sh, &[extensions(sh).concat(), ext.to_vec()].concat())
}

// ---------------------------------------------------------------------------
// D1: unexpected handshake messages while the client waits for the flight.

const H_STATES: [&str; 4] = [
    "client WaitEe (ClientH)",
    "client WaitCertCr (ClientH)",
    "client WaitCv (ClientH)",
    "client WaitFinished (ClientH)",
];
const H_EXPECTED: [usize; 4] = [8, 11, 15, 20];

fn client_h_row(state: &'static str, case: String, rfc: &'static str, records: &[Vec<u8>]) -> Row {
    Row {
        state,
        case,
        rfc,
        expected: PARSE_FAILED,
        bertie: outcome(|| client_h(records)),
    }
}

/// D1 (RFC 8446:1383–1386): every kind except the expected one as the next
/// message, in a record of its own after the flight messages so far (each in
/// its own record), then a missing Certificate and duplicated
/// EncryptedExtensions and Certificate. bertie used to buffer them until a
/// Finished arrived; it now rejects the record that completes the message.
/// 63 rows: the audit's 60 deviation rows and the 3 rows with an early
/// Finished, which bertie already rejected.
#[test]
fn deviation_client_buffers_unexpected_handshake_messages() {
    let flight = client_run().flight;
    let mut rows = Vec::new();
    for i in 0..4 {
        for k in KINDS {
            if k == H_EXPECTED[i] {
                continue;
            }
            let mut records = flight[..i].to_vec();
            records.push(sample(k));
            rows.push(client_h_row(
                H_STATES[i],
                format!("{} in its own record", kind_name(k)),
                if k == KEY_UPDATE {
                    "1383–1386, 4229–4232"
                } else {
                    "1383–1386"
                },
                &records,
            ));
        }
    }
    let [ee, cert, cv, _fin] = flight.clone();
    rows.push(client_h_row(
        H_STATES[1],
        "missing Certificate: CertificateVerify after EncryptedExtensions, own records".into(),
        "1383–1386",
        &[ee.clone(), cv],
    ));
    rows.push(client_h_row(
        H_STATES[1],
        "duplicated EncryptedExtensions, own records".into(),
        "1383–1386",
        &[ee.clone(), ee.clone()],
    ));
    rows.push(client_h_row(
        H_STATES[2],
        "duplicated Certificate, own records".into(),
        "1383–1386",
        &[ee, cert.clone(), cert],
    ));
    assert_eq!(rows.len(), 63);
    assert_rejected(&rows);
}

// ---------------------------------------------------------------------------
// D2, D3: handshake messages after the handshake.

fn connected_row(case: String, rfc: &'static str, m: &[u8]) -> Row {
    Row {
        state: "client Connected (Client1)",
        case,
        rfc,
        expected: PARSE_FAILED,
        bertie: outcome(|| post_handshake(m)),
    }
}

/// D2 (RFC 8446:1383–1386, 4211–4214, 1530–1532): every kind except
/// NewSessionTicket and KeyUpdate after the handshake, and a
/// NewSessionTicket followed by a ServerHello in one record. bertie used to
/// ignore any decrypted handshake content in Client1. 15 rows.
#[test]
fn deviation_client_ignores_post_handshake_messages() {
    let mut rows = Vec::new();
    for k in KINDS {
        if k == KEY_UPDATE || k == NEW_SESSION_TICKET {
            continue;
        }
        let rfc = match k {
            1 => "1383–1386, 1530–1532",
            13 => "4211–4214",
            _ => "1383–1386",
        };
        rows.push(connected_row(
            format!("{} after the handshake", kind_name(k)),
            rfc,
            &sample(k),
        ));
    }
    rows.push(connected_row(
        "NewSessionTicket then a ServerHello in one record".into(),
        "1383–1386",
        &[sample(NEW_SESSION_TICKET), sample(2)].concat(),
    ));
    assert_eq!(rows.len(), 15);
    assert_rejected(&rows);
}

/// D3 (RFC 8446:4225–4234, 4246–4253): a KeyUpdate after the handshake,
/// whatever its request_update. The configuration excludes KeyUpdate, and
/// bertie used to ignore it without updating its keys. 3 rows.
#[test]
fn deviation_client_ignores_key_update() {
    let rows = [
        connected_row(
            "KeyUpdate update_not_requested".into(),
            "4225–4234",
            &[24, 0, 0, 1, 0],
        ),
        connected_row(
            "KeyUpdate update_requested".into(),
            "4225–4234, 4250–4253",
            &[24, 0, 0, 1, 1],
        ),
        connected_row(
            "KeyUpdate request_update = 7".into(),
            "4246–4248",
            &[24, 0, 0, 1, 7],
        ),
    ];
    assert_rejected(&rows);
}

// ---------------------------------------------------------------------------
// D4, D5: ServerHello rules that need the ClientHello.

fn wait_sh_row(case: &str, rfc: &'static str, expected: TLSError, sh: &[u8]) -> Row {
    Row {
        state: "client WaitSh (Client0)",
        case: case.into(),
        rfc,
        expected,
        bertie: outcome(|| client_wait_sh(sh)),
    }
}

/// D4 (RFC 8446:1720–1726): the live ServerHello with one byte of its
/// legacy_session_id_echo flipped. 1 row.
#[test]
fn deviation_client_accepts_wrong_session_id_echo() {
    let mut sh = client_run().sh;
    sh[39] ^= 1;
    assert_rejected(&[wait_sh_row(
        "legacy_session_id_echo differs in one byte",
        "1720–1726",
        NEGOTIATION_MISMATCH,
        &sh,
    )]);
}

/// D5 (RFC 8446:1988–1992): the live ServerHello carrying an extension
/// bertie's ClientHello did not offer. 2 rows.
#[test]
fn deviation_client_accepts_unsolicited_server_hello_extension() {
    let sh = client_run().sh;
    assert_rejected(&[
        wait_sh_row(
            "unknown extension 0xfe0d (empty) not offered",
            "1988–1992",
            UNSUPPORTED,
            &with_extension(&sh, &[0xfe, 0x0d, 0, 0]),
        ),
        wait_sh_row(
            "pre_shared_key (41) not offered",
            "1988–1992",
            UNSUPPORTED,
            &with_extension(&sh, &[0, 41, 0, 2, 0, 0]),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// The new stricter row.

/// Stricter than the RFC (4335–4336 allow a message split across records;
/// "stricter; interop"): Client1 has no handshake buffer, so a
/// NewSessionTicket split across two records is rejected at its first
/// record. Its second half alone is no message either.
#[test]
fn stricter_client_rejects_new_session_ticket_split_across_records() {
    let nst = sample(NEW_SESSION_TICKET);
    assert_rejected(&[
        connected_row(
            "first half of a NewSessionTicket (fragment)".into(),
            "4335–4336 (stricter; interop)",
            &nst[..10],
        ),
        connected_row(
            "second half of a NewSessionTicket alone".into(),
            "1383–1386",
            &nst[10..],
        ),
    ]);
}

// ---------------------------------------------------------------------------
// Positive controls.

/// A full bertie-vs-bertie handshake through the public API completes, and
/// application data flows both ways.
#[test]
fn control_live_handshake_and_application_data() {
    let (mut crng, mut srng) = (DetRng(0x1234), DetRng(0x5678));
    let (mut cks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
    let (ch_rec, client) =
        Client::connect(ALGS, &server_name(), None, None, &mut crng, &mut cks).unwrap();
    let (sh_rec, sf_rec, server) =
        Server::accept(ALGS, db(), &ch_rec, &mut srng, &mut sks).unwrap();
    let (out, client) = client.read_handshake(&sh_rec, &mut cks).unwrap();
    assert!(out.is_none() && matches!(client, Client::ClientH(..)));
    let (cf_rec, client) = client.read_handshake(&sf_rec, &mut cks).unwrap();
    assert!(matches!(client, Client::Client1(..)));
    let server = server.read_handshake(&cf_rec.unwrap(), &mut sks).unwrap();

    let (rec, client) = client
        .write(AppData::new(Bytes::from_slice(b"ping")))
        .unwrap();
    let (data, server) = server.read(&rec).unwrap();
    assert_eq!(data.unwrap().into_raw().declassify(), b"ping");
    let (rec, _server) = server
        .write(AppData::new(Bytes::from_slice(b"pong")))
        .unwrap();
    let (data, _client) = client.read(&rec).unwrap();
    assert_eq!(data.unwrap().into_raw().declassify(), b"pong");
}

/// The server flight split across records at message boundaries, with one
/// message split mid-way across two records, and with a record ending inside
/// a message header: the client buffers the incomplete tail (RFC
/// 8446:4335–4336) and completes the handshake on the record with the
/// Finished.
#[test]
fn control_server_flight_split_across_records() {
    let [ee, cert, cv, fin] = client_run().flight;
    let half = cert.len() / 2;
    let deliveries: [(&str, Vec<Vec<u8>>); 4] = [
        (
            "EE | Cert | CV | Fin",
            [ee.clone(), cert.clone(), cv.clone(), fin.clone()].to_vec(),
        ),
        (
            "EE + first half of Cert | rest of Cert | CV | Fin",
            [
                [ee.clone(), cert[..half].to_vec()].concat(),
                cert[half..].to_vec(),
                cv.clone(),
                fin.clone(),
            ]
            .to_vec(),
        ),
        (
            "EE + 2 bytes of Cert | rest of Cert + CV + Fin",
            [
                [ee.clone(), cert[..2].to_vec()].concat(),
                [cert[2..].to_vec(), cv.clone(), fin.clone()].concat(),
            ]
            .to_vec(),
        ),
        (
            "EE + Cert + CV + first half of Fin | rest of Fin",
            [
                [ee, cert, cv, fin[..fin.len() / 2].to_vec()].concat(),
                fin[fin.len() / 2..].to_vec(),
            ]
            .to_vec(),
        ),
    ];
    for (name, records) in deliveries {
        for n in 1..=records.len() {
            let expected = if n == records.len() {
                "Client1, sends Finished"
            } else {
                "ClientH"
            };
            assert_eq!(
                client_h(&records[..n]),
                Ok(expected.into()),
                "{name}, record {n}"
            );
        }
    }
}

/// After the handshake: one NewSessionTicket and two in one record are read
/// and ignored (RFC 8446:4057), application data is still returned.
#[test]
fn control_client_connected_records() {
    let nst = sample(NEW_SESSION_TICKET);
    assert_eq!(post_handshake(&nst), Ok("Client1, record ignored".into()));
    assert_eq!(
        post_handshake(&[nst.clone(), nst].concat()),
        Ok("Client1, record ignored".into())
    );
    let app = client_connected(|st| {
        encrypt_with_application_keys(ContentType::ApplicationData, Bytes::from_slice(b"hi"), st)
            .unwrap()
            .0
    });
    assert_eq!(app, Ok("Client1, application data [68, 69]".into()));
}

/// The rows of the P5 D1 test that the spec accepts: the expected message
/// in each state, in its own record.
#[test]
fn control_expected_flight_message_in_its_own_record() {
    let flight = client_run().flight;
    for i in 0..4 {
        let expected = if i == 3 {
            "Client1, sends Finished"
        } else {
            "ClientH"
        };
        assert_eq!(
            client_h(&flight[..=i]),
            Ok(expected.into()),
            "{}",
            H_STATES[i]
        );
    }
}

/// The live ServerHello (correct legacy_session_id_echo: bertie's 32 zero
/// bytes) is accepted, and so is one with exactly supported_versions and
/// key_share in either order.
#[test]
fn control_server_hello_extensions_and_echo() {
    let sh = client_run().sh;
    assert_eq!(sh[38], 32);
    assert_eq!(sh[39..71], [0u8; 32]);
    assert_eq!(client_wait_sh(&sh), Ok("ClientH".into()));
    let exts = extensions(&sh);
    assert_eq!(exts.len(), 2);
    let kinds: Vec<usize> = exts.iter().map(|e| uint16(e)).collect();
    assert!(kinds.contains(&43) && kinds.contains(&51), "{kinds:?}");
    let swapped = with_extensions(&sh, &[exts[1].clone(), exts[0].clone()].concat());
    assert_eq!(uint24(&swapped[1..]), swapped.len() - 4);
    assert_eq!(client_wait_sh(&swapped), Ok("ClientH".into()));
}
