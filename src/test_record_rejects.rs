//! Record-layer rejects for the RFC 8446 §5 deviations found by the P4 audit,
//! plus the receiver's TLSInnerPlaintext limit (Andrew, 2026-11-30, the wider
//! reading of 4402–4405).
//!
//! Case names follow the P4 audit. Every case must return `Err` with the
//! listed code and must not panic. Protected records are sealed with a
//! ChaCha20-Poly1305 test key (bertie's only AEAD; RFC 8448 uses AES-GCM) so
//! that the AEAD verifies and the change is in the authenticated bytes.

use std::{panic, vec, vec::Vec};

use super::*;
use crate::test_hello_rejects::{RFC8448_CLIENT_HELLO, RFC8448_SERVER_HELLO};
use crate::test_rfc8446_auth_audit::{
    RFC8448_CERTIFICATE, RFC8448_CERTIFICATE_VERIFY, RFC8448_CLIENT_FINISHED,
    RFC8448_ENCRYPTED_EXTENSIONS, RFC8448_SERVER_FINISHED,
};
use crate::tls13formats::handshake_data::HandshakeData;

/// RFC 8446:4402–4405, 4671–4673, 4504–4507.
const MAX_PLAINTEXT: usize = 1 << 14;
const MAX_INNER_PLAINTEXT: usize = MAX_PLAINTEXT + 1;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

const HANDSHAKE: u8 = 22;
const ALERT: u8 = 21;
const APPLICATION_DATA: u8 = 23;
const CHANGE_CIPHER_SPEC: u8 = 20;

// Traffic IVs printed in RFC 8448 §3 (lines 372, 611, 597, 718).
const SERVER_HANDSHAKE_IV: &str = "5d313eb2671276ee13000b30";
const CLIENT_HANDSHAKE_IV: &str = "5bd3c71b836e0b76bb73265f";
const SERVER_APPLICATION_IV: &str = "cf782b88dd83549aadf1e984";
const CLIENT_APPLICATION_IV: &str = "5b78923dee08579033e523d9";

// RFC 8448 line 778 (NewSessionTicket) and line 816 (application data).
const NEW_SESSION_TICKET: &str = concat!(
    "040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec9000000",
    "00262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785a",
    "bc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827",
    "db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529",
    "513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea61764",
    "6fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934a",
    "e4d3570008002a000400000400",
);
const RFC8448_APPLICATION_DATA: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f3031",
);

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

fn bytes_of(v: &[u8]) -> Bytes {
    Bytes::from(v.to_vec())
}

/// Runs `f`, fails the test if it panics, and returns its error.
fn rejects<T>(f: impl FnOnce() -> Result<T, TLSError>) -> TLSError {
    match panic::catch_unwind(panic::AssertUnwindSafe(f)) {
        Ok(Ok(_)) => panic!("accepted"),
        Ok(Err(e)) => e,
        Err(_) => panic!("panicked instead of returning Err"),
    }
}

fn key_iv(iv: &[u8]) -> AeadKeyIV {
    let key = AeadKey::new(
        Bytes::from(vec![0x42u8; 32]),
        AeadAlgorithm::Chacha20Poly1305,
    );
    AeadKeyIV::new(key, bytes_of(iv))
}

fn test_key_iv() -> AeadKeyIV {
    key_iv(&hex(SERVER_APPLICATION_IV))
}

/// RFC 8446:4605–4614: the IV XORed with the sequence number, left-padded.
fn nonce(iv: &[u8], seq: u64) -> Vec<u8> {
    let mut out = iv.to_vec();
    let offset = iv.len() - 8;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        out[offset + i] ^= b;
    }
    out
}

/// content ‖ type ‖ zeros(pad) (RFC 8446:4450–4454).
fn inner(content: &[u8], content_type: u8, pad: usize) -> Vec<u8> {
    [content, &[content_type], &vec![0u8; pad]].concat()
}

fn header(length: usize) -> [u8; 5] {
    [23, 3, 3, (length >> 8) as u8, length as u8]
}

/// A correctly framed record holding `plain`, sealed under the nonce for
/// `seq` with its header as additional data.
fn protect(kiv: &AeadKeyIV, seq: u64, plain: &[u8]) -> Vec<u8> {
    let hdr = header(plain.len() + 16);
    let iv = bytes_of(&nonce(&kiv.iv.declassify(), seq));
    let body = aead_encrypt(&kiv.key, &iv, &bytes_of(plain), &bytes_of(&hdr)).unwrap();
    [&hdr[..], &body.declassify()].concat()
}

fn receive(rec: &[u8]) -> Result<(u8, Vec<u8>), TLSError> {
    decrypt_record_payload(&test_key_iv(), 7, &bytes_of(rec))
        .map(|(ct, content)| (ct as u8, content.declassify()))
}

fn send(ct: ContentType, content: &[u8], pad: usize) -> Result<Vec<u8>, TLSError> {
    encrypt_record_payload(&test_key_iv(), 7, ct, bytes_of(content), pad).map(|r| r.declassify())
}

/// A TLSPlaintext record (RFC 8446:4384–4389).
fn plaintext(content_type: u8, version: [u8; 2], fragment: &[u8]) -> Vec<u8> {
    let n = fragment.len();
    [
        &[
            content_type,
            version[0],
            version[1],
            (n >> 8) as u8,
            n as u8,
        ],
        fragment,
    ]
    .concat()
}

fn record_of(fragment: &[u8]) -> Result<Vec<u8>, TLSError> {
    handshake_record(HandshakeData::from(bytes_of(fragment))).map(|r| r.declassify())
}

fn checked(rec: &[u8]) -> Result<(Vec<u8>, usize), TLSError> {
    check_handshake_record(&bytes_of(rec)).map(|(hd, n)| (hd.to_bytes().declassify(), n))
}

// ---- Receiver ----

/// Case 1: RFC 8446:4504–4507: TLSCiphertext.length 2^14+257 (2^14 content, 240
/// padding) is rejected from the header, before the AEAD: with an altered tag
/// the error is still the length error.
#[test]
fn deviation_receiver_ciphertext_over_the_limit() {
    let plain = inner(&[0xab; MAX_PLAINTEXT], APPLICATION_DATA, 240);
    let mut rec = protect(&test_key_iv(), 7, &plain);
    assert_eq!(rec.len(), 5 + MAX_CIPHERTEXT + 1);
    assert_eq!(rejects(|| receive(&rec)), PAYLOAD_TOO_LONG);
    let last = rec.len() - 1;
    rec[last] ^= 1;
    assert_eq!(rejects(|| receive(&rec)), PAYLOAD_TOO_LONG);
}

/// Case 2: Decision 2 (wider reading of 4402–4405 with 4671–4673): a decrypted
/// TLSInnerPlaintext over 2^14+1 bytes is rejected, also when the record is
/// exactly at the TLSCiphertext limit (with a 16-byte tag, an inner plaintext
/// over 2^14+1 is the only way to reach it).
#[test]
fn receiver_inner_plaintext_over_the_limit() {
    for pad in [100, MAX_CIPHERTEXT - 16 - MAX_INNER_PLAINTEXT] {
        let plain = inner(&[0xab; MAX_PLAINTEXT], APPLICATION_DATA, pad);
        let rec = protect(&test_key_iv(), 7, &plain);
        assert!(rec.len() <= 5 + MAX_CIPHERTEXT);
        assert_eq!(rejects(|| receive(&rec)), PAYLOAD_TOO_LONG, "pad {pad}");
    }
}

/// Case 3: RFC 8446:4304–4306: a protected change_cipher_spec record.
#[test]
fn deviation_receiver_protected_change_cipher_spec() {
    let rec = protect(&test_key_iv(), 7, &inner(&[1], CHANGE_CIPHER_SPEC, 0));
    assert_eq!(rejects(|| receive(&rec)), PARSE_FAILED);
}

/// Case 4: RFC 8446:4634–4638: handshake type followed by padding only.
#[test]
fn deviation_receiver_empty_handshake_content() {
    let rec = protect(&test_key_iv(), 7, &inner(&[], HANDSHAKE, 3));
    assert_eq!(rejects(|| receive(&rec)), PARSE_FAILED);
}

/// Case 5: RFC 8446:4634–4638: alert type with no content.
#[test]
fn deviation_receiver_empty_alert_content() {
    let rec = protect(&test_key_iv(), 7, &inner(&[], ALERT, 0));
    assert_eq!(rejects(|| receive(&rec)), PARSE_FAILED);
}

/// Case 6: RFC 8446:4402–4405: a TLSPlaintext with a 2^14+1 fragment.
#[test]
fn deviation_receiver_plaintext_over_the_limit() {
    let rec = plaintext(HANDSHAKE, [3, 3], &[0x5a; MAX_PLAINTEXT + 1]);
    assert_eq!(rejects(|| checked(&rec)), PAYLOAD_TOO_LONG);
    assert_eq!(
        rejects(|| get_handshake_record(&bytes_of(&rec))),
        PAYLOAD_TOO_LONG
    );
}

// ---- Sender ----

/// Case 7: RFC 8446:4671–4673: content + type + padding over 2^14+1, also through
/// the public `encrypt_data`.
#[test]
fn deviation_sender_inner_plaintext_over_the_limit() {
    for (n, pad) in [(MAX_PLAINTEXT, 1), (1, MAX_PLAINTEXT)] {
        let content = vec![0x5a; n];
        let err = rejects(|| send(ContentType::ApplicationData, &content, pad));
        assert_eq!(err, PAYLOAD_TOO_LONG, "{n} {pad}");
        let st = duplex_cipher_state1(
            AeadAlgorithm::Chacha20Poly1305,
            test_key_iv(),
            7,
            test_key_iv(),
            7,
            TagKey {
                alg: HashAlgorithm::SHA256,
                tag: crate::tls13keyscheduler::key_names::TLSnames::EAM,
                val: Bytes::new(),
            },
        );
        let data = AppData::new(bytes_of(&content));
        assert_eq!(rejects(|| encrypt_data(data, pad, st)), PAYLOAD_TOO_LONG);
    }
}

/// Case 8: RFC 8446:4504–4505: TLSCiphertext.length would be 32785.
#[test]
fn deviation_sender_ciphertext_over_the_limit() {
    let content = vec![0x5a; MAX_PLAINTEXT];
    let err = rejects(|| send(ContentType::ApplicationData, &content, MAX_PLAINTEXT));
    assert_eq!(err, PAYLOAD_TOO_LONG);
}

/// Case 9: RFC 8446:4634–4636.
#[test]
fn deviation_sender_empty_handshake_or_alert_content() {
    for ct in [ContentType::Handshake, ContentType::Alert] {
        assert_eq!(rejects(|| send(ct, &[], 0)), PARSE_FAILED, "{}", ct as u8);
    }
}

/// Case 10: RFC 8446:4304–4306.
#[test]
fn deviation_sender_protected_change_cipher_spec() {
    let err = rejects(|| send(ContentType::ChangeCipherSpec, &[1], 0));
    assert_eq!(err, PARSE_FAILED);
}

/// Case 11: RFC 8446:4353–4356, 4800–4803: an alert record is one two-byte alert.
#[test]
fn deviation_sender_alert_not_one_message() {
    for content in [vec![1u8], vec![1, 0, 1], vec![1, 0, 1, 0]] {
        let err = rejects(|| send(ContentType::Alert, &content, 0));
        assert_eq!(err, PARSE_FAILED, "{} bytes", content.len());
    }
}

/// Case 12: RFC 8446:4402–4403. bertie does not fragment handshake messages, so a
/// message over 2^14 is an error.
#[test]
fn deviation_sender_handshake_record_over_the_limit() {
    let fragment = vec![0x5a; MAX_PLAINTEXT + 1];
    assert_eq!(rejects(|| record_of(&fragment)), PAYLOAD_TOO_LONG);
}

/// Case 13: RFC 8446:4350–4351.
#[test]
fn deviation_sender_handshake_record_empty() {
    assert_eq!(rejects(|| record_of(&[])), PARSE_FAILED);
}

// ---- Positive controls ----

/// An RFC 8448 §3 protected record: (name, IV, sequence number, type,
/// content, printed header).
type Protected = (
    &'static str,
    &'static str,
    u64,
    ContentType,
    Vec<u8>,
    [u8; 5],
);

fn rfc8448_protected_records() -> Vec<Protected> {
    let flight = hex(&[
        RFC8448_ENCRYPTED_EXTENSIONS,
        RFC8448_CERTIFICATE,
        RFC8448_CERTIFICATE_VERIFY,
        RFC8448_SERVER_FINISHED,
    ]
    .concat());
    let app = hex(RFC8448_APPLICATION_DATA);
    let close_notify = vec![1u8, 0];
    vec![
        (
            "server flight",
            SERVER_HANDSHAKE_IV,
            0,
            ContentType::Handshake,
            flight,
            header(0x02a2),
        ),
        (
            "client Finished",
            CLIENT_HANDSHAKE_IV,
            0,
            ContentType::Handshake,
            hex(RFC8448_CLIENT_FINISHED),
            header(0x35),
        ),
        (
            "NewSessionTicket",
            SERVER_APPLICATION_IV,
            0,
            ContentType::Handshake,
            hex(NEW_SESSION_TICKET),
            header(0xde),
        ),
        (
            "client data",
            CLIENT_APPLICATION_IV,
            0,
            ContentType::ApplicationData,
            app.clone(),
            header(0x43),
        ),
        (
            "server data",
            SERVER_APPLICATION_IV,
            1,
            ContentType::ApplicationData,
            app,
            header(0x43),
        ),
        (
            "client close_notify",
            CLIENT_APPLICATION_IV,
            1,
            ContentType::Alert,
            close_notify.clone(),
            header(0x13),
        ),
        (
            "server close_notify",
            SERVER_APPLICATION_IV,
            2,
            ContentType::Alert,
            close_notify,
            header(0x13),
        ),
    ]
}

/// Each RFC 8448 §3 protected record: bertie writes the printed header and
/// the AEAD of content ‖ type under the printed IV and sequence number (test
/// key), and reads it back as (type, content).
#[test]
fn rfc8448_records_encrypt_and_decrypt() {
    for (name, iv, seq, ct, content, printed_header) in rfc8448_protected_records() {
        let kiv = key_iv(&hex(iv));
        let rec = encrypt_record_payload(&kiv, seq, ct, bytes_of(&content), 0)
            .expect(name)
            .declassify();
        assert_eq!(rec[0..5], printed_header, "{name}");
        assert_eq!(
            rec,
            protect(&kiv, seq, &inner(&content, ct as u8, 0)),
            "{name}"
        );
        let (got_ct, got) = decrypt_record_payload(&kiv, seq, &bytes_of(&rec)).expect(name);
        assert_eq!(
            (got_ct as u8, got.declassify()),
            (ct as u8, content),
            "{name}"
        );
    }
}

/// The RFC 8448 §3 hello records (lines 201 and 354): unchanged behaviour,
/// including the stricter legacy_record_version check on the ClientHello.
#[test]
fn rfc8448_hello_records() {
    let sh = hex(RFC8448_SERVER_HELLO);
    let sh_rec = plaintext(HANDSHAKE, [3, 3], &sh);
    assert_eq!(record_of(&sh).unwrap(), sh_rec);
    assert_eq!(checked(&sh_rec).unwrap(), (sh.clone(), sh_rec.len()));
    let ch = hex(RFC8448_CLIENT_HELLO);
    let ch_rec = plaintext(HANDSHAKE, [3, 1], &ch);
    assert_eq!(rejects(|| checked(&ch_rec)), PROTOCOL_VERSION_ALERT);
    let ch_rec = plaintext(HANDSHAKE, [3, 3], &ch);
    assert_eq!(checked(&ch_rec).unwrap(), (ch, ch_rec.len()));
}

/// Records at the receiver's limits and the RFC's small cases are accepted.
#[test]
fn receiver_accepts_at_the_limits() {
    let big = vec![0xab; MAX_PLAINTEXT];
    let cases = [
        // TLSInnerPlaintext exactly 2^14+1 (4671–4673).
        (
            inner(&big, APPLICATION_DATA, 0),
            APPLICATION_DATA,
            big.clone(),
        ),
        // Zero-length application data, padded (4631–4633).
        (inner(&[], APPLICATION_DATA, 40), APPLICATION_DATA, vec![]),
        (inner(&[], APPLICATION_DATA, 0), APPLICATION_DATA, vec![]),
        (inner(&[1, 0], ALERT, 0), ALERT, vec![1, 0]),
        (inner(&[7], HANDSHAKE, 2), HANDSHAKE, vec![7]),
    ];
    for (plain, ty, content) in cases {
        let rec = protect(&test_key_iv(), 7, &plain);
        assert_eq!(receive(&rec), Ok((ty, content)));
    }
}

/// TLSCiphertext.length exactly 2^14+256 passes the header limit: with an
/// altered tag the error is the AEAD's, not the length error.
#[test]
fn receiver_ciphertext_limit_is_inclusive() {
    let plain = inner(&[0xab; MAX_PLAINTEXT], APPLICATION_DATA, 239);
    let mut rec = protect(&test_key_iv(), 7, &plain);
    assert_eq!(rec.len(), 5 + MAX_CIPHERTEXT);
    let last = rec.len() - 1;
    rec[last] ^= 1;
    assert_eq!(rejects(|| receive(&rec)), CRYPTO_ERROR);
}

/// encrypt_record_payload at and inside the limits, and the smallest legal
/// contents, round-trip.
#[test]
fn sender_accepts_at_the_limits() {
    let cases: [(ContentType, usize, usize); 8] = [
        (ContentType::ApplicationData, MAX_PLAINTEXT, 0),
        (ContentType::ApplicationData, 0, MAX_PLAINTEXT),
        (ContentType::ApplicationData, MAX_PLAINTEXT - 1, 1),
        (ContentType::ApplicationData, 1, 0),
        (ContentType::ApplicationData, 0, 0),
        (ContentType::Handshake, 1, 0),
        (ContentType::Handshake, 1, MAX_PLAINTEXT - 1),
        (ContentType::Alert, 2, 3),
    ];
    for (ct, n, pad) in cases {
        let content = vec![0x5a; n];
        let rec = send(ct, &content, pad).unwrap();
        assert_eq!(
            rec,
            protect(&test_key_iv(), 7, &inner(&content, ct as u8, pad))
        );
        assert_eq!(receive(&rec), Ok((ct as u8, content)), "{n} {pad}");
    }
}

/// handshake_record of exactly 2^14 bytes, read back by check_handshake_record.
#[test]
fn handshake_record_at_the_limit() {
    let fragment = vec![0x5a; MAX_PLAINTEXT];
    let rec = record_of(&fragment).unwrap();
    assert_eq!(rec, plaintext(HANDSHAKE, [3, 3], &fragment));
    assert_eq!(checked(&rec).unwrap(), (fragment, rec.len()));
}
