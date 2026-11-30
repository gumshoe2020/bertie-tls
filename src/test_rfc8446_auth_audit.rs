//! P3b audit: bertie's EncryptedExtensions, Certificate, CertificateVerify and
//! Finished parsers and serializers against the RFC 8446 spec readers in
//! `tls13formats::rfc8446_spec`.
//!
//! The vectors are the server messages printed in RFC 8448 §3 (and the ECDSA
//! CertificateVerify of RFC 8448 §5). Every audit message is one of them with
//! one minimal change. Each `rejects!` case is a message the spec rejects (a
//! grammar violation under RFC 8446:4739–4743, or a receiver rule). The test
//! asserts the spec verdict and then that bertie rejects too; a failing test
//! is a deviation recorded in NOTES.md, not something to weaken.

use std::{vec, vec::Vec};

use crate::der;
use crate::test_auth_rejects::offered_ee_list;
use crate::tls13crypto::{AeadAlgorithm, Algorithms, HashAlgorithm, KemScheme, SignatureScheme};
use crate::tls13formats::{
    certificate_verify, encrypted_extensions, finished, handshake_data::HandshakeData,
    parse_certificate_verify, parse_encrypted_extensions, parse_finished, parse_server_certificate,
    rfc8446_spec as spec, server_certificate,
};
use crate::tls13utils::{Bytes, TLSError, UNSUPPORTED, UNSUPPORTED_ALGORITHM};

const fn algorithms(signature: SignatureScheme) -> Algorithms {
    Algorithms {
        hash: HashAlgorithm::SHA256,
        aead: AeadAlgorithm::Aes128Gcm,
        signature,
        kem: KemScheme::X25519,
        psk_mode: false,
        zero_rtt: false,
    }
}

/// The RFC 8448 §3 configuration (rsa_pss_rsae_sha256 CertificateVerify).
const RSA: Algorithms = algorithms(SignatureScheme::RsaPssRsaSha256);
const ECDSA: Algorithms = algorithms(SignatureScheme::EcdsaSecp256r1Sha256);
const ED25519: Algorithms = algorithms(SignatureScheme::ED25519);

// RFC 8448 messages, byte for byte (§3 lines 376, 382, 415, 441, 692;
// §5 line 2616).
pub(crate) const RFC8448_ENCRYPTED_EXTENSIONS: &str = concat!(
    "080000240022000a00140012001d00170018001901000101010201030104001c",
    "0002400100000000",
);

pub(crate) const RFC8448_CERTIFICATE: &str = concat!(
    "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a",
    "864886f70d01010b0500300e310c300a06035504031303727361301e170d3136",
    "303733303031323335395a170d3236303733303031323335395a300e310c300a",
    "0603550403130372736130819f300d06092a864886f70d010101050003818d00",
    "30818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826",
    "d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced4312",
    "0998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda4308467480",
    "30530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a",
    "8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355",
    "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5",
    "b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a5",
    "8c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102",
    "702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0",
    "a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000",
);

pub(crate) const RFC8448_CERTIFICATE_VERIFY: &str = concat!(
    "0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145a",
    "b3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248ee",
    "aaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c",
    "9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea2",
    "0d53dfacd42f74f3",
);

pub(crate) const RFC8448_SERVER_FINISHED: &str = concat!(
    "140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454",
    "b78f0718",
);

pub(crate) const RFC8448_CLIENT_FINISHED: &str = concat!(
    "14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2",
    "edd5ce61",
);

const RFC8448_ECDSA_CERTIFICATE_VERIFY: &str = concat!(
    "0f00004b040300473045022100d7a4d34bd54f55fee1a89625678c3dd5e5f60d",
    "ac73ec940c5c7b9304a02084a90220289f595ed488b9ac689a3d192b1a8bb38f",
    "34af7874c059c9806a1f38269353e8",
);

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

fn prefixed(width: usize, body: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = (0..width)
        .rev()
        .map(|i| (body.len() >> (8 * i)) as u8)
        .collect();
    out.extend_from_slice(body);
    out
}

fn u8_prefixed(body: &[u8]) -> Vec<u8> {
    prefixed(1, body)
}

fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    prefixed(2, body)
}

fn u24_prefixed(body: &[u8]) -> Vec<u8> {
    prefixed(3, body)
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A handshake message: type, uint24 length, body (RFC 8446:1366–1381).
fn handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    concat(&[&[msg_type], &u24_prefixed(body)])
}

/// Extension envelopes (RFC 8446:1916–1919), each `(type, hex data)`.
fn extensions(list: &[(u16, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, data) in list {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend(u16_prefixed(&hex(data)));
    }
    out
}

fn ee(list: &[u8]) -> Vec<u8> {
    handshake(8, &u16_prefixed(list))
}

fn entry(cert: &[u8], exts: &[u8]) -> Vec<u8> {
    concat(&[&u24_prefixed(cert), &u16_prefixed(exts)])
}

fn certificate(context: &[u8], entries: &[u8]) -> Vec<u8> {
    handshake(
        11,
        &concat(&[&u8_prefixed(context), &u24_prefixed(entries)]),
    )
}

fn cv(algorithm: u16, signature: &[u8]) -> Vec<u8> {
    handshake(
        15,
        &concat(&[&algorithm.to_be_bytes(), &u16_prefixed(signature)]),
    )
}

/// The RFC 8448 §3 EncryptedExtensions list: supported_groups,
/// record_size_limit (RFC 8449) and an empty server_name.
fn rfc_ee_list() -> Vec<u8> {
    extensions(&[
        (10, "0012001d00170018001901000101010201030104"),
        (28, "4001"),
        (0, ""),
    ])
}

/// The RFC 8448 §3 end-entity certificate (cert_data, 432 bytes).
fn rfc_cert() -> Vec<u8> {
    hex(RFC8448_CERTIFICATE)[11..11 + 0x1b0].to_vec()
}

fn rfc_signature() -> Vec<u8> {
    hex(RFC8448_CERTIFICATE_VERIFY)[8..].to_vec()
}

/// RFC 8448 §5's ECDSA signature as raw r ‖ s (the DER INTEGERs without the
/// sign octet).
const ECDSA_RAW: &str = concat!(
    "d7a4d34bd54f55fee1a89625678c3dd5e5f60dac73ec940c5c7b9304a02084a9",
    "289f595ed488b9ac689a3d192b1a8bb38f34af7874c059c9806a1f38269353e8",
);

fn message(wire: &[u8]) -> HandshakeData {
    HandshakeData::from(Bytes::from_slice(wire))
}

fn bertie_ee(wire: &[u8]) -> Result<(), TLSError> {
    parse_encrypted_extensions(&RSA, &message(wire))
}

fn bertie_certificate(wire: &[u8]) -> Result<Vec<u8>, TLSError> {
    parse_server_certificate(&message(wire)).map(|c| c.declassify())
}

fn bertie_cv(algs: &Algorithms, wire: &[u8]) -> Result<Vec<u8>, TLSError> {
    parse_certificate_verify(algs, &message(wire)).map(|s| s.declassify())
}

fn bertie_finished(wire: &[u8]) -> Result<Vec<u8>, TLSError> {
    parse_finished(&message(wire)).map(|f| f.declassify())
}

// Spec verdicts: `None` from a reader is a grammar rejection; otherwise the
// message must hit a receiver rule.
fn ee_spec_rejects(wire: &[u8]) -> bool {
    match spec::read_encrypted_extensions(wire) {
        None => true,
        Some(m) => spec::encrypted_extensions_must_reject(&m),
    }
}

fn certificate_spec_rejects(wire: &[u8]) -> bool {
    match spec::read_certificate(wire) {
        None => true,
        Some(m) => spec::certificate_must_reject(&m),
    }
}

fn cv_spec_rejects(wire: &[u8]) -> bool {
    match spec::read_certificate_verify(wire) {
        None => true,
        Some(m) => spec::certificate_verify_must_reject(&m),
    }
}

fn finished_spec_rejects(wire: &[u8]) -> bool {
    match spec::read_finished(wire) {
        None => true,
        Some(m) => spec::finished_must_reject(&m),
    }
}

fn ee_bertie_accepts(wire: &[u8]) -> bool {
    bertie_ee(wire).is_ok()
}

fn certificate_bertie_accepts(wire: &[u8]) -> bool {
    bertie_certificate(wire).is_ok()
}

fn cv_bertie_accepts(wire: &[u8]) -> bool {
    bertie_cv(&RSA, wire).is_ok()
}

fn finished_bertie_accepts(wire: &[u8]) -> bool {
    bertie_finished(wire).is_ok()
}

macro_rules! rejects {
    ($name:ident, $spec_rejects:ident, $bertie_accepts:ident, $wire:expr) => {
        #[test]
        fn $name() {
            let wire: Vec<u8> = $wire;
            assert!($spec_rejects(&wire), "spec accepts the audit message");
            assert!(
                !$bertie_accepts(&wire),
                "deviation: bertie accepts a message RFC 8446 tells the receiver to reject"
            );
        }
    };
}

fn with_byte(mut wire: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
    wire[index] = value;
    wire
}

fn pushed(mut wire: Vec<u8>, byte: u8) -> Vec<u8> {
    wire.push(byte);
    wire
}

// ---- Vectors ----

#[test]
fn builders_reproduce_rfc8448_messages() {
    assert_eq!(ee(&rfc_ee_list()), hex(RFC8448_ENCRYPTED_EXTENSIONS));
    let cert = rfc_cert();
    assert_eq!(cert.len(), 432);
    assert_eq!(
        certificate(&[], &entry(&cert, &[])),
        hex(RFC8448_CERTIFICATE)
    );
    assert_eq!(rfc_signature().len(), 128);
    assert_eq!(
        cv(0x0804, &rfc_signature()),
        hex(RFC8448_CERTIFICATE_VERIFY)
    );
}

/// The spec accepts the RFC 8448 EE. Bertie rejects it (stricter, #111): it
/// carries record_size_limit (28), which bertie's ClientHello never offers
/// (RFC 8446 §4.2). The fields are checked on the same EE without 28, which
/// both accept.
#[test]
fn rfc8448_encrypted_extensions() {
    let wire = hex(RFC8448_ENCRYPTED_EXTENSIONS);
    let m = spec::read_encrypted_extensions(&wire).expect("spec reads the RFC 8448 EE");
    assert_eq!(
        spec::entries(&m.extensions),
        vec![
            (10, hex("0012001d00170018001901000101010201030104")),
            (28, hex("4001")),
            (0, vec![]),
        ]
    );
    assert!(!spec::encrypted_extensions_must_reject(&m));
    assert!(spec::encrypted_extensions_well_formed(&m));
    assert_eq!(bertie_ee(&wire), Err(UNSUPPORTED));

    let offered = offered_ee_list();
    let wire = ee(&offered);
    let m = spec::read_encrypted_extensions(&wire).expect("spec reads the 28-free EE");
    assert_eq!(m.extensions, offered);
    assert_eq!(
        spec::entries(&m.extensions),
        vec![
            (10, hex("0012001d00170018001901000101010201030104")),
            (0, vec![]),
        ]
    );
    assert!(!spec::encrypted_extensions_must_reject(&m));
    assert!(spec::encrypted_extensions_well_formed(&m));
    assert_eq!(bertie_ee(&wire), Ok(()));
}

#[test]
fn rfc8448_certificate() {
    let wire = hex(RFC8448_CERTIFICATE);
    let m = spec::read_certificate(&wire).expect("spec reads the RFC 8448 Certificate");
    assert!(m.request_context.is_empty());
    // One CertificateEntry: the 432-byte certificate, no extensions.
    assert_eq!(m.entries, entry(&rfc_cert(), &[]));
    let first = spec::first_cert_data(&m.entries).expect("first entry");
    assert_eq!(first, rfc_cert().as_slice());
    assert_eq!(&first[..4], &hex("308201ac")[..]);
    assert!(!spec::certificate_must_reject(&m));
    assert!(spec::certificate_well_formed(&m));
    assert_eq!(bertie_certificate(&wire), Ok(rfc_cert()));
}

#[test]
fn rfc8448_certificate_verify() {
    let wire = hex(RFC8448_CERTIFICATE_VERIFY);
    let m = spec::read_certificate_verify(&wire).expect("spec reads the RFC 8448 CV");
    assert_eq!(m.algorithm, 0x0804);
    assert_eq!(m.signature, rfc_signature());
    assert_eq!(&m.signature[..4], &hex("5a747c5d")[..]);
    assert!(!spec::certificate_verify_must_reject(&m));
    assert!(spec::certificate_verify_well_formed(&m));
    assert_eq!(bertie_cv(&RSA, &wire), Ok(m.signature));
}

#[test]
fn rfc8448_finished() {
    for (wire, expected) in [
        (
            RFC8448_SERVER_FINISHED,
            "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718",
        ),
        (
            RFC8448_CLIENT_FINISHED,
            "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61",
        ),
    ] {
        let wire = hex(wire);
        let m = spec::read_finished(&wire).expect("spec reads the RFC 8448 Finished");
        assert_eq!(m.verify_data, hex(expected));
        assert!(!spec::finished_must_reject(&m));
        assert!(spec::finished_well_formed(&m));
        assert_eq!(bertie_finished(&wire), Ok(hex(expected)));
    }
}

/// ECDSA: the spec reads the DER signature as opaque bytes; bertie returns
/// what the DER decoder reads from it (design 5).
#[test]
fn rfc8448_ecdsa_certificate_verify() {
    let wire = hex(RFC8448_ECDSA_CERTIFICATE_VERIFY);
    let m = spec::read_certificate_verify(&wire).expect("spec reads the ECDSA CV");
    assert_eq!(m.algorithm, 0x0403);
    assert_eq!(m.signature.len(), 0x47);
    assert!(spec::certificate_verify_well_formed(&m));
    let decoded = der::decode_ecdsa_signature(&m.signature).expect("DER signature");
    assert_eq!(decoded, hex(ECDSA_RAW));
    assert_eq!(bertie_cv(&ECDSA, &wire), Ok(decoded));
}

// ---- Deviation audit: EncryptedExtensions (RFC 8446:3326–3328) ----

rejects!(
    ee_handshake_length_short,
    ee_spec_rejects,
    ee_bertie_accepts,
    { with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 3, 0x23) }
);
rejects!(
    ee_handshake_length_long,
    ee_spec_rejects,
    ee_bertie_accepts,
    { with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 3, 0x25) }
);
rejects!(
    ee_trailing_byte_after_message,
    ee_spec_rejects,
    ee_bertie_accepts,
    { pushed(hex(RFC8448_ENCRYPTED_EXTENSIONS), 0) }
);
rejects!(
    ee_wrong_handshake_type,
    ee_spec_rejects,
    ee_bertie_accepts,
    { with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 0, 11) }
);
rejects!(ee_truncated_header, ee_spec_rejects, ee_bertie_accepts, {
    hex("080000")
});
rejects!(
    ee_without_extensions_length,
    ee_spec_rejects,
    ee_bertie_accepts,
    { handshake(8, &[]) }
);
rejects!(
    ee_extensions_length_short,
    ee_spec_rejects,
    ee_bertie_accepts,
    { with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 5, 0x21) }
);
rejects!(
    ee_extensions_length_long,
    ee_spec_rejects,
    ee_bertie_accepts,
    { with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 5, 0x23) }
);
rejects!(
    ee_trailing_byte_after_extensions,
    ee_spec_rejects,
    ee_bertie_accepts,
    { handshake(8, &pushed(u16_prefixed(&rfc_ee_list()), 0)) }
);
rejects!(
    ee_extension_data_longer_than_length,
    ee_spec_rejects,
    ee_bertie_accepts,
    {
        // record_size_limit declares 1 byte but carries 2.
        ee(&concat(&[
            &extensions(&[(10, "0012001d00170018001901000101010201030104")]),
            &hex("001c0001"),
            &hex("4001"),
            &extensions(&[(0, "")]),
        ]))
    }
);
rejects!(
    ee_extension_data_shorter_than_length,
    ee_spec_rejects,
    ee_bertie_accepts,
    {
        // The last extension (server_name) declares 1 byte and has none.
        ee(&concat(&[
            &extensions(&[
                (10, "0012001d00170018001901000101010201030104"),
                (28, "4001"),
            ]),
            &hex("00000001"),
        ]))
    }
);
rejects!(
    ee_contains_signature_algorithms,
    ee_spec_rejects,
    ee_bertie_accepts,
    {
        ee(&concat(&[
            &rfc_ee_list(),
            &extensions(&[(13, "000408040403")]),
        ]))
    }
);
rejects!(
    ee_contains_pre_shared_key,
    ee_spec_rejects,
    ee_bertie_accepts,
    { ee(&concat(&[&rfc_ee_list(), &extensions(&[(41, "0000")])])) }
);
rejects!(
    ee_contains_supported_versions,
    ee_spec_rejects,
    ee_bertie_accepts,
    { ee(&concat(&[&rfc_ee_list(), &extensions(&[(43, "0304")])])) }
);
rejects!(
    ee_contains_psk_key_exchange_modes,
    ee_spec_rejects,
    ee_bertie_accepts,
    { ee(&concat(&[&rfc_ee_list(), &extensions(&[(45, "0101")])])) }
);
rejects!(ee_contains_key_share, ee_spec_rejects, ee_bertie_accepts, {
    ee(&concat(&[
        &rfc_ee_list(),
        &extensions(&[(51, "001d00020102")]),
    ]))
});

// ---- Deviation audit: Certificate (RFC 8446:3565–3575) ----

fn rfc_certificate_with(entries: &[u8]) -> Vec<u8> {
    certificate(&[], entries)
}

rejects!(
    cert_handshake_length_short,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE), 3, 0xb8) }
);
rejects!(
    cert_handshake_length_long,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE), 3, 0xba) }
);
rejects!(
    cert_trailing_byte_after_message,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { pushed(hex(RFC8448_CERTIFICATE), 0) }
);
rejects!(
    cert_wrong_handshake_type,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE), 0, 8) }
);
rejects!(
    cert_empty_body,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { handshake(11, &[]) }
);
rejects!(
    cert_request_context_overruns_body,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { handshake(11, &hex("05000000")) }
);
rejects!(
    cert_list_length_short,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE), 7, 0xb4) }
);
rejects!(
    cert_list_length_long,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE), 7, 0xb6) }
);
rejects!(
    cert_trailing_byte_after_list,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        handshake(
            11,
            &pushed(concat(&[&[0], &u24_prefixed(&entry(&rfc_cert(), &[]))]), 0),
        )
    }
);
rejects!(
    cert_empty_certificate_list,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&[]) }
);
rejects!(
    cert_data_overruns_list,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        // cert_data length one more than the bytes left in the list.
        with_byte(hex(RFC8448_CERTIFICATE), 10, 0xb3)
    }
);
rejects!(
    cert_zero_length_cert_data,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&entry(&[], &[])) }
);
rejects!(
    cert_entry_extensions_length_long,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        // The entry's extensions length is 1 and the list ends.
        with_byte(hex(RFC8448_CERTIFICATE), 444, 1)
    }
);
rejects!(
    cert_entry_extensions_length_short,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        // The entry carries status_request (5) with empty data, but its block
        // length says 3 of the 4 bytes, so the block holds a cut envelope and one
        // byte is left over in the list.
        let e = concat(&[&u24_prefixed(&rfc_cert()), &hex("0003"), &hex("00050000")]);
        rfc_certificate_with(&e)
    }
);
rejects!(
    cert_entry_extension_data_overruns_block,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        // An extension inside the entry's block declares 2 bytes and has 0.
        rfc_certificate_with(&entry(&rfc_cert(), &hex("00050002")))
    }
);
rejects!(
    cert_second_entry_truncated,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&concat(&[&entry(&rfc_cert(), &[]), &hex("000010")])) }
);
rejects!(
    cert_second_entry_zero_length_cert_data,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&concat(&[&entry(&rfc_cert(), &[]), &entry(&[], &[])])) }
);
rejects!(
    cert_entry_contains_server_name,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&entry(&rfc_cert(), &extensions(&[(0, "")]))) }
);
rejects!(
    cert_entry_contains_key_share,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    { rfc_certificate_with(&entry(&rfc_cert(), &extensions(&[(51, "001d00020102")]))) }
);
rejects!(
    cert_second_entry_contains_supported_groups,
    certificate_spec_rejects,
    certificate_bertie_accepts,
    {
        rfc_certificate_with(&concat(&[
            &entry(&rfc_cert(), &[]),
            &entry(&rfc_cert(), &extensions(&[(10, "0002001d")])),
        ]))
    }
);

// ---- Deviation audit: CertificateVerify (RFC 8446:3837–3840) ----

rejects!(
    cv_handshake_length_short,
    cv_spec_rejects,
    cv_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE_VERIFY), 3, 0x83) }
);
rejects!(
    cv_handshake_length_long,
    cv_spec_rejects,
    cv_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE_VERIFY), 3, 0x85) }
);
rejects!(
    cv_trailing_byte_after_message,
    cv_spec_rejects,
    cv_bertie_accepts,
    { pushed(hex(RFC8448_CERTIFICATE_VERIFY), 0) }
);
rejects!(
    cv_wrong_handshake_type,
    cv_spec_rejects,
    cv_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE_VERIFY), 0, 20) }
);
rejects!(
    cv_truncated_algorithm,
    cv_spec_rejects,
    cv_bertie_accepts,
    { handshake(15, &hex("08")) }
);
rejects!(
    cv_without_signature_length,
    cv_spec_rejects,
    cv_bertie_accepts,
    { handshake(15, &hex("0804")) }
);
rejects!(
    cv_signature_length_short,
    cv_spec_rejects,
    cv_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE_VERIFY), 7, 0x7f) }
);
rejects!(
    cv_signature_length_long,
    cv_spec_rejects,
    cv_bertie_accepts,
    { with_byte(hex(RFC8448_CERTIFICATE_VERIFY), 7, 0x81) }
);
rejects!(
    cv_trailing_byte_after_signature,
    cv_spec_rejects,
    cv_bertie_accepts,
    {
        handshake(
            15,
            &pushed(concat(&[&hex("0804"), &u16_prefixed(&rfc_signature())]), 0),
        )
    }
);

// ---- Deviation audit: Finished (RFC 8446:3992–3994) ----

rejects!(
    finished_handshake_length_short,
    finished_spec_rejects,
    finished_bertie_accepts,
    { with_byte(hex(RFC8448_SERVER_FINISHED), 3, 0x1f) }
);
rejects!(
    finished_handshake_length_long,
    finished_spec_rejects,
    finished_bertie_accepts,
    { with_byte(hex(RFC8448_SERVER_FINISHED), 3, 0x21) }
);
rejects!(
    finished_trailing_byte_after_message,
    finished_spec_rejects,
    finished_bertie_accepts,
    { pushed(hex(RFC8448_SERVER_FINISHED), 0) }
);
rejects!(
    finished_wrong_handshake_type,
    finished_spec_rejects,
    finished_bertie_accepts,
    { with_byte(hex(RFC8448_SERVER_FINISHED), 0, 15) }
);
rejects!(
    finished_truncated_header,
    finished_spec_rejects,
    finished_bertie_accepts,
    { hex("140000") }
);

// ---- Sender-only rules and stricter-than-RFC behaviour (not deviations) ----

/// Messages the spec reads and the receiver need not reject, but a sender
/// must not produce. Bertie's verdict is recorded in NOTES.md.
#[test]
fn sender_only_rules_are_not_receiver_checks() {
    // RFC 8446:3592–3594: the server's certificate_request_context is empty.
    let wire = certificate(&hex("00"), &entry(&rfc_cert(), &[]));
    let m = spec::read_certificate(&wire).expect("reads");
    assert!(!spec::certificate_must_reject(&m) && !spec::certificate_well_formed(&m));
    assert_eq!(bertie_certificate(&wire), Ok(rfc_cert()));

    // RFC 8446:2083–2084: one extension per type, in EE and in an entry.
    // Bertie rejects the duplicated 28 and status_request (5) as unoffered
    // (#111, stricter); it does not check duplicates, so it accepts a second
    // empty server_name.
    let wire = ee(&concat(&[&rfc_ee_list(), &extensions(&[(28, "4001")])]));
    let m = spec::read_encrypted_extensions(&wire).expect("reads");
    assert!(!spec::encrypted_extensions_must_reject(&m));
    assert!(!spec::encrypted_extensions_well_formed(&m));
    assert_eq!(bertie_ee(&wire), Err(UNSUPPORTED));
    let wire = ee(&concat(&[&offered_ee_list(), &extensions(&[(0, "")])]));
    let m = spec::read_encrypted_extensions(&wire).expect("reads");
    assert!(!spec::encrypted_extensions_must_reject(&m));
    assert!(!spec::encrypted_extensions_well_formed(&m));
    assert_eq!(bertie_ee(&wire), Ok(()));
    let wire = certificate(&[], &entry(&rfc_cert(), &extensions(&[(5, ""), (5, "")])));
    let m = spec::read_certificate(&wire).expect("reads");
    assert!(!spec::certificate_must_reject(&m) && !spec::certificate_well_formed(&m));
    assert_eq!(bertie_certificate(&wire), Err(UNSUPPORTED));

    // RFC 8446:3913–3916: no RSASSA-PKCS1-v1_5 or SHA-1 CertificateVerify.
    // Bertie accepts only its own scheme, so it rejects these (stricter).
    for algorithm in [0x0201, 0x0203, 0x0401, 0x0501, 0x0601] {
        let wire = cv(algorithm, &rfc_signature());
        let m = spec::read_certificate_verify(&wire).expect("reads");
        assert!(!spec::certificate_verify_must_reject(&m));
        assert!(!spec::certificate_verify_well_formed(&m));
        assert!(bertie_cv(&RSA, &wire).is_err());
    }
}

/// Bertie rejects messages the spec accepts where the check needs state
/// (scheme offered, signature valid): stricter than one message requires.
#[test]
fn bertie_is_stricter_on_state_dependent_checks() {
    // A scheme other than the negotiated one.
    let wire = cv(0x0403, &rfc_signature());
    assert!(!cv_spec_rejects(&wire));
    assert!(bertie_cv(&RSA, &wire).is_err());
    // An ECDSA signature that is not DER.
    let wire = cv(0x0403, &hex("3006020101020101ff"));
    assert!(!cv_spec_rejects(&wire));
    assert!(bertie_cv(&ECDSA, &wire).is_err());
    // Ed25519 is not supported for CertificateVerify.
    let wire = cv(0x0807, &[0; 64]);
    assert!(!cv_spec_rejects(&wire));
    assert!(bertie_cv(&ED25519, &wire).is_err());
}

/// On every variant bertie accepts, it returns the field the spec reads. The
/// spec also accepts the variants bertie rejects as unoffered extensions
/// (#111, stricter).
#[test]
fn accepted_variants_return_spec_fields() {
    let cert = rfc_cert();
    let second = hex("3003020101");
    let certificates = [
        // A chain of two entries: bertie returns the first.
        certificate(&[], &concat(&[&entry(&cert, &[]), &entry(&second, &[])])),
        // A one-byte certificate.
        certificate(&[], &entry(&hex("30"), &[])),
    ];
    for wire in certificates {
        let m = spec::read_certificate(&wire).expect("reads");
        assert!(!spec::certificate_must_reject(&m));
        let first = spec::first_cert_data(&m.entries)
            .expect("first entry")
            .to_vec();
        assert_eq!(bertie_certificate(&wire), Ok(first));
    }
    // status_request and SCT envelopes on the first entry: bertie offers
    // neither, so it rejects any entry extension.
    let wire = certificate(&[], &entry(&cert, &extensions(&[(5, "0102"), (18, "")])));
    let m = spec::read_certificate(&wire).expect("reads");
    assert!(!spec::certificate_must_reject(&m));
    assert_eq!(bertie_certificate(&wire), Err(UNSUPPORTED));

    assert!(!ee_spec_rejects(&ee(&[])));
    assert_eq!(bertie_ee(&ee(&[])), Ok(()));
    // Unknown (0xfe0d) and ALPN (16) extensions: unoffered, so bertie rejects.
    let wire = ee(&extensions(&[(0xfe0d, "0102"), (16, "0003026832")]));
    assert!(!ee_spec_rejects(&wire));
    assert_eq!(bertie_ee(&wire), Err(UNSUPPORTED));

    for signature in [vec![], vec![7; 300]] {
        let wire = cv(0x0804, &signature);
        let m = spec::read_certificate_verify(&wire).expect("reads");
        assert_eq!(bertie_cv(&RSA, &wire), Ok(m.signature));
    }

    for verify_data in [vec![], vec![9; 48]] {
        let wire = handshake(20, &verify_data);
        let m = spec::read_finished(&wire).expect("reads");
        assert_eq!(bertie_finished(&wire), Ok(m.verify_data));
    }
}

// ---- Serializers (runtime form of the M2 contracts) ----

#[test]
fn serializers_write_well_formed_messages() {
    let wire = encrypted_extensions(&RSA)
        .expect("EE")
        .to_bytes()
        .declassify();
    let m = spec::read_encrypted_extensions(&wire).expect("reads");
    assert!(spec::encrypted_extensions_well_formed(&m) && m.extensions.is_empty());

    let cert = rfc_cert();
    let wire = server_certificate(&RSA, &Bytes::from_slice(&cert))
        .expect("Certificate")
        .to_bytes()
        .declassify();
    let m = spec::read_certificate(&wire).expect("reads");
    assert!(spec::certificate_well_formed(&m));
    assert_eq!(m.entries, entry(&cert, &[]));

    let signature = rfc_signature();
    let wire = certificate_verify(&RSA, &Bytes::from_slice(&signature))
        .expect("CV")
        .to_bytes()
        .declassify();
    assert_eq!(wire, hex(RFC8448_CERTIFICATE_VERIFY));
    let m = spec::read_certificate_verify(&wire).expect("reads");
    assert!(spec::certificate_verify_well_formed(&m));
    assert_eq!((m.algorithm, m.signature), (0x0804, signature));

    // ECDSA: the spec's signature field is the DER encoding of the input.
    let raw = hex(ECDSA_RAW);
    let wire = certificate_verify(&ECDSA, &Bytes::from_slice(&raw))
        .expect("CV")
        .to_bytes()
        .declassify();
    assert_eq!(wire, hex(RFC8448_ECDSA_CERTIFICATE_VERIFY));
    let m = spec::read_certificate_verify(&wire).expect("reads");
    assert_eq!(m.algorithm, 0x0403);
    assert_eq!(der::decode_ecdsa_signature(&m.signature), Ok(raw.clone()));

    assert_eq!(
        certificate_verify(&ED25519, &Bytes::from_slice(&[0; 64])).err(),
        Some(UNSUPPORTED_ALGORITHM)
    );

    let vd = hex("9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718");
    let wire = finished(&Bytes::from_slice(&vd))
        .expect("Finished")
        .to_bytes()
        .declassify();
    assert_eq!(wire, hex(RFC8448_SERVER_FINISHED));
    let m = spec::read_finished(&wire).expect("reads");
    assert_eq!(m.verify_data, vd);
}
