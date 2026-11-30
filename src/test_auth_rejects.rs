//! Receive-path rejects for the RFC 8446 EncryptedExtensions and Certificate
//! deviations found by the P3b audit, and the empty-certificate sender check.
//!
//! Every message is the RFC 8448 §3 EncryptedExtensions or Certificate with
//! one minimal change; case names follow the audit. Bertie must return `Err`.

use std::vec::Vec;

use crate::tls13crypto::{AeadAlgorithm, Algorithms, HashAlgorithm, KemScheme, SignatureScheme};
use crate::tls13formats::{
    handshake_data::HandshakeData, parse_encrypted_extensions, parse_server_certificate,
    server_certificate,
};
use crate::tls13utils::Bytes;

/// The RFC 8448 §3 configuration.
const ALGORITHMS: Algorithms = Algorithms {
    hash: HashAlgorithm::SHA256,
    aead: AeadAlgorithm::Aes128Gcm,
    signature: SignatureScheme::RsaPssRsaSha256,
    kem: KemScheme::X25519,
    psk_mode: false,
    zero_rtt: false,
};

// RFC 8448 §3 messages, byte for byte.
const RFC8448_ENCRYPTED_EXTENSIONS: &str = concat!(
    "080000240022000a00140012001d00170018001901000101010201030104001c",
    "0002400100000000",
);

const RFC8448_CERTIFICATE: &str = concat!(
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

/// The RFC 8448 §3 supported_groups extension_data (a NamedGroupList).
const RFC8448_GROUPS: &str = "0012001d00170018001901000101010201030104";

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

fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    prefixed(2, body)
}

fn u24_prefixed(body: &[u8]) -> Vec<u8> {
    prefixed(3, body)
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A handshake message: type, uint24 length, body (RFC 8446 §4).
fn handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    concat(&[&[msg_type], &u24_prefixed(body)])
}

/// Extension envelopes (RFC 8446 §4.2), each `(type, hex data)`.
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

/// A server Certificate with an empty certificate_request_context.
fn certificate(entries: &[u8]) -> Vec<u8> {
    handshake(11, &concat(&[&[0], &u24_prefixed(entries)]))
}

/// The RFC 8448 §3 EncryptedExtensions list: supported_groups,
/// record_size_limit and an empty server_name.
fn rfc_ee_list() -> Vec<u8> {
    extensions(&[(10, RFC8448_GROUPS), (28, "4001"), (0, "")])
}

/// The RFC 8448 §3 list without record_size_limit (28), which bertie does not
/// offer. The forbidden-extension cases add to this list, so that each fails
/// only because of the extension it adds.
pub(crate) fn offered_ee_list() -> Vec<u8> {
    extensions(&[(10, RFC8448_GROUPS), (0, "")])
}

/// The RFC 8448 §3 end-entity certificate (cert_data, 432 bytes).
fn rfc_cert() -> Vec<u8> {
    hex(RFC8448_CERTIFICATE)[11..11 + 0x1b0].to_vec()
}

fn message(wire: &[u8]) -> HandshakeData {
    HandshakeData::from(Bytes::from_slice(wire))
}

fn bertie_ee(wire: &[u8]) -> bool {
    parse_encrypted_extensions(&ALGORITHMS, &message(wire)).is_ok()
}

fn bertie_certificate(wire: &[u8]) -> Option<Vec<u8>> {
    parse_server_certificate(&message(wire))
        .ok()
        .map(|c| c.declassify())
}

fn with_byte(mut wire: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
    wire[index] = value;
    wire
}

fn pushed(mut wire: Vec<u8>, byte: u8) -> Vec<u8> {
    wire.push(byte);
    wire
}

macro_rules! ee_rejects {
    ($name:ident, $wire:expr) => {
        #[test]
        fn $name() {
            let wire: Vec<u8> = $wire;
            assert!(!bertie_ee(&wire), "bertie accepts a malformed EE");
        }
    };
}

macro_rules! certificate_rejects {
    ($name:ident, $wire:expr) => {
        #[test]
        fn $name() {
            let wire: Vec<u8> = $wire;
            assert_eq!(bertie_certificate(&wire), None, "bertie accepts it");
        }
    };
}

// ---- Builders and positive controls ----

#[test]
fn builders_reproduce_rfc8448_messages() {
    assert_eq!(ee(&rfc_ee_list()), hex(RFC8448_ENCRYPTED_EXTENSIONS));
    assert_eq!(
        certificate(&entry(&rfc_cert(), &[])),
        hex(RFC8448_CERTIFICATE)
    );
}

/// RFC 8448's client offered record_size_limit (28); bertie's does not, so it
/// must abort on 28 in EncryptedExtensions (RFC 8446 §4.2).
#[test]
fn rfc8448_encrypted_extensions_rejects_record_size_limit() {
    assert!(!bertie_ee(&hex(RFC8448_ENCRYPTED_EXTENSIONS)));
}

#[test]
fn rfc8448_encrypted_extensions_without_record_size_limit_parses() {
    assert!(bertie_ee(&ee(&offered_ee_list())));
}

#[test]
fn rfc8448_certificate_parses() {
    assert_eq!(
        bertie_certificate(&hex(RFC8448_CERTIFICATE)),
        Some(rfc_cert())
    );
}

#[test]
fn ee_with_empty_server_name_parses() {
    assert!(bertie_ee(&ee(&extensions(&[(0, "")]))));
}

#[test]
fn ee_with_supported_groups_parses() {
    assert!(bertie_ee(&ee(&extensions(&[(10, RFC8448_GROUPS)]))));
    assert!(bertie_ee(&ee(&extensions(&[(10, "0002001d")]))));
}

#[test]
fn certificate_with_two_entries_returns_first() {
    let second = hex("3003020101");
    let wire = certificate(&concat(&[&entry(&rfc_cert(), &[]), &entry(&second, &[])]));
    assert_eq!(bertie_certificate(&wire), Some(rfc_cert()));
}

// ---- Sender: cert_data<1..2^24-1> (RFC 8446 §4.4.2) ----

/// Runs under the default features (`defensive` on) and, in the explicit
/// `--no-default-features --features std` run, with `defensive` off.
#[test]
fn server_certificate_rejects_empty_cert() {
    assert!(server_certificate(&ALGORITHMS, &Bytes::new()).is_err());
    assert!(server_certificate(&ALGORITHMS, &Bytes::from_slice(&rfc_cert())).is_ok());
}

// ---- EncryptedExtensions (RFC 8446 §4.3.1) ----

ee_rejects!(ee_without_extensions_length, handshake(8, &[]));
ee_rejects!(
    ee_extensions_length_short,
    with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 5, 0x21)
);
ee_rejects!(
    ee_extensions_length_long,
    with_byte(hex(RFC8448_ENCRYPTED_EXTENSIONS), 5, 0x23)
);
ee_rejects!(
    ee_trailing_byte_after_extensions,
    handshake(8, &pushed(u16_prefixed(&rfc_ee_list()), 0))
);
ee_rejects!(ee_extension_data_longer_than_length, {
    // record_size_limit declares 1 byte but carries 2.
    ee(&concat(&[
        &extensions(&[(10, RFC8448_GROUPS)]),
        &hex("001c0001"),
        &hex("4001"),
        &extensions(&[(0, "")]),
    ]))
});
ee_rejects!(ee_extension_data_shorter_than_length, {
    // The last extension (server_name) declares 1 byte and has none.
    ee(&concat(&[
        &extensions(&[(10, RFC8448_GROUPS), (28, "4001")]),
        &hex("00000001"),
    ]))
});
ee_rejects!(
    ee_contains_signature_algorithms,
    ee(&concat(&[
        &offered_ee_list(),
        &extensions(&[(13, "000408040403")])
    ]))
);
ee_rejects!(
    ee_contains_key_share,
    ee(&concat(&[
        &offered_ee_list(),
        &extensions(&[(51, "001d00020102")])
    ]))
);
ee_rejects!(
    ee_contains_pre_shared_key,
    ee(&concat(&[&offered_ee_list(), &extensions(&[(41, "0000")])]))
);
ee_rejects!(
    ee_contains_psk_key_exchange_modes,
    ee(&concat(&[&offered_ee_list(), &extensions(&[(45, "0101")])]))
);
ee_rejects!(
    ee_contains_supported_versions,
    ee(&concat(&[&offered_ee_list(), &extensions(&[(43, "0304")])]))
);
ee_rejects!(
    ee_contains_record_size_limit,
    ee(&extensions(&[(28, "4001")]))
);

// ---- Certificate (RFC 8446 §4.4.2) ----

certificate_rejects!(cert_zero_length_cert_data, certificate(&entry(&[], &[])));
certificate_rejects!(cert_entry_extensions_length_short, {
    // status_request (5) with empty data, but the block length says 3 of
    // the 4 bytes: a cut envelope and one byte left over in the list.
    certificate(&concat(&[
        &u24_prefixed(&rfc_cert()),
        &hex("0003"),
        &hex("00050000"),
    ]))
});
certificate_rejects!(
    cert_entry_extension_data_overruns_block,
    certificate(&entry(&rfc_cert(), &hex("00050002")))
);
certificate_rejects!(
    cert_second_entry_truncated,
    certificate(&concat(&[&entry(&rfc_cert(), &[]), &hex("000010")]))
);
certificate_rejects!(
    cert_second_entry_zero_length_cert_data,
    certificate(&concat(&[&entry(&rfc_cert(), &[]), &entry(&[], &[])]))
);
certificate_rejects!(
    cert_entry_contains_server_name,
    certificate(&entry(&rfc_cert(), &extensions(&[(0, "")])))
);
certificate_rejects!(
    cert_entry_contains_key_share,
    certificate(&entry(&rfc_cert(), &extensions(&[(51, "001d00020102")])))
);
certificate_rejects!(
    cert_second_entry_contains_supported_groups,
    certificate(&concat(&[
        &entry(&rfc_cert(), &[]),
        &entry(&rfc_cert(), &extensions(&[(10, "0002001d")])),
    ]))
);
