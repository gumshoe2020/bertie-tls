//! ML-DSA-65 server authentication (issue #122, D3): the bertie client
//! rejects a CertificateVerify whose ML-DSA-65 signature has one bit flipped.
//!
//! The flip is made in the plaintext of the server flight, which is then
//! encrypted again under the server's handshake keys, so the record decrypts
//! and the client's signature check is what rejects it. The positive and
//! configuration-mismatch handshakes are in `tests/test_tls13api.rs`.
//!
//! A child module of tls13handshake, so that it reaches `server_init` and the
//! record layer.

use super::*;
use crate::std::vec::Vec;
use crate::tls13api::Client;
use crate::tls13crypto::SHA256_Chacha20Poly1305_MlDsa65_X25519MlKem768 as MLDSA65;

/// RFC 9881 Appendix C.3 certificate and the Appendix C.1 seed of its key.
const CERT: &[u8] = include_bytes!("../tests/assets/mldsa65-rfc9881/certificate.bin");
const SEED: &[u8] = include_bytes!("../tests/assets/mldsa65-rfc9881/seed.bin");

/// CertificateVerify: 4-byte handshake header, 2-byte scheme, 2-byte length.
const SIGNATURE_AT: usize = 8;
const SIGNATURE_LEN: usize = 3309;

fn hd(m: &[u8]) -> HandshakeData {
    HandshakeData(Bytes::from_slice(m))
}

fn plain_handshake_record(m: &HandshakeData) -> Bytes {
    let fragment = m.to_bytes().declassify();
    let n = fragment.len();
    Bytes::from_slice(&[&[22, 3, 3, (n >> 8) as u8, n as u8], fragment.as_slice()].concat())
}

/// A bertie client and server handshake up to the server flight. The
/// flight's CertificateVerify signature has bit `flip % 8` of byte `flip / 8`
/// flipped, if given. Returns the client's verdict on the flight.
fn client_reads_flight(flip: Option<usize>) -> Result<Option<Bytes>, TLSError> {
    let mut rng = rand::rng();
    let (mut cks, mut sks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
    let name = Bytes::from_slice(b"localhost");
    let db = ServerDB::new(
        name.clone(),
        Bytes::from_slice(CERT),
        Bytes::from_slice(SEED),
        None,
    );
    let (ch, client) = Client::connect(MLDSA65, &name, None, None, &mut rng, &mut cks).unwrap();
    let ch = hd(&ch.declassify()[5..]);
    let (sh, flight, _, server_hs, _, _) =
        server_init(MLDSA65, &ch, db, &mut rng, &mut sks).unwrap();
    let (_, client) = client
        .read_handshake(&plain_handshake_record(&sh), &mut cks)
        .unwrap();

    let mut messages = Vec::new();
    let mut rest = flight;
    for _ in 0..4 {
        let (m, r) = rest.next_handshake_message().unwrap();
        messages.push(m.to_bytes().declassify());
        rest = r;
    }
    let cv = &mut messages[2];
    assert_eq!((cv[0], &cv[4..6]), (15, &[0x09, 0x05][..]));
    assert_eq!(cv.len(), SIGNATURE_AT + SIGNATURE_LEN);
    if let Some(bit) = flip {
        cv[SIGNATURE_AT + bit / 8] ^= 1 << (bit % 8);
    }
    let (record, _) = encrypt_handshake(hd(&messages.concat()), 0, server_hs).unwrap();
    client
        .read_handshake(&record, &mut cks)
        .map(|(finished, _)| finished)
}

#[test]
fn untouched_flight_is_accepted() {
    assert!(client_reads_flight(None).unwrap().is_some());
}

#[test]
fn flipped_signature_bit_is_rejected() {
    for bit in [0, 8 * SIGNATURE_LEN / 2 + 3, 8 * SIGNATURE_LEN - 1] {
        assert_eq!(client_reads_flight(Some(bit)), Err(INVALID_SIGNATURE));
    }
}
