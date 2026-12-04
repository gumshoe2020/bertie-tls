#![allow(non_upper_case_globals)]
#![allow(dead_code)]

// These are the sample TLS 1.3 traces taken from RFC 8448

use bertie_tls::{
    server::ServerDB,
    test_utils::TestRng,
    tls13crypto::{
        AeadAlgorithm, Algorithms, HashAlgorithm, KemScheme, SignatureKey, SignatureScheme,
    },
    tls13utils::{eq, random_bytes, AppData, Bytes, PARSE_FAILED},
    Client, Server, TLSkeyscheduler,
};

fn load_hex(s: &str) -> Bytes {
    let s_no_ws: String = s.split_whitespace().collect();
    Bytes::from_hex(&s_no_ws)
}

// ECDH keys

const client_x25519_priv: &str = "49 af 42 ba 7f 79 94 85 2d 71 3e f2 78
4b cb ca a7 91 1d e2 6a dc 56 42 cb 63 45 40 e7 ea 50 05";

const client_x25519_pub: &str = "99 38 1d e5 60 e4 bd 43 d2 3d 8e 43 5a 7d
ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a af 2c";

const server_x25519_priv: &str = "b1 58 0e ea df 6d d5 89 b8 ef 4f 2d 56
52 57 8c c8 10 e9 98 01 91 ec 8d 05 83 08 ce a2 16 a2 1e";

const server_x25519_pub: &str = "c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6
72 e1 56 d6 cc 25 3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f";

// Cert and Key
const ECDSA_P256_SHA256_CERT: [u8; 522] = [
    0x30, 0x82, 0x02, 0x06, 0x30, 0x82, 0x01, 0xAC, 0x02, 0x09, 0x00, 0xD1, 0xA2, 0xE4, 0xD5, 0x78,
    0x05, 0x08, 0x61, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30,
    0x81, 0x8A, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x44, 0x45, 0x31,
    0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x06, 0x42, 0x65, 0x72, 0x6C, 0x69, 0x6E,
    0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x06, 0x42, 0x65, 0x72, 0x6C, 0x69,
    0x6E, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07, 0x68, 0x61, 0x63, 0x73,
    0x70, 0x65, 0x63, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x06, 0x62, 0x65,
    0x72, 0x74, 0x69, 0x65, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0E, 0x62,
    0x65, 0x72, 0x74, 0x69, 0x65, 0x2E, 0x68, 0x61, 0x63, 0x73, 0x70, 0x65, 0x63, 0x31, 0x1D, 0x30,
    0x1B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x0E, 0x62, 0x65,
    0x72, 0x74, 0x69, 0x65, 0x40, 0x68, 0x61, 0x63, 0x73, 0x70, 0x65, 0x63, 0x30, 0x1E, 0x17, 0x0D,
    0x32, 0x31, 0x30, 0x34, 0x32, 0x39, 0x31, 0x31, 0x34, 0x37, 0x34, 0x35, 0x5A, 0x17, 0x0D, 0x33,
    0x31, 0x30, 0x34, 0x32, 0x37, 0x31, 0x31, 0x34, 0x37, 0x34, 0x35, 0x5A, 0x30, 0x81, 0x8A, 0x31,
    0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x44, 0x45, 0x31, 0x0F, 0x30, 0x0D,
    0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x06, 0x42, 0x65, 0x72, 0x6C, 0x69, 0x6E, 0x31, 0x0F, 0x30,
    0x0D, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x06, 0x42, 0x65, 0x72, 0x6C, 0x69, 0x6E, 0x31, 0x10,
    0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07, 0x68, 0x61, 0x63, 0x73, 0x70, 0x65, 0x63,
    0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x06, 0x62, 0x65, 0x72, 0x74, 0x69,
    0x65, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0E, 0x62, 0x65, 0x72, 0x74,
    0x69, 0x65, 0x2E, 0x68, 0x61, 0x63, 0x73, 0x70, 0x65, 0x63, 0x31, 0x1D, 0x30, 0x1B, 0x06, 0x09,
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x0E, 0x62, 0x65, 0x72, 0x74, 0x69,
    0x65, 0x40, 0x68, 0x61, 0x63, 0x73, 0x70, 0x65, 0x63, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xD8, 0xE0, 0x74, 0xF7, 0xCB, 0xEF, 0x19, 0xC7, 0x56, 0xA4, 0x52, 0x59,
    0x0C, 0x02, 0x70, 0xCC, 0x9B, 0xFC, 0x45, 0x8D, 0x73, 0x28, 0x39, 0x1D, 0x3B, 0xF5, 0x26, 0x17,
    0x8B, 0x0D, 0x25, 0x04, 0x91, 0xE8, 0xC8, 0x72, 0x22, 0x59, 0x9A, 0x2C, 0xBB, 0x26, 0x31, 0xB1,
    0xCC, 0x6B, 0x6F, 0x5A, 0x10, 0xD9, 0x7D, 0xD7, 0x86, 0x56, 0xFB, 0x89, 0x39, 0x9E, 0x0A, 0x91,
    0x9F, 0x35, 0x81, 0xE7, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xA1, 0x81, 0xB3, 0xD6, 0x8C, 0x9F, 0x62, 0x66,
    0xC6, 0xB7, 0x3F, 0x26, 0xE7, 0xFD, 0x88, 0xF9, 0x4B, 0xD8, 0x15, 0xD1, 0x45, 0xC7, 0x66, 0x69,
    0x40, 0xC2, 0x55, 0x21, 0x84, 0x9F, 0xE6, 0x8C, 0x02, 0x20, 0x10, 0x7E, 0xEF, 0xF3, 0x1D, 0x58,
    0x32, 0x6E, 0xF7, 0xCB, 0x0A, 0x47, 0xF2, 0xBA, 0xEB, 0xBC, 0xB7, 0x8F, 0x46, 0x56, 0xF1, 0x5B,
    0xCC, 0x2E, 0xD5, 0xB3, 0xC4, 0x0F, 0x5B, 0x22, 0xBD, 0x02,
];
const ECDSA_P256_SHA256_Key: [u8; 32] = [
    0xA6, 0xDE, 0x48, 0x21, 0x0E, 0x56, 0x12, 0xDD, 0x95, 0x3A, 0x91, 0x4E, 0x9F, 0x56, 0xC3, 0xA2,
    0xDB, 0x7A, 0x36, 0x20, 0x08, 0xE9, 0x52, 0xEE, 0xDB, 0xCE, 0xAC, 0x3B, 0x26, 0xF9, 0x20, 0xBD,
];

const TLS_AES_128_GCM_SHA256_X25519_RSA: Algorithms = Algorithms::new(
    HashAlgorithm::SHA256,
    AeadAlgorithm::Aes128Gcm,
    SignatureScheme::RsaPssRsaSha256,
    KemScheme::X25519,
    false,
    false,
);

const TLS_AES_128_GCM_SHA256_X25519: Algorithms = Algorithms::new(
    HashAlgorithm::SHA256,
    AeadAlgorithm::Aes128Gcm,
    SignatureScheme::EcdsaSecp256r1Sha256,
    KemScheme::X25519,
    false,
    false,
);
const TLS_CHACHA20_POLY1305_SHA256_X25519: Algorithms = Algorithms::new(
    HashAlgorithm::SHA256,
    AeadAlgorithm::Chacha20Poly1305,
    SignatureScheme::EcdsaSecp256r1Sha256,
    KemScheme::X25519,
    false,
    false,
);

const TLS_WITH_PSK_CHACHA20_POLY1305_SHA256_X25519: Algorithms = Algorithms::new(
    HashAlgorithm::SHA256,
    AeadAlgorithm::Chacha20Poly1305,
    SignatureScheme::EcdsaSecp256r1Sha256,
    KemScheme::X25519,
    true,
    true,
);

#[test]
fn test_full_round_trip() {
    if !cfg!(all(
        feature = "sha256",
        feature = "chacha20poly1305",
        feature = "ecdsa-p256",
        feature = "x25519"
    )) {
        let mut rng = rand::rng();
        let mut ks = TLSkeyscheduler::new();
        assert!(Client::connect(
            TLS_CHACHA20_POLY1305_SHA256_X25519,
            &Bytes::from(b"localhost"),
            None,
            None,
            &mut rng,
            &mut ks
        )
        .is_err());
        return;
    }
    let cr = random_bytes(32);
    let x = cr.concat(load_hex(client_x25519_priv));
    let mut client_rng = TestRng::new(x.declassify());
    let server_name = load_hex("6c 6f 63 61 6c 68 6f 73 74");
    let sr = random_bytes(64);
    let y = load_hex(server_x25519_priv);
    let ent_s = sr.concat(y);
    let mut server_rng = TestRng::new(ent_s.declassify());

    let db = ServerDB::new(
        server_name.clone(),
        Bytes::from(&ECDSA_P256_SHA256_CERT),
        SignatureKey::from(&ECDSA_P256_SHA256_Key),
        None,
    );

    let mut b = true;
    const ciphersuite: Algorithms = TLS_CHACHA20_POLY1305_SHA256_X25519;

    let mut client_ks: TLSkeyscheduler = TLSkeyscheduler::new();

    let mut server_ks: TLSkeyscheduler = TLSkeyscheduler::new();

    match Client::connect(
        ciphersuite,
        &server_name,
        None,
        None,
        &mut client_rng,
        &mut client_ks,
    ) {
        Err(x) => {
            println!("Client0 Error {}", x);
            b = false;
        }
        Ok((client_hello, client)) => {
            println!("Client0 Complete {}", server_rng.raw().len());
            match Server::accept(
                ciphersuite,
                db,
                &client_hello,
                &mut server_rng,
                &mut server_ks,
            ) {
                Err(x) => {
                    println!("ServerInit Error {}", x);
                    b = false;
                }
                Ok((sh, sf, server)) => {
                    println!("Server0 Complete");
                    match client.read_handshake(&sh, &mut client_ks) {
                        Err(x) => {
                            println!("ServerHello Error {}", x);
                            b = false;
                        }
                        Ok((Some(_), _)) => {
                            println!("ServerHello State Error");
                            b = false;
                        }
                        Ok((None, client_state)) => match client_state
                            .read_handshake(&sf, &mut client_ks)
                        {
                            Err(x) => {
                                println!("ClientFinish Error {}", x);
                                b = false;
                            }
                            Ok((None, _)) => {
                                println!("ClientFinish State Error");
                                b = false;
                            }
                            Ok((Some(cf), client)) => {
                                println!("Client Complete");
                                match server.read_handshake(&cf, &mut server_ks) {
                                    Err(x) => {
                                        println!("Server1 Error {}", x);
                                        b = false;
                                    }
                                    Ok(server) => {
                                        println!("Server Complete");

                                        // Send data from client to server.
                                        let data = Bytes::from(b"Hello server, here is the client");
                                        let (ap, client) =
                                            client.write(AppData::new(data.clone())).unwrap();
                                        let (apo, server) = server.read(&ap).unwrap();
                                        assert!(eq(&data, apo.unwrap().as_raw()));

                                        // Send data from server to client.
                                        let data =
                                            Bytes::from(b"Hello client, here is the server.");
                                        let (ap, server) =
                                            server.write(AppData::new(data.clone())).unwrap();
                                        let (application_data, client) = client.read(&ap).unwrap();
                                        assert!(eq(&data, application_data.unwrap().as_raw()));

                                        // Close with an encrypted close_notify: an
                                        // application_data record carrying a 2-byte
                                        // alert, 1 content-type byte and a 16-byte tag.
                                        let alert = server.close_notify().unwrap().declassify();
                                        assert_eq!(alert.len(), 5 + 2 + 1 + 16);
                                        assert_eq!(alert[..5], [23, 3, 3, 0, 19]);
                                        // The client decrypts it and rejects the alert
                                        // content type, rather than failing decryption.
                                        assert_eq!(
                                            client.read(&alert.into()).err(),
                                            Some(PARSE_FAILED)
                                        );
                                    }
                                }
                            }
                        },
                    }
                }
            }
        }
    }
    assert!(b);
}

#[test]
fn test_full_round_trip_with_psk() {
    // Resumption is deliberately unsupported by our maintained server.
    let mut rng = rand::rng();
    let mut ks = TLSkeyscheduler::new();
    assert!(Client::connect(
        TLS_WITH_PSK_CHACHA20_POLY1305_SHA256_X25519,
        &Bytes::from(b"localhost"),
        Some(random_bytes(32)),
        Some(random_bytes(32)),
        &mut rng,
        &mut ks
    )
    .is_err());
}

#[test]
fn removed_configurations_fail_cleanly() {
    let base = TLS_CHACHA20_POLY1305_SHA256_X25519;
    for algs in [
        TLS_AES_128_GCM_SHA256_X25519_RSA,
        TLS_AES_128_GCM_SHA256_X25519,
        Algorithms::new(
            HashAlgorithm::SHA384,
            AeadAlgorithm::Aes256Gcm,
            SignatureScheme::EcdsaSecp256r1Sha256,
            KemScheme::X25519,
            false,
            false,
        ),
        #[cfg(not(feature = "rsa"))]
        Algorithms::new(
            base.hash(),
            base.aead(),
            SignatureScheme::RsaPssRsaSha256,
            base.kem(),
            false,
            false,
        ),
        Algorithms::new(
            base.hash(),
            base.aead(),
            SignatureScheme::ED25519,
            base.kem(),
            false,
            false,
        ),
        Algorithms::new(
            base.hash(),
            base.aead(),
            base.signature(),
            KemScheme::X448,
            false,
            false,
        ),
        TLS_WITH_PSK_CHACHA20_POLY1305_SHA256_X25519,
    ] {
        let mut rng = rand::rng();
        let mut ks = TLSkeyscheduler::new();
        assert!(Client::connect(
            algs,
            &Bytes::from(b"localhost"),
            None,
            None,
            &mut rng,
            &mut ks
        )
        .is_err());
        let db = ServerDB::new(
            Bytes::from(b"localhost"),
            Bytes::from(&ECDSA_P256_SHA256_CERT),
            SignatureKey::from(&ECDSA_P256_SHA256_Key),
            None,
        );
        assert!(
            Server::accept(algs, db, &Bytes::from([22, 3, 3, 0, 0]), &mut rng, &mut ks).is_err()
        );
    }
}

#[test]
fn removed_wire_offers_fail_cleanly() {
    if !cfg!(all(
        feature = "sha256",
        feature = "chacha20poly1305",
        feature = "ecdsa-p256",
        feature = "x25519"
    )) {
        let mut rng = rand::rng();
        let mut ks = TLSkeyscheduler::new();
        assert!(Client::connect(
            TLS_CHACHA20_POLY1305_SHA256_X25519,
            &Bytes::from(b"localhost"),
            None,
            None,
            &mut rng,
            &mut ks
        )
        .is_err());
        return;
    }
    let algs = TLS_CHACHA20_POLY1305_SHA256_X25519;
    let mut rng = rand::rng();
    let mut ks = TLSkeyscheduler::new();
    let (hello, _) = Client::connect(
        algs,
        &Bytes::from(b"localhost"),
        None,
        None,
        &mut rng,
        &mut ks,
    )
    .unwrap();
    let original = hello.declassify();
    // TLS record + handshake header + legacy_version + random + session id.
    let suites_len_at = 44 + usize::from(original[43]);
    let suites_len = usize::from(u16::from_be_bytes([
        original[suites_len_at],
        original[suites_len_at + 1],
    ]));
    let compression_at = suites_len_at + 2 + suites_len;
    let extensions_at = compression_at + 1 + usize::from(original[compression_at]) + 2;
    // None changes the suite; the other cases replace only signature/group offers.
    for (extension, replacement) in [
        (None, [0x13, 0x01]),
        (Some(13u16), [8, 4]),
        (Some(13), [8, 7]),
        (Some(10), [0, 30]),
        (Some(51), [0, 30]),
    ] {
        let mut wire = original.clone();
        if let Some(wanted) = extension {
            let mut pos = extensions_at;
            let mut changed = false;
            while pos < wire.len() {
                let kind = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                let len = usize::from(u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]));
                if kind == wanted {
                    // Each generated list has exactly one entry; its list length stays unchanged.
                    wire[pos + 6..pos + 8].copy_from_slice(&replacement);
                    changed = true;
                    break;
                }
                pos += 4 + len;
            }
            assert!(changed, "missing generated extension {wanted}");
        } else {
            wire[suites_len_at + 2..suites_len_at + 4].copy_from_slice(&replacement);
        }
        let db = ServerDB::new(
            Bytes::from(b"localhost"),
            Bytes::from(&ECDSA_P256_SHA256_CERT),
            SignatureKey::from(&ECDSA_P256_SHA256_Key),
            None,
        );
        let mut server_ks = TLSkeyscheduler::new();
        assert!(Server::accept(algs, db, &wire.into(), &mut rng, &mut server_ks).is_err());
    }
}

#[test]
fn bytes_declassify_preserves_values_and_order() {
    for input in [Vec::new(), (0u8..=255).collect(), vec![255, 0, 128, 1, 255]] {
        let bytes = Bytes::from(input.as_slice());
        assert_eq!(bytes.declassify(), input);
        assert_eq!(bytes.declassify(), input);
    }
}

/// ML-DSA-65 server authentication (issue #122, D3): bertie client and server
/// with `SHA256_Chacha20Poly1305_MlDsa65_X25519MlKem768`, keys passed in
/// directly. The key is the RFC 9881 Appendix C.1 seed, which generates the
/// C.2 public key (checked in `tls13crypto::mldsa65_tests`), and the
/// certificate is the C.3 self-signed ML-DSA-65 certificate.
#[cfg(all(
    feature = "mldsa65",
    feature = "mlkem768",
    feature = "sha256",
    feature = "chacha20poly1305"
))]
mod mldsa65 {
    use super::*;
    use bertie_tls::tls13crypto::SHA256_Chacha20Poly1305_MlDsa65_X25519MlKem768 as MLDSA65;
    use bertie_tls::tls13utils::{TLSError, UNSUPPORTED_ALGORITHM};

    const CERT: &[u8] = include_bytes!("assets/mldsa65-rfc9881/certificate.bin");
    const SEED: &[u8] = include_bytes!("assets/mldsa65-rfc9881/seed.bin");

    /// The step at which a handshake stopped.
    #[derive(Debug, PartialEq)]
    enum Failure {
        ClientHello(TLSError),
        ServerAccept(TLSError),
        ClientServerHello(TLSError),
        ClientServerFlight(TLSError),
        ServerClientFinished(TLSError),
        Unexpected(&'static str),
    }

    /// Runs a full handshake between a bertie client and server that both use
    /// `algs`, the server holding `cert` and `key`. Returns the connected
    /// endpoints and the size of the server's encrypted flight.
    fn handshake(
        algs: Algorithms,
        cert: &[u8],
        key: &[u8],
    ) -> Result<(Client, Server, usize), Failure> {
        let mut rng = rand::rng();
        let (mut client_ks, mut server_ks) = (TLSkeyscheduler::new(), TLSkeyscheduler::new());
        let server_name = Bytes::from(b"localhost");
        let db = ServerDB::new(
            server_name.clone(),
            Bytes::from(cert),
            SignatureKey::from(key),
            None,
        );
        let (client_hello, client) =
            Client::connect(algs, &server_name, None, None, &mut rng, &mut client_ks)
                .map_err(Failure::ClientHello)?;
        let (sh, sf, server) = Server::accept(algs, db, &client_hello, &mut rng, &mut server_ks)
            .map_err(Failure::ServerAccept)?;
        let client = match client.read_handshake(&sh, &mut client_ks) {
            Ok((None, client)) => client,
            Ok(_) => return Err(Failure::Unexpected("message after ServerHello")),
            Err(e) => return Err(Failure::ClientServerHello(e)),
        };
        let (cf, client) = match client.read_handshake(&sf, &mut client_ks) {
            Ok((Some(cf), client)) => (cf, client),
            Ok(_) => return Err(Failure::Unexpected("no client Finished")),
            Err(e) => return Err(Failure::ClientServerFlight(e)),
        };
        let server = server
            .read_handshake(&cf, &mut server_ks)
            .map_err(Failure::ServerClientFinished)?;
        Ok((client, server, sf.declassify().len()))
    }

    #[test]
    fn handshake_completes_and_application_data_round_trips() {
        let (client, server, flight_len) = handshake(MLDSA65, CERT, SEED).unwrap();

        // Design 4.10: the encrypted server flight (EncryptedExtensions,
        // Certificate, CertificateVerify, Finished) is one record whose
        // plaintext fits the 2^14-byte limit (RFC 8446 §5.1, §5.2): the
        // ciphertext adds the inner content type and the 16-byte tag.
        let plaintext_len = flight_len - 5 - 1 - 16;
        assert!(plaintext_len <= 1 << 14, "{plaintext_len}");

        let data = Bytes::from(b"Hello server, here is the client");
        let (ap, client) = client.write(AppData::new(data.clone())).unwrap();
        let (received, server) = server.read(&ap).unwrap();
        assert!(eq(&data, received.unwrap().as_raw()));

        let data = Bytes::from(b"Hello client, here is the server.");
        let (ap, _server) = server.write(AppData::new(data.clone())).unwrap();
        let (received, _client) = client.read(&ap).unwrap();
        assert!(eq(&data, received.unwrap().as_raw()));
    }

    /// The client rejects the server flight when the certificate's key type
    /// is not the negotiated signature scheme's: `verify` has no arm for the
    /// pair (design 4.4).
    fn assert_client_rejects_flight(algs: Algorithms, cert: &[u8], key: &[u8]) {
        match handshake(algs, cert, key) {
            Err(failure) => assert_eq!(failure, Failure::ClientServerFlight(UNSUPPORTED_ALGORITHM)),
            Ok(_) => panic!("handshake completed"),
        }
    }

    #[test]
    fn ecdsa_certificate_is_rejected_under_mldsa65() {
        // The server signs with ML-DSA-65 (the 32-byte P-256 key read as a
        // seed); the client finds an EC key in the certificate.
        assert_client_rejects_flight(MLDSA65, &ECDSA_P256_SHA256_CERT, &ECDSA_P256_SHA256_Key);
    }

    #[cfg(feature = "ecdsa-p256")]
    #[test]
    fn mldsa65_certificate_is_rejected_under_ecdsa() {
        // The server signs with ECDSA P-256 (the seed read as a scalar); the
        // client finds an ML-DSA-65 key in the certificate.
        let ecdsa = Algorithms::new(
            MLDSA65.hash(),
            MLDSA65.aead(),
            SignatureScheme::EcdsaSecp256r1Sha256,
            MLDSA65.kem(),
            false,
            false,
        );
        assert_client_rejects_flight(ecdsa, CERT, SEED);
    }
}
