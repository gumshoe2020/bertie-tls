use std::{
    eprintln,
    fs::File,
    io::{BufReader, Read, Write},
    net::TcpStream,
    string::ToString,
    vec,
    vec::Vec,
};

use rand::CryptoRng;

use crate::{
    server::ServerDB,
    tls13cert::{rsa_private_key, verification_key_from_cert},
    tls13crypto::{Algorithms, SignatureKey, SignatureScheme},
    tls13keyscheduler::key_schedule::*,
    tls13utils::{
        AppData, Bytes, INVALID_COMPRESSION_LIST, MISSING_KEY_SHARE, PARSE_FAILED,
        PROTOCOL_VERSION_ALERT, UNSUPPORTED_ALGORITHM,
    },
    Server,
};

#[cfg(feature = "mldsa65")]
use crate::tls13cert::{check_mldsa65_key_pair, mldsa65_private_key};
#[cfg(feature = "mldsa65")]
use libcrux_ml_dsa::ml_dsa_65::generate_key_pair;

use super::bertie_stream::{read_record, BertieError, BertieStream, TlsStream};

/// The server state.
///
/// It holds the stream, the TLS server state, an i/o buffer, and a database
/// with necessary key and certificate information.
pub struct ServerState<Stream: Read + Write> {
    sstate: Option<Server>,
    stream: Stream,
    db: ServerDB,
    read_buffer: Vec<u8>,
}

impl<Stream: Read + Write> ServerState<Stream> {
    /// Create a new client state for a `Stream`.
    pub(crate) fn new(stream: Stream, db: ServerDB) -> Self {
        Self {
            sstate: None,
            stream,
            read_buffer: vec![],
            db,
        }
    }
}

impl<Stream: Read + Write> TlsStream<Stream> for ServerState<Stream> {
    fn write_tls(&mut self, bytes: &[u8]) -> Result<(), BertieError> {
        let sstate = match self.sstate.take() {
            Some(state) => state,
            None => return Err(BertieError::InvalidState),
        };

        let (wire_bytes, new_state) = sstate.write(AppData::new(bytes.into()))?;
        self.sstate = Some(new_state);

        // Write out the request
        self.stream
            .write_all(&wire_bytes.declassify())
            .map_err(|e| e.into())
    }

    fn read_tls(&mut self) -> Result<Vec<u8>, BertieError> {
        let mut sstate = match self.sstate.take() {
            Some(state) => state,
            None => return Err(BertieError::InvalidState),
        };

        let application_data = loop {
            let record = read_record(&mut self.read_buffer, &mut self.stream)?;
            let ad;
            (ad, sstate) = sstate.read(&record.into())?;
            match ad {
                Some(application_data) => break application_data,
                None => continue,
            }
        };
        self.sstate = Some(sstate);
        Ok(application_data.into_raw().declassify())
    }

    fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

impl<Stream: Read + Write> BertieStream<ServerState<Stream>> {
    /// Open a connection with the given stream, ciphersuite, and host.
    pub fn server_with_stream(
        host: &str,
        ciphersuite: Algorithms,
        stream: Stream,
        cert_file: &str,
        key_file: &str,
    ) -> Result<Self, BertieError> {
        let db = init_db(host, key_file, cert_file)?;

        Ok(Self {
            state: ServerState::new(stream, db),
            ciphersuite,
            host: host.to_string(),
        })
    }
}

impl BertieStream<ServerState<TcpStream>> {
    /// Start a new server TLS connection.
    /// The [`TcpStream`] has to be connected before starting the server.
    ///
    /// A common pattern for the server would look as follows.
    /// ```
    /// use std::{net::{TcpStream, TcpListener}, thread};
    /// use bertie_tls::{stream::BertieStream, tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519};
    /// use rand::thread_rng;
    ///
    /// let host = "localhost";
    ///
    /// // Bind before starting the client, so the client can't try to connect
    /// // before anything is listening. Port 0 lets the OS pick a free port.
    /// let listener = TcpListener::bind((host, 0)).unwrap();
    /// let port = listener.local_addr().unwrap().port();
    ///
    /// // Run a client
    /// eprintln!("[Client] Starting ...");
    /// let client_handle = thread::spawn(move || {
    ///     let mut stream = BertieStream::client(host, port, SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519, &mut thread_rng()).expect("Error connecting to server");
    ///     stream.write(b"Hello, I'm the Bertie test client.").unwrap();
    ///     let server_msg = stream.read().unwrap();
    ///     assert_eq!(
    ///         &b"Greetings, I'm the Bertie test server.\nBy."[..],
    ///         &server_msg[..]
    ///     );
    /// });
    ///
    /// // Accept the client's TCP connection
    /// let (server_tcp_stream, _adr) = listener.accept().unwrap();
    ///
    /// // Server is waiting for the incoming TLS handshake.
    /// let mut server = BertieStream::server(
    ///     host,
    ///     port,
    ///     server_tcp_stream,
    ///     SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519,
    ///     "tests/assets/p256_cert.der",
    ///     "tests/assets/p256_key.der",
    /// )
    /// .expect("Error starting server");
    /// server.connect(&mut thread_rng()).unwrap();
    ///
    /// // Handshake finished.
    ///
    /// // Read client application messages.
    /// let client_msg = server.read().unwrap();
    /// eprintln!("Client says: {}", String::from_utf8_lossy(&client_msg));
    /// assert_eq!(&b"Hello, I'm the Bertie test client."[..], &client_msg[..]);
    /// server
    ///     .write(b"Greetings, I'm the Bertie test server.\nBy.")
    ///     .unwrap();
    ///
    /// // Close the client's thread.
    /// client_handle.join().unwrap();
    /// ```
    pub fn server(
        host: &str,
        port: u16,
        stream: TcpStream,
        ciphersuite: Algorithms,
        cert_file: &str,
        key_file: &str,
    ) -> Result<Self, BertieError> {
        let db = init_db(host, key_file, cert_file)?;

        Ok(Self {
            state: ServerState {
                db,
                stream,
                read_buffer: vec![],
                sstate: None,
            },
            host: host.to_string(),
            ciphersuite,
        })
    }

    /// Connect the incoming TLS stream.
    /// This function blocks until it was able to read the TLS client hello.
    pub fn connect(&mut self, rng: &mut impl CryptoRng) -> Result<(), BertieError> {
        let client_hello = read_record(&mut self.state.read_buffer, &mut self.state.stream)?;

        let mut ks: TLSkeyscheduler = TLSkeyscheduler::new();

        match Server::accept(
            self.ciphersuite,
            self.state.db.clone(),
            &client_hello.into(),
            rng,
            &mut ks,
        ) {
            Err(x) => {
                match x {
                    INVALID_COMPRESSION_LIST => {
                        self.write_all(&[21, 03, 03, 00, 02, 2, 47])?;
                    }
                    PROTOCOL_VERSION_ALERT => {
                        self.write_all(&[21, 03, 03, 00, 02, 2, 70])?;
                    }
                    MISSING_KEY_SHARE => {
                        // alerts here are optional
                        eprintln!("Hello message was missing a key share.");
                    }
                    _ => self.write_all(&[21, 03, 03, 00, 02, 2, 40])?,
                }
                return Err(x.into());
            }
            Ok((sh, sf, server_state)) => {
                self.write_all(&sh.declassify())?;
                let ccs_rec = Bytes::from_hex("140303000101");
                self.write_all(&ccs_rec.declassify())?;
                self.write_all(&sf.declassify())?;

                let ccs = read_record(&mut self.state.read_buffer, &mut self.state.stream)?;
                self.check_ccs_message(&ccs)?;

                let cf_rec = read_record(&mut self.state.read_buffer, &mut self.state.stream)?;
                let sstate = server_state.read_handshake(&cf_rec.into(), &mut ks)?;

                self.state.sstate = Some(sstate);
            }
        }

        Ok(())
    }

    /// Close the connection.
    pub fn close(mut self) -> Result<(), BertieError> {
        // send a close_notify alert, encrypted once the handshake has completed
        match self.state.sstate.take() {
            Some(sstate) => {
                let alert = sstate.close_notify()?;
                self.write_all(&alert.declassify())?;
            }
            None => self.write_all(&[21, 03, 03, 00, 02, 1, 00])?,
        }
        Ok(())
    }

    fn check_ccs_message(&self, buf: &[u8]) -> Result<(), BertieError> {
        if buf.len() == 6
            && buf[0] == 0x14
            && buf[1] == 0x03
            && buf[2] == 0x03
            && buf[3] == 0x00
            && buf[4] == 0x01
            && buf[5] == 0x01
        {
            Ok(())
        } else {
            Err(PARSE_FAILED.into())
        }
    }

    /// Write all `bytes` into the stream.
    ///
    /// Returns an error if not all bytes can be written.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), BertieError> {
        self.state
            .stream_mut()
            .write_all(bytes)
            .map_err(|e| e.into())
    }

    /// Read from the stream.
    ///
    /// This reads from the encrypted TLS channel
    pub fn read(&mut self) -> Result<Vec<u8>, BertieError> {
        self.state.read_tls()
    }

    /// Write to the stream.
    ///
    /// This writes to the encrypted TLS stream.
    pub fn write(&mut self, bytes: &[u8]) -> Result<usize, BertieError> {
        self.state.write_tls(bytes)?;
        Ok(bytes.len())
    }
}

/// Set up the server database.
pub fn init_db(host: &str, key_file: &str, cert_file: &str) -> Result<ServerDB, BertieError> {
    let sni = host.as_bytes();
    let signature_key = read_file(key_file)?;
    let cert = read_file(cert_file)?.into();

    let spki = verification_key_from_cert(&cert)?;
    let raw_key = match spki.0 {
        SignatureScheme::EcdsaSecp256r1Sha256 => {
            let mut raw_key = vec![];
            for (i, &byte) in signature_key.iter().enumerate() {
                if i == 0 && byte != 0x30
                // We don't handle larger sizes that are differently encoded.
                {
                    return Err(BertieError::TLS(255)); // TODO: error code
                }

                // We only look for the first octet string.
                if byte == 0x04 {
                    let len = signature_key[i + 1];
                    raw_key = signature_key[i + 2..i + 2 + usize::from(len)].to_vec();
                    break;
                }
            }
            raw_key
        }
        SignatureScheme::RsaPssRsaSha256 => {
            // Read the private exponent (d) from the key.
            rsa_private_key(&Bytes::from(signature_key))?.declassify()
        }
        #[cfg(feature = "mldsa65")]
        SignatureScheme::MlDsa65 => {
            // RFC 9881 §6; the checks are in `check_mldsa65_key_pair`.
            let (seed, expanded) = mldsa65_private_key(&Bytes::from(signature_key))?;
            let keys = generate_key_pair(seed.declassify_array()?);
            let (pk, sk) = (keys.verification_key.as_ref(), keys.signing_key.as_ref());
            check_mldsa65_key_pair(&expanded, &(pk.into(), sk.into()), &cert, &spki)?;
            seed.declassify()
        }
        _ => return Err(UNSUPPORTED_ALGORITHM.into()),
    };
    if raw_key.is_empty() {
        // We weren't able to read the key.
        return Err(BertieError::TLS(255)); // TODO: error code
    }
    Ok(ServerDB::new(
        sni.into(),
        cert,
        SignatureKey::from(raw_key),
        None,
    ))
}

/// Read a binary file, e.g. key or certificate.
fn read_file(file_name: &str) -> Result<Vec<u8>, BertieError> {
    let f = File::open(file_name)?;
    let mut reader = BufReader::new(f);
    let mut buffer = Vec::new();
    reader.read_to_end(&mut buffer)?;

    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use std::{
        format,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        string::String,
        thread, vec,
        vec::Vec,
    };

    use crate::{
        stream::{BertieError, BertieStream},
        tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519,
        tls13utils::{INVALID_COMPRESSION_LIST, MISSING_KEY_SHARE, PROTOCOL_VERSION_ALERT},
    };

    const HANDSHAKE_FAILURE_ALERT: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];

    /// A handshake record holding a ClientHello with an empty body.
    const EMPTY_CLIENT_HELLO_RECORD: [u8; 9] = [22, 3, 3, 0, 4, 1, 0, 0, 0];

    fn asset(name: &str) -> String {
        format!("{}/tests/assets/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// Sends `record` to a stream server and returns the server's result
    /// together with every byte the server wrote back.
    fn server_result_for(record: &'static [u8]) -> (Result<(), BertieError>, Vec<u8>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream.write_all(record).unwrap();
            let mut reply = vec![];
            stream.read_to_end(&mut reply).unwrap();
            reply
        });

        let (tcp_stream, _) = listener.accept().unwrap();
        let mut server = BertieStream::server(
            "localhost",
            port,
            tcp_stream,
            SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519,
            &asset("p256_cert.der"),
            &asset("p256_key.der"),
        )
        .unwrap();
        let result = server.connect(&mut rand::rng());
        drop(server);
        (result, peer.join().unwrap())
    }

    /// Write `bytes` to a fresh file under the system temporary directory.
    #[cfg(feature = "mldsa65")]
    fn temp_file(name: &str, bytes: &[u8]) -> String {
        let path = std::env::temp_dir().join(format!("bertie-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().into()
    }

    #[cfg(feature = "mldsa65")]
    mod mldsa65 {
        use super::*;
        use crate::{
            stream::init_db,
            tls13cert::{ASN1_ERROR, ASN1_KEY_MISMATCH},
        };

        const RFC9881: &str = "mldsa65-rfc9881";
        const SEED_KEY: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/seed.der");
        const BOTH_KEY: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/both.der");
        const CERT: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/certificate.bin");
        const SEED: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/seed.bin");
        /// Where the SubjectPublicKeyInfo starts in the C.3 certificate.
        const SPKI_OFFSET: usize = 152;

        fn rfc9881(name: &str) -> String {
            asset(&format!("{RFC9881}/{name}"))
        }

        /// The TLS error `init_db` gives for `key` with the RFC 9881 C.3 certificate.
        fn load_error(name: &str, key: &[u8]) -> u8 {
            match init_db(
                "localhost",
                &temp_file(name, key),
                &rfc9881("certificate.bin"),
            ) {
                Err(BertieError::TLS(code)) => code,
                Err(other) => panic!("{name}: expected a TLS error, got {other:?}"),
                Ok(_) => panic!("{name}: the key was accepted"),
            }
        }

        #[test]
        fn rfc9881_seed_and_both_forms_load() {
            for key in ["seed.der", "both.der"] {
                let db = init_db("localhost", &rfc9881(key), &rfc9881("certificate.bin")).unwrap();
                assert_eq!(db.sk.declassify(), SEED, "{key}");
                assert_eq!(db.cert.declassify(), CERT);
            }
        }

        #[test]
        fn malformed_and_unsupported_keys_are_rejected() {
            // C.4 holds ML-DSA-44 keys, which an ML-DSA-65 certificate never accepts.
            for key in ["c4-1.der", "c4-2.der", "c4-3.der", "expanded.der"] {
                let bytes = std::fs::read(rfc9881(key)).unwrap();
                assert_eq!(load_error(key, &bytes), ASN1_ERROR, "{key}");
            }
        }

        #[test]
        fn inconsistent_and_mismatched_keys_are_rejected() {
            // RFC 9881 §8.2: an expandedKey that the seed does not regenerate.
            let mut inconsistent = BOTH_KEY.to_vec();
            inconsistent[100] ^= 1;
            assert_eq!(
                load_error("inconsistent.der", &inconsistent),
                ASN1_KEY_MISMATCH
            );
            // A seed whose public key is not the certificate's.
            let mut other_seed = SEED_KEY.to_vec();
            other_seed[53] ^= 1;
            assert_eq!(load_error("other-seed.der", &other_seed), ASN1_KEY_MISMATCH);
        }

        #[test]
        fn openssl_generated_assets_load() {
            let db = init_db(
                "localhost",
                &asset("mldsa65_key.der"),
                &asset("mldsa65_cert.der"),
            );
            assert_eq!(db.unwrap().sk.len(), 32);
            // The same key with the RFC 9881 certificate does not match.
            let result = init_db(
                "localhost",
                &asset("mldsa65_key.der"),
                &rfc9881("certificate.bin"),
            );
            assert!(matches!(result, Err(BertieError::TLS(ASN1_KEY_MISMATCH))));
        }

        #[test]
        fn unsupported_certificate_key_type_is_an_error() {
            // id-ml-dsa-44 in place of id-ml-dsa-65, in the last OID octet of the SPKI.
            let mut cert = CERT.to_vec();
            assert_eq!(cert[SPKI_OFFSET + 16], 0x12);
            cert[SPKI_OFFSET + 16] = 0x11;
            let cert = temp_file("mldsa44-cert.der", &cert);
            let result = init_db("localhost", &rfc9881("seed.der"), &cert);
            assert!(matches!(result, Err(BertieError::TLS(ASN1_ERROR))));
        }

        #[test]
        fn truncated_and_corrupted_key_files_do_not_panic() {
            for key in [SEED_KEY, BOTH_KEY] {
                for end in 0..key.len() {
                    let _ = init_db(
                        "localhost",
                        &temp_file("truncated.der", &key[..end]),
                        &rfc9881("certificate.bin"),
                    );
                }
                let mut changed = key.to_vec();
                for i in 0..changed.len() {
                    changed[i] ^= 0xff;
                    let _ = init_db(
                        "localhost",
                        &temp_file("changed.der", &changed),
                        &rfc9881("certificate.bin"),
                    );
                    changed[i] ^= 0xff;
                }
            }
        }
    }

    /// Without the `mldsa65` feature an ML-DSA certificate is an unsupported key type.
    #[cfg(not(feature = "mldsa65"))]
    #[test]
    fn mldsa65_certificate_without_the_feature_is_an_error() {
        let result = crate::stream::init_db(
            "localhost",
            &asset("mldsa65-rfc9881/seed.der"),
            &asset("mldsa65-rfc9881/certificate.bin"),
        );
        assert!(matches!(result, Err(BertieError::TLS(_))));
    }

    #[test]
    fn unknown_handshake_error_sends_alert_and_returns_error() {
        let (result, reply) = server_result_for(&EMPTY_CLIENT_HELLO_RECORD);

        let code = match result {
            Err(BertieError::TLS(code)) => code,
            other => panic!("expected a TLS error, got {other:?}"),
        };
        assert!(![
            INVALID_COMPRESSION_LIST,
            PROTOCOL_VERSION_ALERT,
            MISSING_KEY_SHARE
        ]
        .contains(&code));
        assert_eq!(reply, HANDSHAKE_FAILURE_ALERT);
    }
}
