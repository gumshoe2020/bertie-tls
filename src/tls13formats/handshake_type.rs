/// ```TLS
/// enum {
///     client_hello(1),
///     server_hello(2),
///     new_session_ticket(4),
///     end_of_early_data(5),
///     encrypted_extensions(8),
///     certificate(11),
///     certificate_request(13),
///     certificate_verify(15),
///     finished(20),
///     key_update(24),
///     message_hash(254),
///     (255)
/// } HandshakeType;
/// ```
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(hax), derive(Debug))]
#[repr(u8)]
#[cfg_attr(feature = "hax-pv", hax_lib::opaque)]
pub enum HandshakeType {
    ClientHello = 1,
    ServerHello = 2,
    NewSessionTicket = 4,
    EndOfEarlyData = 5,
    EncryptedExtensions = 8,
    Certificate = 11,
    CertificateRequest = 13,
    CertificateVerify = 15,
    Finished = 20,
    KeyUpdate = 24,
    MessageHash = 254,
}

/// Proof-only anchor (never compiled): hax places these F* lemmas after the
/// generated `t_HandshakeType_cast_to_repr`.
#[cfg(hax)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
/// The wire values of the two hello types (RFC 8446:1342–1343), for callers
/// that only see the interface.
val lemma_hello_type_values (x: t_HandshakeType)
  : Lemma ((x == HandshakeType_ClientHello ==> v (t_HandshakeType_cast_to_repr x) == 1) /\
           (x == HandshakeType_ServerHello ==> v (t_HandshakeType_cast_to_repr x) == 2))
    [SMTPat (t_HandshakeType_cast_to_repr x)]

/// The wire values of the server authentication messages (RFC 8446:1356–1360).
val lemma_auth_type_values (x: t_HandshakeType)
  : Lemma ((x == HandshakeType_EncryptedExtensions ==> v (t_HandshakeType_cast_to_repr x) == 8) /\
           (x == HandshakeType_Certificate ==> v (t_HandshakeType_cast_to_repr x) == 11) /\
           (x == HandshakeType_CertificateVerify ==> v (t_HandshakeType_cast_to_repr x) == 15) /\
           (x == HandshakeType_Finished ==> v (t_HandshakeType_cast_to_repr x) == 20))
    [SMTPat (t_HandshakeType_cast_to_repr x)]
"#
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
let lemma_hello_type_values (x: t_HandshakeType) = ()

let lemma_auth_type_values (x: t_HandshakeType) = ()
"#
    )
)]
fn hello_type_values() {}
