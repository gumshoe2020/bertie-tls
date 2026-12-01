/// ```TLS
/// enum {
///     warning(1),
///     fatal(2),
///     (255)
/// } AlertLevel;
/// ```
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(hax), derive(Debug))]
#[repr(u8)]
pub enum AlertLevel {
    Warning = 1,
    Fatal = 2,
}

/// ```TLS
/// enum {
///     close_notify(0),
///     unexpected_message(10),
///     bad_record_mac(20),
///     record_overflow(22),
///     handshake_failure(40),
///     bad_certificate(42),
///     unsupported_certificate(43),
///     certificate_revoked(44),
///     certificate_expired(45),
///     certificate_unknown(46),
///     illegal_parameter(47),
///     unknown_ca(48),
///     access_denied(49),
///     decode_error(50),
///     decrypt_error(51),
///     protocol_version(70),
///     insufficient_security(71),
///     internal_error(80),
///     inappropriate_fallback(86),
///     user_canceled(90),
///     missing_extension(109),
///     unsupported_extension(110),
///     unrecognized_name(112),
///     bad_certificate_status_response(113),
///     unknown_psk_identity(115),
///     certificate_required(116),
///     no_application_protocol(120),
///     (255)
/// } AlertDescription;
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(hax), derive(Debug))]
#[repr(u8)]
pub enum AlertDescription {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    BadCertificate = 42,
    UnsupportedCertificate = 43,
    CertificateRevoked = 44,
    CertificateExpired = 45,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCa = 48,
    AccessDenied = 49,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InsufficientSecurity = 71,
    InternalError = 80,
    InappropriateFallback = 86,
    UserCanceled = 90,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    UnrecognizedName = 112,
    BadCertificateStatusResponse = 113,
    UnknownPskIdentity = 115,
    CertificateRequired = 116,
    NoApplicationProtocol = 120,
}

/// ```TLS
/// enum {
///     invalid(0),
///     change_cipher_spec(20),
///     alert(21),
///     handshake(22),
///     application_data(23),
///     (255)
/// } ContentType;
/// ```
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(hax), derive(Debug))]
#[repr(u8)]
pub enum ContentType {
    Invalid = 0,
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

/// Proof-only anchor (never compiled): hax places these F* lemmas after the
/// generated `t_ContentType_cast_to_repr`.
#[cfg(hax)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
/// The wire values of the content types (RFC 8446:4375–4382), for callers
/// that only see the interface.
val lemma_content_type_values (x: t_ContentType)
  : Lemma ((x == ContentType_Invalid ==> v (t_ContentType_cast_to_repr x) == 0) /\
           (x == ContentType_ChangeCipherSpec ==> v (t_ContentType_cast_to_repr x) == 20) /\
           (x == ContentType_Alert ==> v (t_ContentType_cast_to_repr x) == 21) /\
           (x == ContentType_Handshake ==> v (t_ContentType_cast_to_repr x) == 22) /\
           (x == ContentType_ApplicationData ==> v (t_ContentType_cast_to_repr x) == 23))
    [SMTPat (t_ContentType_cast_to_repr x)]
"#
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
let lemma_content_type_values (x: t_ContentType) = ()
"#
    )
)]
fn content_type_values() {}
