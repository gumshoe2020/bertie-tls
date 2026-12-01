//! RFC 8446 handshake state machine (§2 Figure 1, §4, §4.4.1, §4.6, §5.1,
//! Appendix A.1/A.2) for bertie's enabled configuration: one full handshake,
//! (EC)DHE, server authenticated by certificate.
//!
//! Out of scope, said once: PSK and 0-RTT (`Algorithms::validate` refuses
//! `psk_mode` and `zero_rtt` in `Client::connect` and `Server::accept`, the
//! only public entry points, so `compute_psk_binder_zero_rtt`,
//! `process_psk_binder_zero_rtt` and `put_psk_skip_server_signature` run only
//! their non-PSK arms or not at all); client authentication; HelloRetryRequest
//! beyond rejecting it; KeyUpdate and post-handshake authentication beyond
//! rejecting them; alert sending; the socket I/O in `src/stream` (not
//! extracted). Message formats are P3's (`tls13formats/rfc8446_spec.rs`),
//! single-record rules P4's (`tls13formats/rfc8446_record_spec.rs`), key
//! derivation P2's. Hash, HMAC, signatures, HKDF, AEAD and the KEM stay
//! trusted at the libcrux boundary (TRUSTED.md).
//!
//! The spec is over handshake message kinds: the HandshakeType byte, or
//! `HELLO_RETRY_REQUEST` for a ServerHello carrying the special Random. The
//! restricted relations `client_step` / `server_step` are total functions on
//! (state, kind) returning the next state, or `None` for "reject"
//! (unexpected_message). Whether a state sends or receives is fixed by the
//! state (`client_sends`, `server_sends`).
//!
//! A spec trace is a list of full handshake messages, headers included; its
//! transcript is their concatenation (RFC 8446:3481–3487). The handshake
//! header frames each message, so a transcript splits back into exactly
//! those messages: `run_client` / `run_server` walk transcript bytes message
//! by message, and `context` returns the prefix §4.4.1 names for each
//! Transcript-Hash input. Every walk is structural recursion, never a loop.
//!
//! State mapping, bertie → spec (trace so far in brackets):
//! - client: `ClientPostClientHello` / `Client::Client0` → WaitSh [CH];
//!   `ClientPostServerHello` / `Client::ClientH(.., buf)` → WaitEe [CH SH]
//!   with `buf` the received, not yet processed handshake bytes;
//!   `ClientPostCertificateVerify` → WaitFinished [.. CV];
//!   `ClientPostServerFinished` → RecvdFinished [.. server Finished];
//!   `ClientPostClientFinished` / `Client::Client1` → Connected
//!   [.. client Finished].
//! - server: `ServerPostClientHello` → Negotiated [CH];
//!   `ServerPostServerHello` → SentServerHello [CH SH];
//!   `ServerPostCertificateVerify` → SentCertificateVerify [.. CV];
//!   `ServerPostServerFinished` / `Server::ServerH` → WaitFinished
//!   [.. server Finished]; `ServerPostClientFinished` / `Server::Server1` →
//!   Connected [.. client Finished].
//!
//! References, structure only, nothing ported (THIRD_PARTY.md unchanged):
//! Tamarin src/rev21/model/client_basic.m4i @6726237 (rules client_hello :28,
//! recv_server_hello :125, recv_encrypted_extensions :190,
//! skip_recv_certificate_request :231, recv_server_auth :247) and
//! server_basic.m4i (recv_client_hello :52, server_hello :124,
//! encrypted_extensions :189, skip_certificate_request :229, server_auth
//! :246), a revision-21 model; miTLS src/tls/MiTLS.Handshake.fst:55
//! `machineState` @9a75fa8c (admits queries, RFC8446-P0-SURVEY.md §4).

#[cfg(test)]
use crate::std::vec::Vec;
use crate::tls13formats::rfc8446_spec::{has, uint16, uint24, Hello, RETRY_RANDOM};
#[cfg(hax)]
use hax_lib::ToInt;

// HandshakeType (RFC 8446:1344–1357).
pub(crate) const CLIENT_HELLO: u8 = 1;
pub(crate) const SERVER_HELLO: u8 = 2;
pub(crate) const NEW_SESSION_TICKET: u8 = 4;
pub(crate) const END_OF_EARLY_DATA: u8 = 5;
pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const CERTIFICATE: u8 = 11;
pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const FINISHED: u8 = 20;
pub(crate) const KEY_UPDATE: u8 = 24;
pub(crate) const MESSAGE_HASH: u8 = 254;

/// The kind of a HelloRetryRequest: a server_hello whose Random is the
/// special value (RFC 8446:1753–1762). Not a HandshakeType value.
pub(crate) const HELLO_RETRY_REQUEST: usize = 256;

/// The length of the complete handshake message at the start of `bytes`:
/// msg_type, a uint24 length, then that many bytes (RFC 8446:1366–1368).
/// `None` if the bytes hold only part of one.
#[hax_lib::ensures(|result| match result {
    Option::Some(n) => n >= 4 && n <= bytes.len(),
    Option::None => true })]
pub(crate) fn message_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 4 {
        return None;
    }
    let n = uint24(&bytes[1..bytes.len()]);
    if n > bytes.len() - 4 {
        None
    } else {
        Some(4 + n)
    }
}

/// The kind of the complete message `m`: its HandshakeType, except that a
/// server_hello with the HelloRetryRequest Random is a HelloRetryRequest
/// (RFC 8446:1760–1762; the Random follows the uint16 legacy_version,
/// 1694–1696).
#[hax_lib::requires(m.len() >= 4)]
pub(crate) fn kind(m: &[u8]) -> usize {
    if m[0] == SERVER_HELLO && m.len() >= 38 && &m[6..38] == RETRY_RANDOM.as_slice() {
        HELLO_RETRY_REQUEST
    } else {
        m[0] as usize
    }
}

/// Client states: Appendix A.1's names (RFC 8446:6680–6711), plus
/// `RecvdFinished`, the point on A.1's WAIT_FINISHED → CONNECTED arrow after
/// "Recv Finished" and before "Send Finished" (6704–6708), where bertie
/// returns a state.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum ClientState {
    Start,
    WaitSh,
    WaitEe,
    WaitCertCr,
    WaitCv,
    WaitFinished,
    RecvdFinished,
    Connected,
}

/// Server states: Appendix A.2's names (RFC 8446:6727–6768), restricted.
/// RECVD_CH and NEGOTIATED are one state: "Select parameters" (6733) moves
/// no message. A.2 draws the flight as one arrow from NEGOTIATED to
/// WAIT_FLIGHT2 (6735–6752); the `Sent*` states name the points between its
/// sends, where bertie returns states. With no 0-RTT and no client
/// authentication, WAIT_FLIGHT2 is WAIT_FINISHED (6744, 6752–6755, 6764).
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum ServerState {
    Start,
    Negotiated,
    SentServerHello,
    SentEncryptedExtensions,
    SentCertificate,
    SentCertificateVerify,
    WaitFinished,
    Connected,
}

/// `next` if `kind` is `expected`, else reject.
fn expect<S>(kind: usize, expected: u8, next: S) -> Option<S> {
    if kind == expected as usize {
        Some(next)
    } else {
        None
    }
}

/// The restricted client relation. Kept edges (RFC 8446 lines):
/// - Start, send ClientHello → WaitSh (6682–6686; §2 Figure 1, 570–575);
/// - WaitSh, recv ServerHello → WaitEe (6686–6690);
/// - WaitEe, recv EncryptedExtensions → WaitCertCr ("Using certificate",
///   6690–6695);
/// - WaitCertCr, recv Certificate → WaitCv (6695–6701);
/// - WaitCv, recv CertificateVerify → WaitFinished (6701–6703);
/// - WaitFinished, recv Finished → RecvdFinished (6703–6704);
/// - RecvdFinished, send Finished → Connected (6706–6711);
/// - Connected, recv NewSessionTicket → Connected (§4.6.1, 4053–4057: the
///   server MAY send it after the client Finished; the client MAY use it).
///
/// Dropped branches: Recv HelloRetryRequest (6683, 6686; no HRR); early
/// data and [Send EndOfEarlyData] (6684, 6689–6692, 6705; no 0-RTT); "Using
/// PSK" WAIT_EE → WAIT_FINISHED (6693–6694, 6703; no PSK); Recv
/// CertificateRequest → WAIT_CERT and [Send Certificate [+
/// CertificateVerify]] (6696–6700, 6707; no client authentication);
/// KeyUpdate in Connected (§4.6.3, 4225–4234; the configuration has no
/// KeyUpdate, and the RFC edge requires a key change). A post-handshake
/// CertificateRequest is rejected because bertie never sends
/// post_handshake_auth (4211–4214). Every other (state, kind) is a message in
/// an unexpected order (1383–1386; ClientHello also 1530–1532).
pub(crate) fn client_step(state: ClientState, kind: usize) -> Option<ClientState> {
    match state {
        ClientState::Start => expect(kind, CLIENT_HELLO, ClientState::WaitSh),
        ClientState::WaitSh => expect(kind, SERVER_HELLO, ClientState::WaitEe),
        ClientState::WaitEe => expect(kind, ENCRYPTED_EXTENSIONS, ClientState::WaitCertCr),
        ClientState::WaitCertCr => expect(kind, CERTIFICATE, ClientState::WaitCv),
        ClientState::WaitCv => expect(kind, CERTIFICATE_VERIFY, ClientState::WaitFinished),
        ClientState::WaitFinished => expect(kind, FINISHED, ClientState::RecvdFinished),
        ClientState::RecvdFinished => expect(kind, FINISHED, ClientState::Connected),
        ClientState::Connected => expect(kind, NEW_SESSION_TICKET, ClientState::Connected),
    }
}

/// The client states in which the client sends the next message.
pub(crate) fn client_sends(state: ClientState) -> bool {
    matches!(state, ClientState::Start | ClientState::RecvdFinished)
}

/// The restricted server relation. Kept edges (RFC 8446 lines):
/// - Start, recv ClientHello → Negotiated (6729–6735);
/// - Negotiated, send ServerHello → SentServerHello (6735–6736);
/// - SentServerHello, send EncryptedExtensions → SentEncryptedExtensions
///   (6738);
/// - SentEncryptedExtensions, send Certificate → SentCertificate (6740);
/// - SentCertificate, send CertificateVerify → SentCertificateVerify (6740);
/// - SentCertificateVerify, send Finished → WaitFinished (6741–6746, "No
///   0-RTT", 6752–6755 "No auth", 6764);
/// - WaitFinished, recv Finished → Connected (6764–6768).
///
/// Dropped branches: Send HelloRetryRequest (6730–6732; no HRR); [Send
/// CertificateRequest] and the "Client auth" branch WAIT_CERT/WAIT_CV
/// (6739, 6755–6763; no client authentication); the 0-RTT branch WAIT_EOED
/// (6744–6750; no 0-RTT); KeyUpdate in Connected (§4.6.3; no KeyUpdate).
/// bertie's server sends no post-handshake message, so no send edge leaves
/// Connected. Every other (state, kind) is unexpected (1383–1386; a
/// ClientHello after the handshake, 1530–1532).
pub(crate) fn server_step(state: ServerState, kind: usize) -> Option<ServerState> {
    match state {
        ServerState::Start => expect(kind, CLIENT_HELLO, ServerState::Negotiated),
        ServerState::Negotiated => expect(kind, SERVER_HELLO, ServerState::SentServerHello),
        ServerState::SentServerHello => expect(
            kind,
            ENCRYPTED_EXTENSIONS,
            ServerState::SentEncryptedExtensions,
        ),
        ServerState::SentEncryptedExtensions => {
            expect(kind, CERTIFICATE, ServerState::SentCertificate)
        }
        ServerState::SentCertificate => {
            expect(kind, CERTIFICATE_VERIFY, ServerState::SentCertificateVerify)
        }
        ServerState::SentCertificateVerify => expect(kind, FINISHED, ServerState::WaitFinished),
        ServerState::WaitFinished => expect(kind, FINISHED, ServerState::Connected),
        ServerState::Connected => None,
    }
}

/// The server states in which the server sends the next message.
pub(crate) fn server_sends(state: ServerState) -> bool {
    matches!(
        state,
        ServerState::Negotiated
            | ServerState::SentServerHello
            | ServerState::SentEncryptedExtensions
            | ServerState::SentCertificate
            | ServerState::SentCertificateVerify
    )
}

/// The client state after the messages of `transcript`, starting in
/// `state`; `None` if a message is not allowed next or the bytes do not
/// split into complete messages.
#[hax_lib::decreases(transcript.len().to_int())]
pub(crate) fn run_client(state: ClientState, transcript: &[u8]) -> Option<ClientState> {
    if transcript.is_empty() {
        return Some(state);
    }
    match message_length(transcript) {
        Option::None => None,
        Option::Some(n) => match client_step(state, kind(&transcript[0..n])) {
            Option::None => None,
            Option::Some(next) => run_client(next, &transcript[n..transcript.len()]),
        },
    }
}

/// The server state after the messages of `transcript`, as `run_client`.
#[hax_lib::decreases(transcript.len().to_int())]
pub(crate) fn run_server(state: ServerState, transcript: &[u8]) -> Option<ServerState> {
    if transcript.is_empty() {
        return Some(state);
    }
    match message_length(transcript) {
        Option::None => None,
        Option::Some(n) => match server_step(state, kind(&transcript[0..n])) {
            Option::None => None,
            Option::Some(next) => run_server(next, &transcript[n..transcript.len()]),
        },
    }
}

/// The client's receive key changes on entering these states (A.1:
/// K_recv = handshake after ServerHello, 6687–6688; K_recv = application
/// after the server Finished, 6704–6709).
pub(crate) fn client_key_change(state: ClientState) -> bool {
    matches!(state, ClientState::WaitEe | ClientState::RecvdFinished)
}

/// The server's receive key changes on entering these states (A.2:
/// K_recv = handshake after the ClientHello and the flight, 6744–6746;
/// K_recv = application after the client Finished, 6765–6766).
pub(crate) fn server_key_change(state: ServerState) -> bool {
    matches!(state, ServerState::Negotiated | ServerState::Connected)
}

/// The client receiving handshake bytes: `buffer` is the handshake data
/// buffered from earlier records followed by this record's fragment.
/// Complete messages are processed in order, a trailing part of a message
/// stays buffered (coalescing and fragmentation, RFC 8446:4335–4336).
/// Returns the new state and the number of bytes consumed, or `None` when a
/// message is not allowed next (1383–1386) or a message the receive key
/// changes after does not end the record (4342–4348).
#[hax_lib::decreases(buffer.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Option::Some((_, used)) => used <= buffer.len(),
    Option::None => true })]
// Explicit matches, not closures: hax extracts them as plain F* matches.
#[allow(clippy::manual_map)]
pub(crate) fn client_receive(state: ClientState, buffer: &[u8]) -> Option<(ClientState, usize)> {
    match message_length(buffer) {
        Option::None => Some((state, 0)),
        Option::Some(n) => {
            if client_sends(state) {
                return None;
            }
            match client_step(state, kind(&buffer[0..n])) {
                Option::None => None,
                Option::Some(next) => {
                    if client_key_change(next) {
                        if n == buffer.len() {
                            Some((next, n))
                        } else {
                            None
                        }
                    } else {
                        match client_receive(next, &buffer[n..buffer.len()]) {
                            Option::None => None,
                            Option::Some((last, used)) => Some((last, n + used)),
                        }
                    }
                }
            }
        }
    }
}

/// The server receiving handshake bytes, as `client_receive`.
#[hax_lib::decreases(buffer.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Option::Some((_, used)) => used <= buffer.len(),
    Option::None => true })]
// Explicit matches, not closures: hax extracts them as plain F* matches.
#[allow(clippy::manual_map)]
pub(crate) fn server_receive(state: ServerState, buffer: &[u8]) -> Option<(ServerState, usize)> {
    match message_length(buffer) {
        Option::None => Some((state, 0)),
        Option::Some(n) => {
            if server_sends(state) {
                return None;
            }
            match server_step(state, kind(&buffer[0..n])) {
                Option::None => None,
                Option::Some(next) => {
                    if server_key_change(next) {
                        if n == buffer.len() {
                            Some((next, n))
                        } else {
                            None
                        }
                    } else {
                        match server_receive(next, &buffer[n..buffer.len()]) {
                            Option::None => None,
                            Option::Some((last, used)) => Some((last, n + used)),
                        }
                    }
                }
            }
        }
    }
}

/// An unprotected change_cipher_spec record is dropped when it is the
/// single byte 0x01 and arrives after the first ClientHello and before the
/// peer's Finished (`window`); any other one is an unexpected_message
/// (RFC 8446:4296–4310, 4320–4322). A protected one is always rejected
/// (4304–4306).
pub(crate) fn change_cipher_spec_dropped(window: bool, fragment: &[u8]) -> bool {
    window && fragment.len() == 1 && fragment[0] == 1
}

/// The client is between sending its first ClientHello and receiving the
/// server Finished.
pub(crate) fn client_ccs_window(state: ClientState) -> bool {
    matches!(
        state,
        ClientState::WaitSh
            | ClientState::WaitEe
            | ClientState::WaitCertCr
            | ClientState::WaitCv
            | ClientState::WaitFinished
    )
}

/// The server is between receiving the first ClientHello and receiving the
/// client Finished.
pub(crate) fn server_ccs_window(state: ServerState) -> bool {
    !matches!(state, ServerState::Start | ServerState::Connected)
}

/// Application data is received only after the handshake: once a side has
/// sent its Finished and validated the peer's (RFC 8446:3955–3957);
/// earlier it is "premature Application Data", an unexpected_message
/// (4902–4904). With no 0-RTT, the server receives none before Connected.
pub(crate) fn client_accepts_application_data(state: ClientState) -> bool {
    matches!(state, ClientState::Connected)
}

/// As `client_accepts_application_data`, for the server.
pub(crate) fn server_accepts_application_data(state: ServerState) -> bool {
    matches!(state, ServerState::Connected)
}

/// Every extension in the list `list` has a type that `offered` also holds.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn all_offered(list: &[u8], offered: &[u8]) -> bool {
    if list.len() < 4 {
        return true;
    }
    let n = uint16(&list[2..list.len()]);
    if n > list.len() - 4 {
        true
    } else {
        has(offered, uint16(list)) && all_offered(&list[4 + n..list.len()], offered)
    }
}

/// Receiver rules on a ServerHello that need the ClientHello it answers
/// (state-dependent; P3a left them to this phase), for hellos the P3 reader
/// accepts: legacy_session_id_echo differs from the ClientHello's
/// legacy_session_id (RFC 8446:1720–1726, illegal_parameter); an extension
/// the ClientHello did not offer (1988–1992, unsupported_extension). The
/// cipher suite, version and group checks (1728–1731, §4.2.1, §4.2.8) are
/// covered by the P3a contracts, because bertie offers one of each.
pub(crate) fn server_hello_must_reject_given(client_hello: &Hello, server_hello: &Hello) -> bool {
    server_hello.session.as_slice() != client_hello.session.as_slice()
        || !all_offered(&server_hello.extensions, &client_hello.extensions)
}

/// The bytes a server CertificateVerify signature covers before the
/// Transcript-Hash (RFC 8446:3850–3856): octet 0x20 repeated 64 times, the
/// context string "TLS 1.3, server CertificateVerify" (3877–3878), and a
/// single 0 byte. Built from that description in `tests::signature_prefix`.
pub(crate) const SERVER_SIGNATURE_PREFIX: [u8; 98] = [
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x54, 0x4c, 0x53, 0x20, 0x31, 0x2e, 0x33, 0x2c, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20,
    0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x56, 0x65, 0x72, 0x69, 0x66,
    0x79, 0x00,
];

/// The Transcript-Hash inputs of §4.4.1 in this configuration.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum TranscriptPoint {
    /// client/server handshake traffic secrets: ClientHello...ServerHello
    /// (RFC 8446:5178–5184).
    HandshakeKeys,
    /// The server CertificateVerify content: Transcript-Hash(Handshake
    /// Context, Certificate) (3440–3441, 3846–3848), the server Handshake
    /// Context being ClientHello ... EncryptedExtensions (3451–3454).
    ServerSignature,
    /// The server Finished: Transcript-Hash(Handshake Context, Certificate,
    /// CertificateVerify) (3443–3445, 3998–4001).
    ServerFinished,
    /// The client Finished, Handshake Context ClientHello ... server
    /// Finished (3456–3458, 3998–4001), and the application traffic and
    /// exporter secrets, ClientHello...server Finished (5191–5201).
    ClientFinished,
    /// The resumption master secret, ClientHello...client Finished
    /// (5203–5205).
    Resumption,
}

/// The number of messages in each context. The messages sent are, in the
/// order of RFC 8446:3505–3511 restricted to this configuration:
/// ClientHello, ServerHello, EncryptedExtensions, server Certificate,
/// server CertificateVerify, server Finished, client Finished.
pub(crate) fn context_messages(point: TranscriptPoint) -> usize {
    match point {
        TranscriptPoint::HandshakeKeys => 2,
        TranscriptPoint::ServerSignature => 4,
        TranscriptPoint::ServerFinished => 5,
        TranscriptPoint::ClientFinished => 6,
        TranscriptPoint::Resumption => 7,
    }
}

/// The length of the first `count` complete messages of `transcript`.
#[hax_lib::decreases(count.to_int())]
#[hax_lib::ensures(|result| match result {
    Option::Some(n) => n <= transcript.len(),
    Option::None => true })]
// Explicit matches, not closures: hax extracts them as plain F* matches.
#[allow(clippy::manual_map)]
pub(crate) fn messages_length(transcript: &[u8], count: usize) -> Option<usize> {
    if count == 0 {
        return Some(0);
    }
    match message_length(transcript) {
        Option::None => None,
        Option::Some(n) => match messages_length(&transcript[n..transcript.len()], count - 1) {
            Option::None => None,
            Option::Some(rest) => Some(n + rest),
        },
    }
}

/// The bytes a Transcript-Hash at `point` covers: the first
/// `context_messages(point)` messages of the transcript (RFC 8446:3481–3487).
#[cfg_attr(hax, hax_lib::fstar::after(r#"
// P5 M2: lemmas about the walks (F* only; no executable code). The handshake
// contracts extend a transcript one message at a time with them, without
// unfolding the walks.

module P3 = Bertie_tls.Tls13formats.Rfc8446_spec

/// A complete message: its uint24 length fills `m` exactly (RFC 8446:1366–1368).
let whole (m: t_Slice u8) : prop =
  message_length m == Core_models.Option.Option_Some (mk_usize (Seq.length m))

/// A handshake header whose length fills `m` makes `m` one whole message.
let lemma_whole (m: t_Slice u8)
  : Lemma (requires Seq.length m >= 4 /\
                    65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) ==
                      Seq.length m - 4)
          (ensures whole m)
  = P3.lemma_uint24_header m

#push-options "--z3rlimit 100 --split_queries always"
/// A message the P3 reader reads as a hello is one whole message, of type
/// client_hello or server_hello by its `client` field; a ServerHello no
/// receiver rule rejects does not carry the HelloRetryRequest Random.
let lemma_read_whole (m: t_Slice u8)
  : Lemma (requires Core_models.Option.Option_Some? (P3.read m))
          (ensures (let h = Core_models.Option.Option_Some?._0 (P3.read m) in
                    whole m /\
                    (h.P3.f_client == true ==> v (Seq.index m 0) == 1 /\ v (kind m) == 1) /\
                    (h.P3.f_client == false ==> v (Seq.index m 0) == 2 /\
                      P3.vec h.P3.f_random == Seq.slice m 6 38)))
  = P3.lemma_uint24_header m;
    Seq.slice_slice m 4 (Seq.length m) 2 34
#pop-options

/// The legacy_session_id_echo and the extension list of a ServerHello the P3
/// reader reads (RFC 8446:1694–1702): after the header (4), legacy_version
/// (2), random (32) and the echo's length byte come the echo, cipher_suite
/// (2), legacy_compression_method (1) and the uint16 list length.
#push-options "--z3rlimit 100 --split_queries always"
let lemma_read_server_hello_fields (m: t_Slice u8)
  : Lemma (requires Core_models.Option.Option_Some? (P3.read m) /\
                    (Core_models.Option.Option_Some?._0 (P3.read m)).P3.f_client == false)
          (ensures (let h = Core_models.Option.Option_Some?._0 (P3.read m) in
                    let sid = v (Seq.index m 38) in
                    Seq.length m >= 44 + sid /\
                    P3.vec h.P3.f_session == Seq.slice m 39 (39 + sid) /\
                    P3.vec h.P3.f_extensions == Seq.slice m (44 + sid) (Seq.length m)))
  = P3.lemma_uint24_header m;
    let b = Seq.slice m 4 (Seq.length m) in
    let sid = v (Seq.index m 38) in
    assert (Seq.index b 34 == Seq.index m 38);
    Seq.slice_slice m 4 (Seq.length m) 35 (35 + sid);
    Seq.slice_slice m 4 (Seq.length m) (35 + sid) (Seq.length b);
    let rest = Seq.slice b (35 + sid) (Seq.length b) in
    Seq.slice_slice b (35 + sid) (Seq.length b) 2 (Seq.length rest);
    let rest1 = Seq.slice rest 2 (Seq.length rest) in
    Seq.slice_slice rest 2 (Seq.length rest) 1 (Seq.length rest1);
    let rest2 = Seq.slice rest1 1 (Seq.length rest1) in
    Seq.slice_slice rest1 1 (Seq.length rest1) 2 (Seq.length rest2);
    Seq.slice_slice m 4 (Seq.length m) (40 + sid) (Seq.length b)
#pop-options

/// A ServerHello that the P3 reader reads and no receiver rule rejects is of
/// kind server_hello: its Random is not the HelloRetryRequest value.
let lemma_server_hello_kind (m: t_Slice u8)
  : Lemma (requires Core_models.Option.Option_Some? (P3.read m) /\
                    (Core_models.Option.Option_Some?._0 (P3.read m)).P3.f_client == false /\
                    ~(P3.receiver_must_reject (Core_models.Option.Option_Some?._0 (P3.read m))))
          (ensures v (kind m) == 2)
  = lemma_read_whole m

/// A message the P3 readers of EncryptedExtensions, Certificate,
/// CertificateVerify and Finished accept is one whole message of that type.
let lemma_body_whole (m: t_Slice u8) (t: u8)
  : Lemma (requires Core_models.Option.Option_Some? (P3.handshake_body m t) /\ v t <> 2)
          (ensures whole m /\ v (kind m) == v t)
  = P3.lemma_uint24_header m

/// The kind of a whole message that is not a server_hello is its type byte.
let lemma_kind_type (m: t_Slice u8)
  : Lemma (requires Seq.length m >= 4 /\ v (Seq.index m 0) <> 2)
          (ensures v (kind m) == v (Seq.index m 0))
  = ()

#push-options "--z3rlimit 30"
/// Bytes after a complete message do not change its length.
let lemma_message_length_append (a m: t_Slice u8)
  : Lemma (requires Core_models.Option.Option_Some? (message_length a) /\
                    Seq.length a + Seq.length m <= max_usize)
          (ensures message_length (Seq.append a m) == message_length a)
  = let am = Seq.append a m in
    P3.lemma_uint24_header a;
    P3.lemma_uint24_header am;
    assert (Seq.index am 1 == Seq.index a 1 /\ Seq.index am 2 == Seq.index a 2 /\
            Seq.index am 3 == Seq.index a 3)
#pop-options

#push-options "--fuel 1 --ifuel 1 --z3rlimit 40"
/// Walking `a` then `m` is walking their concatenation (client).
let rec lemma_run_client_append (s: t_ClientState) (a m: t_Slice u8)
  : Lemma (requires Seq.length a + Seq.length m <= max_usize)
          (ensures (match run_client s a with
                    | Core_models.Option.Option_Some s1 ->
                      run_client s (Seq.append a m) == run_client s1 m
                    | _ -> True))
          (decreases Seq.length a)
  = let am = Seq.append a m in
    if Seq.length a = 0 then assert (Seq.equal am m)
    else match message_length a with
    | Core_models.Option.Option_None -> ()
    | Core_models.Option.Option_Some n ->
      lemma_message_length_append a m;
      assert (Seq.equal (Seq.slice am 0 (v n)) (Seq.slice a 0 (v n)));
      let rest = Seq.slice a (v n) (Seq.length a) in
      assert (Seq.equal (Seq.slice am (v n) (Seq.length am)) (Seq.append rest m));
      match client_step s (kind (Seq.slice a 0 (v n))) with
      | Core_models.Option.Option_None -> ()
      | Core_models.Option.Option_Some next -> lemma_run_client_append next rest m

/// As `lemma_run_client_append`, for the server.
let rec lemma_run_server_append (s: t_ServerState) (a m: t_Slice u8)
  : Lemma (requires Seq.length a + Seq.length m <= max_usize)
          (ensures (match run_server s a with
                    | Core_models.Option.Option_Some s1 ->
                      run_server s (Seq.append a m) == run_server s1 m
                    | _ -> True))
          (decreases Seq.length a)
  = let am = Seq.append a m in
    if Seq.length a = 0 then assert (Seq.equal am m)
    else match message_length a with
    | Core_models.Option.Option_None -> ()
    | Core_models.Option.Option_Some n ->
      lemma_message_length_append a m;
      assert (Seq.equal (Seq.slice am 0 (v n)) (Seq.slice a 0 (v n)));
      let rest = Seq.slice a (v n) (Seq.length a) in
      assert (Seq.equal (Seq.slice am (v n) (Seq.length am)) (Seq.append rest m));
      match server_step s (kind (Seq.slice a 0 (v n))) with
      | Core_models.Option.Option_None -> ()
      | Core_models.Option.Option_Some next -> lemma_run_server_append next rest m
#pop-options

#push-options "--fuel 2 --ifuel 1 --z3rlimit 30"
/// One whole message is one step of the relation.
let lemma_run_client_one (s: t_ClientState) (m: t_Slice u8)
  : Lemma (requires whole m)
          (ensures run_client s m == client_step s (kind m))
  = assert (Seq.equal (Seq.slice m 0 (Seq.length m)) m)

let lemma_run_server_one (s: t_ServerState) (m: t_Slice u8)
  : Lemma (requires whole m)
          (ensures run_server s m == server_step s (kind m))
  = assert (Seq.equal (Seq.slice m 0 (Seq.length m)) m)

/// One whole message is one message.
let lemma_messages_one (m: t_Slice u8)
  : Lemma (requires whole m)
          (ensures messages_length m (mk_usize 1) ==
                   Core_models.Option.Option_Some (mk_usize (Seq.length m)))
  = assert (Seq.length (Seq.slice m (Seq.length m) (Seq.length m)) == 0)
#pop-options

#push-options "--fuel 1 --ifuel 1 --z3rlimit 40"
/// The first `k` messages of `a`, then the first `j` of `m`, are the first
/// `k + j` messages of their concatenation.
let rec lemma_messages_append (a m: t_Slice u8) (k j: usize) (la lm: usize)
  : Lemma (requires messages_length a k == Core_models.Option.Option_Some la /\
                    v la == Seq.length a /\
                    messages_length m j == Core_models.Option.Option_Some lm /\
                    Seq.length a + Seq.length m <= max_usize /\ v k + v j <= max_usize)
          (ensures messages_length (Seq.append a m) (k +! j) ==
                   Core_models.Option.Option_Some (la +! lm))
          (decreases v k)
  = let am = Seq.append a m in
    if v k = 0 then assert (Seq.equal am m)
    else match message_length a with
    | Core_models.Option.Option_None -> ()
    | Core_models.Option.Option_Some n ->
      lemma_message_length_append a m;
      let rest = Seq.slice a (v n) (Seq.length a) in
      assert (Seq.equal (Seq.slice am (v n) (Seq.length am)) (Seq.append rest m));
      match messages_length rest (k -! mk_usize 1) with
      | Core_models.Option.Option_None -> ()
      | Core_models.Option.Option_Some r ->
        lemma_messages_append rest m (k -! mk_usize 1) j r lm

/// No complete message at the start of `b`: the receiver keeps it buffered.
let lemma_message_length_none (b: t_Slice u8)
  : Lemma (requires Seq.length b < 4 \/
                    65536 * v (Seq.index b 1) + 256 * v (Seq.index b 2) + v (Seq.index b 3) >
                      Seq.length b - 4)
          (ensures message_length b == Core_models.Option.Option_None)
  = if Seq.length b >= 4 then P3.lemma_uint24_header b

#push-options "--fuel 1 --ifuel 1"
let lemma_client_receive_none (s: t_ClientState) (b: t_Slice u8)
  : Lemma (requires message_length b == Core_models.Option.Option_None)
          (ensures client_receive s b == Core_models.Option.Option_Some (s, mk_usize 0))
  = ()
#pop-options

#push-options "--fuel 1 --ifuel 1 --z3rlimit 40"
/// `client_receive` on a whole message `m` and then `rest`: one step of the
/// relation, with no key change after it, then the rest.
let lemma_client_receive_cons (s s': t_ClientState) (m rest: t_Slice u8)
  : Lemma (requires whole m /\ Seq.length m + Seq.length rest <= max_usize /\
                    client_sends s == false /\ client_key_change s' == false /\
                    client_step s (kind m) == Core_models.Option.Option_Some s')
          (ensures (match client_receive s (Seq.append m rest), client_receive s' rest with
                    | Core_models.Option.Option_Some (a, u), Core_models.Option.Option_Some (a', u') ->
                      a == a' /\ v u == Seq.length m + v u'
                    | Core_models.Option.Option_None, Core_models.Option.Option_None -> True
                    | _ -> False))
  = let b = Seq.append m rest in
    lemma_message_length_append m rest;
    assert (Seq.equal (Seq.slice b 0 (Seq.length m)) m);
    assert (Seq.equal (Seq.slice b (Seq.length m) (Seq.length b)) rest)
#pop-options

/// The Transcript-Hash input at `point` of a transcript extended past the
/// point's `context_messages` messages `a`.
let lemma_context (a m: t_Slice u8) (point: t_TranscriptPoint)
  : Lemma (requires messages_length a (context_messages point) ==
                      Core_models.Option.Option_Some (mk_usize (Seq.length a)) /\
                    Seq.length a + Seq.length m <= max_usize)
          (ensures context (Seq.append a m) point == Core_models.Option.Option_Some a)
  = lemma_messages_append a m (context_messages point) (mk_usize 0)
      (mk_usize (Seq.length a)) (mk_usize 0);
    assert (Seq.equal (Seq.slice (Seq.append a m) 0 (Seq.length a)) a)
#pop-options

#push-options "--fuel 1 --ifuel 1"
/// One step of `all_offered` on a list whose first extension is complete.
let lemma_all_offered_step (list: t_Slice u8)
  : Lemma (requires Seq.length list >= 4 /\
                    v (P3.uint16 (Seq.slice list 2 (Seq.length list))) <= Seq.length list - 4)
          (ensures (let n = v (P3.uint16 (Seq.slice list 2 (Seq.length list))) in
                    forall (offered: t_Slice u8).
                      all_offered list offered <==>
                      (P3.has offered (P3.uint16 list) /\
                       all_offered (Seq.slice list (4 + n) (Seq.length list)) offered)))
  = ()

/// `all_offered` holds on an empty list.
let lemma_all_offered_empty (list: t_Slice u8)
  : Lemma (requires Seq.length list == 0) (ensures forall (offered: t_Slice u8). all_offered list offered)
  = ()
#pop-options

/// The kept edges of both relations at concrete kinds (the HandshakeType
/// values, RFC 8446:1344–1357), for callers outside this module.
let lemma_edges ()
  : Lemma (client_step ClientState_Start (mk_usize 1) == Core_models.Option.Option_Some ClientState_WaitSh /\
           client_step ClientState_WaitSh (mk_usize 2) == Core_models.Option.Option_Some ClientState_WaitEe /\
           client_step ClientState_WaitEe (mk_usize 8) == Core_models.Option.Option_Some ClientState_WaitCertCr /\
           client_step ClientState_WaitCertCr (mk_usize 11) == Core_models.Option.Option_Some ClientState_WaitCv /\
           client_step ClientState_WaitCv (mk_usize 15) == Core_models.Option.Option_Some ClientState_WaitFinished /\
           client_step ClientState_WaitFinished (mk_usize 20) == Core_models.Option.Option_Some ClientState_RecvdFinished /\
           client_step ClientState_RecvdFinished (mk_usize 20) == Core_models.Option.Option_Some ClientState_Connected /\
           client_step ClientState_Connected (mk_usize 4) == Core_models.Option.Option_Some ClientState_Connected /\
           server_step ServerState_Start (mk_usize 1) == Core_models.Option.Option_Some ServerState_Negotiated /\
           server_step ServerState_Negotiated (mk_usize 2) == Core_models.Option.Option_Some ServerState_SentServerHello /\
           server_step ServerState_SentServerHello (mk_usize 8) == Core_models.Option.Option_Some ServerState_SentEncryptedExtensions /\
           server_step ServerState_SentEncryptedExtensions (mk_usize 11) == Core_models.Option.Option_Some ServerState_SentCertificate /\
           server_step ServerState_SentCertificate (mk_usize 15) == Core_models.Option.Option_Some ServerState_SentCertificateVerify /\
           server_step ServerState_SentCertificateVerify (mk_usize 20) == Core_models.Option.Option_Some ServerState_WaitFinished /\
           server_step ServerState_WaitFinished (mk_usize 20) == Core_models.Option.Option_Some ServerState_Connected)
  = ()
"#))]
pub(crate) fn context(transcript: &[u8], point: TranscriptPoint) -> Option<&[u8]> {
    match messages_length(transcript, context_messages(point)) {
        Option::None => None,
        Option::Some(n) => Some(&transcript[0..n]),
    }
}

/// The transcript of a trace: its messages concatenated, headers included
/// (RFC 8446:3481–3487).
#[cfg(test)]
pub(crate) fn transcript(trace: &[&[u8]]) -> Vec<u8> {
    trace.concat()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_tls13traces_internal as rfc;
    use crate::tls13utils::Bytes;

    fn hex(s: &str) -> Vec<u8> {
        Bytes::from_hex(s).declassify()
    }

    /// Every kind the matrix injects: the HandshakeType enum (RFC 8446:1344–1357),
    /// a HelloRetryRequest, and unassigned values.
    pub(crate) const ALL_KINDS: [usize; 16] = [
        0,
        CLIENT_HELLO as usize,
        SERVER_HELLO as usize,
        HELLO_RETRY_REQUEST,
        3,
        NEW_SESSION_TICKET as usize,
        END_OF_EARLY_DATA as usize,
        ENCRYPTED_EXTENSIONS as usize,
        CERTIFICATE as usize,
        CERTIFICATE_REQUEST as usize,
        CERTIFICATE_VERIFY as usize,
        FINISHED as usize,
        KEY_UPDATE as usize,
        99,
        MESSAGE_HASH as usize,
        255,
    ];

    const CLIENT_STATES: [ClientState; 8] = [
        ClientState::Start,
        ClientState::WaitSh,
        ClientState::WaitEe,
        ClientState::WaitCertCr,
        ClientState::WaitCv,
        ClientState::WaitFinished,
        ClientState::RecvdFinished,
        ClientState::Connected,
    ];
    const SERVER_STATES: [ServerState; 8] = [
        ServerState::Start,
        ServerState::Negotiated,
        ServerState::SentServerHello,
        ServerState::SentEncryptedExtensions,
        ServerState::SentCertificate,
        ServerState::SentCertificateVerify,
        ServerState::WaitFinished,
        ServerState::Connected,
    ];

    /// The relations allow exactly the edges listed in their doc comments.
    #[test]
    fn relations_allow_exactly_the_kept_edges() {
        use ClientState as C;
        use ServerState as S;
        let client_edges = [
            (C::Start, 1, C::WaitSh),
            (C::WaitSh, 2, C::WaitEe),
            (C::WaitEe, 8, C::WaitCertCr),
            (C::WaitCertCr, 11, C::WaitCv),
            (C::WaitCv, 15, C::WaitFinished),
            (C::WaitFinished, 20, C::RecvdFinished),
            (C::RecvdFinished, 20, C::Connected),
            (C::Connected, 4, C::Connected),
        ];
        for s in CLIENT_STATES {
            for k in ALL_KINDS {
                let expected = client_edges
                    .iter()
                    .find(|(a, b, _)| *a == s && *b == k)
                    .map(|e| e.2);
                assert_eq!(client_step(s, k), expected, "client {s:?} kind {k}");
            }
        }
        let server_edges = [
            (S::Start, 1, S::Negotiated),
            (S::Negotiated, 2, S::SentServerHello),
            (S::SentServerHello, 8, S::SentEncryptedExtensions),
            (S::SentEncryptedExtensions, 11, S::SentCertificate),
            (S::SentCertificate, 15, S::SentCertificateVerify),
            (S::SentCertificateVerify, 20, S::WaitFinished),
            (S::WaitFinished, 20, S::Connected),
        ];
        for s in SERVER_STATES {
            for k in ALL_KINDS {
                let expected = server_edges
                    .iter()
                    .find(|(a, b, _)| *a == s && *b == k)
                    .map(|e| e.2);
                assert_eq!(server_step(s, k), expected, "server {s:?} kind {k}");
            }
        }
        assert!(client_sends(C::Start) && client_sends(C::RecvdFinished));
        assert!(server_sends(S::Negotiated) && !server_sends(S::WaitFinished));
    }

    fn rfc8448_trace() -> [Vec<u8>; 7] {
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

    /// RFC 8448 §3's messages are an allowed client and server trace, one
    /// state per message, and the §4.4.1 contexts are its prefixes.
    #[test]
    fn rfc8448_trace_is_allowed() {
        let trace = rfc8448_trace();
        let parts: Vec<&[u8]> = trace.iter().map(|m| m.as_slice()).collect();
        let client = [
            ClientState::WaitSh,
            ClientState::WaitEe,
            ClientState::WaitCertCr,
            ClientState::WaitCv,
            ClientState::WaitFinished,
            ClientState::RecvdFinished,
            ClientState::Connected,
        ];
        let server = [
            ServerState::Negotiated,
            ServerState::SentServerHello,
            ServerState::SentEncryptedExtensions,
            ServerState::SentCertificate,
            ServerState::SentCertificateVerify,
            ServerState::WaitFinished,
            ServerState::Connected,
        ];
        for n in 1..=7 {
            let tx = transcript(&parts[0..n]);
            assert_eq!(run_client(ClientState::Start, &tx), Some(client[n - 1]));
            assert_eq!(run_server(ServerState::Start, &tx), Some(server[n - 1]));
        }
        let tx = transcript(&parts);
        let points = [
            (TranscriptPoint::HandshakeKeys, 2),
            (TranscriptPoint::ServerSignature, 4),
            (TranscriptPoint::ServerFinished, 5),
            (TranscriptPoint::ClientFinished, 6),
            (TranscriptPoint::Resumption, 7),
        ];
        for (p, n) in points {
            assert_eq!(context(&tx, p), Some(transcript(&parts[0..n]).as_slice()));
        }
        // The NewSessionTicket the server sends after (RFC 8448 line 764).
        let nst = hex(RFC8448_NST);
        let with_ticket = [tx.clone(), nst.clone()].concat();
        assert_eq!(
            run_client(ClientState::Start, &with_ticket),
            Some(ClientState::Connected)
        );
        assert_eq!(run_server(ServerState::Start, &with_ticket), None);
        // A transcript that does not split into whole messages is not one.
        assert_eq!(run_client(ClientState::Start, &tx[0..tx.len() - 1]), None);
        assert_eq!(kind(&hex(RFC8448_HRR)), HELLO_RETRY_REQUEST);
        assert_eq!(kind(&trace[1]), SERVER_HELLO as usize);
    }

    /// The server flight coalesced in one record, fragmented across records,
    /// and followed by data past a key change.
    #[test]
    fn rfc8448_flight_records() {
        let t = rfc8448_trace();
        let flight = [t[2].clone(), t[3].clone(), t[4].clone(), t[5].clone()].concat();
        assert_eq!(
            client_receive(ClientState::WaitEe, &flight),
            Some((ClientState::RecvdFinished, flight.len()))
        );
        // Fragmented at every byte: each prefix leaves the rest buffered.
        for cut in 1..flight.len() {
            let (s, used) = client_receive(ClientState::WaitEe, &flight[0..cut]).unwrap();
            let rest = [&flight[used..cut], &flight[cut..]].concat();
            assert_eq!(
                client_receive(s, &rest),
                Some((ClientState::RecvdFinished, rest.len()))
            );
        }
        // Anything after the server Finished in its record spans a key change.
        let trailing = [flight.clone(), [4u8, 0].to_vec()].concat();
        assert_eq!(client_receive(ClientState::WaitEe, &trailing), None);
        let sh_ee = [t[1].clone(), t[2].clone()].concat();
        assert_eq!(client_receive(ClientState::WaitSh, &sh_ee), None);
        assert_eq!(
            client_receive(ClientState::WaitSh, &t[1]),
            Some((ClientState::WaitEe, t[1].len()))
        );
        let ch_more = [t[0].clone(), t[6].clone()].concat();
        assert_eq!(server_receive(ServerState::Start, &ch_more), None);
        assert_eq!(
            server_receive(ServerState::WaitFinished, &t[6]),
            Some((ServerState::Connected, t[6].len()))
        );
        assert_eq!(server_receive(ServerState::Negotiated, &t[6]), None);
        assert_eq!(client_receive(ClientState::Start, &t[1]), None);
    }

    /// RFC 8448's ServerHello echoes its ClientHello's (empty) session id and
    /// carries only offered extensions; one altered byte or an unoffered
    /// extension breaks each rule.
    #[test]
    fn rfc8448_hello_pair_rules() {
        use crate::tls13formats::rfc8446_spec::read;
        let ch = read(&hex(rfc::client_hello)).unwrap();
        let sh = read(&hex(rfc::server_hello)).unwrap();
        assert!(!server_hello_must_reject_given(&ch, &sh));
        let mut other = read(&hex(rfc::server_hello)).unwrap();
        other.session = [1u8].to_vec();
        assert!(server_hello_must_reject_given(&ch, &other));
        let mut unoffered = read(&hex(rfc::server_hello)).unwrap();
        unoffered.extensions.extend_from_slice(&[0xfe, 0x0d, 0, 0]);
        assert!(server_hello_must_reject_given(&ch, &unoffered));
        assert!(all_offered(&sh.extensions, &ch.extensions));
    }

    /// The prefix is the RFC's description, byte for byte (RFC 8446:3850–3856,
    /// 3877–3878).
    #[test]
    fn signature_prefix() {
        let expected = [
            [0x20u8; 64].as_slice(),
            b"TLS 1.3, server CertificateVerify",
            &[0],
        ]
        .concat();
        assert_eq!(SERVER_SIGNATURE_PREFIX.as_slice(), expected.as_slice());
    }

    #[test]
    fn record_rules() {
        assert!(change_cipher_spec_dropped(true, &[1]));
        assert!(!change_cipher_spec_dropped(true, &[2]));
        assert!(!change_cipher_spec_dropped(false, &[1]));
        assert!(client_ccs_window(ClientState::WaitFinished));
        assert!(!client_ccs_window(ClientState::Connected));
        assert!(server_ccs_window(ServerState::WaitFinished));
        assert!(!server_ccs_window(ServerState::Start));
        assert!(client_accepts_application_data(ClientState::Connected));
        assert!(!client_accepts_application_data(ClientState::WaitFinished));
        assert!(server_accepts_application_data(ServerState::Connected));
        assert!(!server_accepts_application_data(ServerState::WaitFinished));
        assert!(
            client_key_change(ClientState::WaitEe) && server_key_change(ServerState::Negotiated)
        );
    }

    /// RFC 8448 §3, NewSessionTicket (line 764).
    pub(crate) const RFC8448_NST: &str = "04 00 00 c9 00 00 00 1e fa d6 aa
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
    pub(crate) const RFC8448_HRR: &str = "02 00 00 ac 03 03 cf 21 ad 74 e5 9a 61
         11 be 1d 8c 02 1e 65 b8 91 c2 a2 11 16 7a bb 8c 5e 07 9e 09 e2
         c8 a8 33 9c 00 13 01 00 00 84 00 33 00 02 00 17 00 2c 00 74 00
         72 71 dc d0 4b b8 8b c3 18 91 19 39 8a 00 00 00 00 ee fa fc 76
         c1 46 b8 23 b0 96 f8 aa ca d3 65 dd 00 30 95 3f 4e df 62 56 36
         e5 f2 1b b2 e2 3f cc 65 4b 1b 5b 40 31 8d 10 d1 37 ab cb b8 75
         74 e3 6e 8a 1f 02 5f 7d fa 5d 6e 50 78 1b 5e da 4a a1 5b 0c 8b
         e7 78 25 7d 16 aa 30 30 e9 e7 84 1d d9 e4 c0 34 22 67 e8 ca 0c
         af 57 1f b2 b7 cf f0 f9 34 b0 00 2b 00 02 03 04";
}
