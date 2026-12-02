//! # Public TLS 1.3 API
//!
//! This is the entry point for consumers of Bertie.
//! It defines the public API that users of Bertie use to establish TLS connections.
//!
//! **NOTE:** This is a low level TLS API that needs careful handling.
//!           We will add a more usable API on top in future. But the verifiable
//!           core of the protocol starts here.

#[allow(unused_imports)]
use hax_lib::ToInt;
#[cfg(hax)]
use hax_lib::ToProp;
use rand::CryptoRng;

use crate::{
    server::{ServerDB, ServerPubInfo},
    tls13crypto::*,
    tls13formats::{handshake_data::HandshakeType, *},
    tls13handshake::*,
    tls13keyscheduler::key_schedule::*,
    tls13record::*,
    tls13utils::*,
};

/// The TLS Client state.
#[cfg(feature = "client")]
#[cfg_attr(
    hax,
    hax_lib::fstar::after(
        interface,
        r#"
// P5 M2b: tls13api against the RFC 8446 handshake spec
// (src/tls13handshake/rfc8446_handshake_spec.rs). State mapping: that file's
// header and NOTES.md.
module HS = Bertie_tls.Tls13handshake.Rfc8446_handshake_spec
module P3 = Bertie_tls.Tls13formats.Rfc8446_spec
module H = Bertie_tls.Tls13handshake

/// The spec client after `n` messages of the server flight: EncryptedExtensions,
/// Certificate, CertificateVerify, Finished (A.1, restricted).
let flight_state (n: nat) : HS.t_ClientState =
  if n = 0 then HS.ClientState_WaitEe
  else if n = 1 then HS.ClientState_WaitCertCr
  else if n = 2 then HS.ClientState_WaitCv
  else if n = 3 then HS.ClientState_WaitFinished
  else HS.ClientState_RecvdFinished

/// `ClientH`'s buffer: the spec client in WAIT_EE receives these bytes (complete
/// messages in order, an incomplete tail kept; RFC 8446:1383–1386, 4335–4336)
/// without rejecting them and before the server Finished.
[@@ "opaque_to_smt"]
let flight_buffered (b: t_Slice u8) : prop =
  match HS.client_receive HS.ClientState_WaitEe b with
  | Core_models.Option.Option_Some (s, _) -> s <> HS.ClientState_RecvdFinished
  | _ -> False

/// The ClientHello `ch` and the ServerHello `sh` pass every receiver rule of the
/// spec, including the two that need both: legacy_session_id_echo
/// (RFC 8446:1720–1726) and offered extensions only (1988–1992).
[@@ "opaque_to_smt"]
let hello_pair_accepted (ch sh: t_Slice u8) : prop =
  match P3.read ch, P3.read sh with
  | Core_models.Option.Option_Some c, Core_models.Option.Option_Some h ->
    h.P3.f_client == false /\ ~(P3.receiver_must_reject h) /\
    ~(HS.server_hello_must_reject_given c h)
  | _ -> False

/// What `check_session_id_echo` establishes about a ServerHello `m`.
let session_echo_ok (m: t_Slice u8) : prop =
  match P3.read m with
  | Core_models.Option.Option_Some h ->
    h.P3.f_client == false ==> P3.vec h.P3.f_session == Seq.create 32 (mk_u8 0)
  | _ -> True

/// What `check_server_hello_extensions_offered` establishes about a
/// ServerHello `m`: every extension type is one a ClientHello offering 43 and
/// 51 offered.
let extensions_offered_ok (m: t_Slice u8) : prop =
  match P3.read m with
  | Core_models.Option.Option_Some h ->
    h.P3.f_client == false ==>
    (forall (offered: t_Slice u8).
       (forall (k: usize). (v k == 43 \/ v k == 51) ==> P3.has offered k) ==>
       HS.all_offered (P3.vec h.P3.f_extensions) offered)
  | _ -> True

let client0_tx (st: H.t_ClientPostClientHello) = H.txr (H.ClientPostClientHello?._5 st)
let clienth_tx (st: H.t_ClientPostServerHello) = H.txr (H.ClientPostServerHello?._7 st)
let client1_tx (st: H.t_ClientPostClientFinished) = H.txr (H.ClientPostClientFinished?._5 st)

/// P5 design 2: each `Client` state maps to a spec state, and its transcript is
/// the spec transcript.
[@@ "opaque_to_smt"]
let client_inv (c: t_Client) : prop =
  match c with
  | Client_Client0 st _ ->
    ~(Bertie_tls.Tls13crypto.impl_5__psk_mode (H.ClientPostClientHello?._1 st)) /\
    H.client_tx HS.ClientState_WaitSh (mk_usize 1) (client0_tx st) /\ H.ch_sent (client0_tx st)
  | Client_ClientH st _ _ buf ->
    ~(Bertie_tls.Tls13crypto.impl_5__psk_mode (H.ClientPostServerHello?._2 st)) /\
    H.client_tx HS.ClientState_WaitEe (mk_usize 2) (clienth_tx st) /\
    flight_buffered (Bertie_tls.Tls13formats.Handshake_data.hraw buf)
  | Client_Client1 st _ -> H.client_tx HS.ClientState_Connected (mk_usize 7) (client1_tx st)

/// What `read_handshake` did, besides keeping `client_inv`: in `Client0`, the
/// ServerHello record's message joins the transcript and passes the hello-pair
/// rules; in `ClientH`, the decrypted bytes join the buffer, in order, and when
/// the flight completes, the transcript is the old one, then exactly the whole
/// buffer, then the client Finished.
[@@ "opaque_to_smt"]
let client_read_handshake (c: t_Client) (bytes: Bertie_tls.Tls13utils.Byte_types.t_Bytes) (c1: t_Client) : prop =
  match c, c1 with
  | Client_Client0 st _, Client_ClientH st1 _ _ buf ->
    Seq.length (Bertie_tls.Tls13formats.Handshake_data.hraw buf) == 0 /\
    (match Bertie_tls.Tls13formats.get_handshake_record bytes with
     | Core_models.Result.Result_Ok sf ->
       clienth_tx st1 == Seq.append (client0_tx st) (Bertie_tls.Tls13formats.Handshake_data.hraw sf) /\
       hello_pair_accepted (client0_tx st) (Bertie_tls.Tls13formats.Handshake_data.hraw sf)
     | _ -> False)
  | Client_ClientH st _ cs buf, Client_ClientH st1 _ _ buf1 ->
    clienth_tx st1 == clienth_tx st /\
    (match Bertie_tls.Tls13record.decrypt_handshake bytes cs with
     | Core_models.Result.Result_Ok (hd, _) ->
       Bertie_tls.Tls13formats.Handshake_data.hraw buf1 ==
         Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw buf)
                    (Bertie_tls.Tls13formats.Handshake_data.hraw hd)
     | _ -> False)
  | Client_ClientH st _ cs buf, Client_Client1 st1 _ ->
    (match Bertie_tls.Tls13record.decrypt_handshake bytes cs with
     | Core_models.Result.Result_Ok (hd, _) ->
       let t = Seq.append (clienth_tx st)
                 (Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw buf)
                             (Bertie_tls.Tls13formats.Handshake_data.hraw hd)) in
       Seq.length t <= Seq.length (client1_tx st1) /\ Seq.slice (client1_tx st1) 0 (Seq.length t) == t
     | _ -> False)
  | _ -> False
"#
    )
)]
pub enum Client {
    /// The initial client handshake state.
    Client0(ClientPostClientHello, Option<ClientCipherState0>),

    /// The client handshake state after receiving the server hello message.
    ClientH(
        ClientPostServerHello,
        Option<ClientCipherState0>,
        DuplexCipherStateH,
        handshake_data::HandshakeData,
    ),

    /// The client handshake state after finishing the handshake.
    Client1(ClientPostClientFinished, DuplexCipherState1),
}

/// Check if the client is using a PSK mode or not.
///
/// Returns `true` if the client is in PSK mode and `false` otherwise.
#[cfg(feature = "client")]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
// P5 M2b proof lemmas (F* only; no executable code).

/// bertie's legacy_session_id is 32 zero bytes.
let lemma_legacy_session_id ()
  : Lemma ((Bertie_tls.Tls13formats.v_LEGACY_SESSION_ID <: t_Slice u8) == Seq.create 32 (mk_u8 0))
  = let x = Bertie_tls.Tls13utils.v_U8 (mk_u8 0) in
    Rust_primitives.Integers.mk_int_v_lemma x;
    assert (x == mk_u8 0)

/// A ClientHello offering extension types 43 and 51 offers every `k` of
/// those values.
let lemma_offers (l: t_Slice u8)
  : Lemma (P3.has l Bertie_tls.Tls13formats.ext_supported_versions /\
           P3.has l Bertie_tls.Tls13formats.ext_key_share ==>
           (forall (k: usize). (v k == 43 \/ v k == 51) ==> P3.has l k))
  = let aux (k: usize)
      : Lemma ((P3.has l Bertie_tls.Tls13formats.ext_supported_versions /\
                P3.has l Bertie_tls.Tls13formats.ext_key_share) ==>
               ((v k == 43 \/ v k == 51) ==> P3.has l k))
      = Rust_primitives.Integers.mk_int_v_lemma k
    in
    FStar.Classical.forall_intro aux

/// The empty buffer: nothing received yet.
let lemma_flight_empty (b: t_Slice u8)
  : Lemma (requires Seq.length b == 0) (ensures flight_buffered b)
  = reveal_opaque (`%flight_buffered) (flight_buffered b);
    HS.lemma_message_length_none b;
    HS.lemma_client_receive_none HS.ClientState_WaitEe b

/// `read_handshake` in `Client0`: the ServerHello record `bytes`.
let lemma_read_client0 (c: t_Client) (bytes: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (sf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) (cstate: H.t_ClientPostServerHello)
    (cipher1: Bertie_tls.Tls13record.t_DuplexCipherStateH)
    (buf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
  : Lemma (requires
             Client_Client0? c /\
             Bertie_tls.Tls13formats.get_handshake_record bytes == Core_models.Result.Result_Ok sf /\
             H.ClientPostServerHello?._2 cstate == H.ClientPostClientHello?._1 (Client_Client0?._0 c) /\
             H.server_hello_step (H.ClientPostClientHello?._5 (Client_Client0?._0 c))
               (H.ClientPostServerHello?._7 cstate) sf /\
             session_echo_ok (Bertie_tls.Tls13formats.Handshake_data.hraw sf) /\
             extensions_offered_ok (Bertie_tls.Tls13formats.Handshake_data.hraw sf) /\
             Seq.length (Bertie_tls.Tls13formats.Handshake_data.hraw buf) == 0)
          (ensures (let c1 = Client_ClientH cstate (Client_Client0?._1 c) cipher1 buf in
                    client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1))
  = let st = Client_Client0?._0 c in
    let c1 = Client_ClientH cstate (Client_Client0?._1 c) cipher1 buf in
    let t0 = client0_tx st in
    let sh = Bertie_tls.Tls13formats.Handshake_data.hraw sf in
    reveal_opaque (`%H.server_hello_step)
      (H.server_hello_step (H.ClientPostClientHello?._5 st) (H.ClientPostServerHello?._7 cstate) sf);
    lemma_flight_empty (Bertie_tls.Tls13formats.Handshake_data.hraw buf);
    introduce client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1
    with _. begin
      reveal_opaque (`%client_inv) (client_inv c);
      reveal_opaque (`%client_inv) (client_inv c1);
      reveal_opaque (`%client_read_handshake) (client_read_handshake c bytes c1);
      reveal_opaque (`%hello_pair_accepted) (hello_pair_accepted t0 sh);
      assert (H.ch_sent t0 /\ H.sh_received sh);
      match P3.read t0, P3.read sh with
      | Core_models.Option.Option_Some (ch: P3.t_Hello), Core_models.Option.Option_Some (h: P3.t_Hello) ->
        lemma_offers (P3.vec (P3.Mkt_Hello?.f_extensions ch));
        assert (P3.vec (P3.Mkt_Hello?.f_session h) == P3.vec (P3.Mkt_Hello?.f_session ch));
        assert (HS.all_offered (P3.vec (P3.Mkt_Hello?.f_extensions h)) (P3.vec (P3.Mkt_Hello?.f_extensions ch)));
        assert (~(HS.server_hello_must_reject_given ch h))
      | _ -> ()
    end

/// `read_handshake` in `ClientH`, before the flight's Finished.
let lemma_read_clienth_more (c: t_Client) (bytes: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (hd: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (chs: Bertie_tls.Tls13record.t_DuplexCipherStateH)
    (buf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) (count: usize)
  : Lemma (requires
             Client_ClientH? c /\
             Bertie_tls.Tls13record.decrypt_handshake bytes (Client_ClientH?._2 c) ==
               Core_models.Result.Result_Ok (hd, chs) /\
             Bertie_tls.Tls13formats.Handshake_data.hraw buf ==
               Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw (Client_ClientH?._3 c))
                          (Bertie_tls.Tls13formats.Handshake_data.hraw hd) /\
             v count < 4 /\
             (match HS.client_receive (flight_state 0) (Bertie_tls.Tls13formats.Handshake_data.hraw buf) with
              | Core_models.Option.Option_Some (s, _) -> s == flight_state (v count)
              | _ -> False))
          (ensures (let c1 = Client_ClientH (Client_ClientH?._0 c) (Client_ClientH?._1 c) chs buf in
                    client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1))
  = let c1 = Client_ClientH (Client_ClientH?._0 c) (Client_ClientH?._1 c) chs buf in
    reveal_opaque (`%flight_buffered) (flight_buffered (Bertie_tls.Tls13formats.Handshake_data.hraw buf));
    introduce client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1
    with _. begin
      reveal_opaque (`%client_inv) (client_inv c);
      reveal_opaque (`%client_inv) (client_inv c1);
      reveal_opaque (`%client_read_handshake) (client_read_handshake c bytes c1)
    end

/// `read_handshake` in `ClientH`, when the flight's Finished is in.
let lemma_read_clienth_done (c: t_Client) (bytes: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (hd: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (chs: Bertie_tls.Tls13record.t_DuplexCipherStateH)
    (buf cfin: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (cstate1: H.t_ClientPostClientFinished) (cipher1: Bertie_tls.Tls13record.t_DuplexCipherState1)
  : Lemma (requires
             Client_ClientH? c /\
             Bertie_tls.Tls13record.decrypt_handshake bytes (Client_ClientH?._2 c) ==
               Core_models.Result.Result_Ok (hd, chs) /\
             Bertie_tls.Tls13formats.Handshake_data.hraw buf ==
               Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw (Client_ClientH?._3 c))
                          (Bertie_tls.Tls13formats.Handshake_data.hraw hd) /\
             (~(Bertie_tls.Tls13crypto.impl_5__psk_mode (H.ClientPostServerHello?._2 (Client_ClientH?._0 c))) ==>
              H.client_flight_step (H.ClientPostServerHello?._7 (Client_ClientH?._0 c))
                (H.ClientPostClientFinished?._5 cstate1) buf cfin))
          (ensures (let c1 = Client_Client1 cstate1 cipher1 in
                    client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1))
  = let cstate = Client_ClientH?._0 c in
    let c1 = Client_Client1 cstate1 cipher1 in
    let t = Seq.append (clienth_tx cstate) (Bertie_tls.Tls13formats.Handshake_data.hraw buf) in
    let cf = Bertie_tls.Tls13formats.Handshake_data.hraw cfin in
    introduce client_inv c ==> client_inv c1 /\ client_read_handshake c bytes c1
    with _. begin
      reveal_opaque (`%client_inv) (client_inv c);
      reveal_opaque (`%client_inv) (client_inv c1);
      reveal_opaque (`%client_read_handshake) (client_read_handshake c bytes c1);
      reveal_opaque (`%H.client_flight_step)
        (H.client_flight_step (H.ClientPostServerHello?._7 cstate) (H.ClientPostClientFinished?._5 cstate1) buf cfin);
      assert (client1_tx cstate1 == Seq.append t cf);
      FStar.Seq.Properties.append_slices t cf
    end
"#
    )
)]
pub fn in_psk_mode(c: &Client) -> bool {
    match c {
        Client::Client0(cstate, _) => algs_post_client_hello(cstate).psk_mode(),
        Client::ClientH(cstate, _, _, _) => algs_post_server_hello(cstate).psk_mode(),
        Client::Client1(cstate, _) => algs_post_client_finished(cstate).psk_mode(),
    }
}

/// Retrieves the Servers' public information (name, certificate, public key, ticket)
/// The application MUST call this function to retrieve and validate the (optional)
/// certificate, and check that it correspods to the server name and the public key,
/// before reading or writing any sensitive data on the channel.
///
/// If the connection has no certificate, then `in_psk_mode` above will return true,
/// and the session ticket in the server info is the one used for the connection.
///
/// Returns a `ServerPubInfo`
#[cfg(feature = "client")]
pub fn get_server_info(c: &Client) -> ServerPubInfo {
    match c {
        Client::Client0(cstate, _) => server_info_post_client_hello(cstate),
        Client::ClientH(cstate, _, _, _) => server_info_post_server_hello(cstate),
        Client::Client1(cstate, _) => server_info_post_client_finished(cstate),
    }
}

/// The type of the server flight message at `position`, in the only order
/// bertie's configuration allows (RFC 8446 §2 and A.1, without
/// HelloRetryRequest, PSK, early data or CertificateRequest).
#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Some(_) => position < 4,
    None => true })]
fn server_flight_type(position: usize) -> Option<HandshakeType> {
    match position {
        0 => Some(HandshakeType::EncryptedExtensions),
        1 => Some(HandshakeType::Certificate),
        2 => Some(HandshakeType::CertificateVerify),
        3 => Some(HandshakeType::Finished),
        _ => None,
    }
}

/// Check that every complete handshake message in `buf`, the first one at
/// flight `position`, has the type the server flight allows there (RFC
/// 8446:1383–1386). An incomplete message at the end stays buffered
/// (4335–4336), so `buf` holds at most four messages of declared length.
/// Returns the flight position after the last complete message: 4 once the
/// Finished is in.
#[cfg(feature = "client")]
#[hax_lib::requires(position <= 4)]
#[hax_lib::decreases(buf.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Ok(count) => (position <= count && count <= 4).to_prop().and(fstar!(
        "v count < 4 ==>
           (match HS.client_receive (flight_state (v position))
                    (Bertie_tls.Tls13formats.Handshake_data.hraw buf) with
            | Core_models.Option.Option_Some (s, _) -> s == flight_state (v count)
            | _ -> False)")),
    _ => true.to_prop() })]
fn check_server_flight(
    buf: &handshake_data::HandshakeData,
    position: usize,
) -> Result<usize, TLSError> {
    match buf.next_handshake_message() {
        Err(_) => {
            #[cfg(hax)]
            hax_lib::fstar!(
                "HS.lemma_message_length_none (Bertie_tls.Tls13formats.Handshake_data.hraw buf);
                 HS.lemma_client_receive_none (flight_state (v position))
                   (Bertie_tls.Tls13formats.Handshake_data.hraw buf)"
            );
            Ok(position)
        }
        Ok((message, rest)) => match server_flight_type(position) {
            None => Err(PARSE_FAILED),
            Some(expected) => {
                message.as_handshake_message(expected)?;
                let count = check_server_flight(&rest, position + 1)?;
                #[cfg(hax)]
                hax_lib::fstar!(
                    "HS.lemma_edges ();
         let m = Bertie_tls.Tls13formats.Handshake_data.hraw message in
                     let r = Bertie_tls.Tls13formats.Handshake_data.hraw rest in
                     Seq.lemma_split (Bertie_tls.Tls13formats.Handshake_data.hraw buf) (Seq.length m);
                     HS.lemma_whole m;
                     HS.lemma_kind_type m;
                     if v count < 4 then
                       HS.lemma_client_receive_cons (flight_state (v position))
                         (flight_state (v position + 1)) m r"
                );
                Ok(count)
            }
        },
    }
}

/// Check that the handshake content of a record received after the handshake
/// is one or more complete NewSessionTicket messages, which bertie ignores
/// (RFC 8446:4057). Any other message is unexpected (1383–1386): KeyUpdate
/// and CertificateRequest are outside bertie's configuration. A message split
/// across records is rejected, because `Client1` keeps no handshake buffer.
#[cfg(feature = "client")]
#[hax_lib::decreases(messages.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Ok(()) => fstar!("match HS.client_receive HS.ClientState_Connected
                          (Bertie_tls.Tls13formats.Handshake_data.hraw messages) with
        | Core_models.Option.Option_Some (s, used) ->
          s == HS.ClientState_Connected /\\
          v used == Seq.length (Bertie_tls.Tls13formats.Handshake_data.hraw messages)
        | _ -> False"),
    _ => true.to_prop() })]
fn check_new_session_tickets(messages: &handshake_data::HandshakeData) -> Result<(), TLSError> {
    let (message, rest) = messages.next_handshake_message()?;
    // new_session_ticket(4) (RFC 8446:1354). The type byte through
    // `u8_value`, whose value F* callers see, instead of
    // `as_handshake_message`: same check and error on a framed message.
    if u8_value(message.0.as_raw()[0]) != 4 {
        return Err(PARSE_FAILED);
    }
    #[cfg(hax)]
    hax_lib::fstar!(
        "HS.lemma_edges ();
         let m = Bertie_tls.Tls13formats.Handshake_data.hraw message in
         let r = Bertie_tls.Tls13formats.Handshake_data.hraw rest in
         Seq.lemma_split (Bertie_tls.Tls13formats.Handshake_data.hraw messages) (Seq.length m);
         HS.lemma_whole m;
         HS.lemma_kind_type m;
         Rust_primitives.Integers.mk_int_v_lemma (HS.kind m);
         HS.lemma_client_receive_cons HS.ClientState_Connected HS.ClientState_Connected m r;
         if Seq.length r = 0 then HS.lemma_client_receive_none HS.ClientState_Connected r"
    );
    if rest.len() == 0 {
        Ok(())
    } else {
        check_new_session_tickets(&rest)
    }
}

/// Check that the ServerHello echoes the legacy_session_id bertie sent (RFC
/// 8446:1720–1726). Not part of `parse_server_hello`, which also re-parses
/// bertie's own ServerHello, where the echo is the client's session id.
#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Ok(()) => fstar!("session_echo_ok (Bertie_tls.Tls13formats.Handshake_data.hraw server_hello)"),
    _ => true.to_prop() })]
fn check_session_id_echo(server_hello: &handshake_data::HandshakeData) -> Result<(), TLSError> {
    let handshake_data::HandshakeData(sh) =
        server_hello.as_handshake_message(HandshakeType::ServerHello)?;
    // legacy_version (2 bytes) and random (32 bytes) come before the echo.
    check(sh.len() >= 35)?;
    let echo_len = length_u8_encoded(sh.raw_slice(34..sh.len()))?;
    match check_eq_with_slice(&LEGACY_SESSION_ID, sh.as_raw(), 35, 35 + echo_len) {
        Ok(()) => {
            #[cfg(hax)]
            hax_lib::fstar!(
                "let m = Bertie_tls.Tls13formats.Handshake_data.hraw server_hello in
                 Seq.slice_slice m 4 (Seq.length m) 35 (35 + v echo_len);
                 lemma_legacy_session_id ();
                 if Core_models.Option.Option_Some? (P3.read m) &&
                    (Core_models.Option.Option_Some?._0 (P3.read m)).P3.f_client = false
                 then begin HS.lemma_read_server_hello_fields m end"
            );
            Ok(())
        }
        Err(_) => Err(NEGOTIATION_MISMATCH),
    }
}

/// Check that the ServerHello carries only extensions bertie's ClientHello
/// offered and that a ServerHello may carry: supported_versions and key_share
/// (RFC 8446:1988–1992, §4.2). Not part of `parse_server_hello`, which judges
/// a ServerHello without knowing the ClientHello.
#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Ok(()) => fstar!("extensions_offered_ok (Bertie_tls.Tls13formats.Handshake_data.hraw server_hello)"),
    _ => true.to_prop() })]
fn check_server_hello_extensions_offered(
    server_hello: &handshake_data::HandshakeData,
) -> Result<(), TLSError> {
    let handshake_data::HandshakeData(sh) =
        server_hello.as_handshake_message(HandshakeType::ServerHello)?;
    // legacy_version (2 bytes) and random (32 bytes) come before the echo.
    check(sh.len() >= 35)?;
    let after_echo = 35 + length_u8_encoded(sh.raw_slice(34..sh.len()))?;
    // cipher_suite (2), legacy_compression_method (1), extensions length (2).
    check(sh.len() - after_echo >= 5)?;
    let result = check_offered_extension_types(sh.raw_slice(after_echo + 5..sh.len()));
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw server_hello in
         Seq.slice_slice m 4 (Seq.length m) (v after_echo + 5) (Seq.length m - 4);
         if Core_models.Option.Option_Some? (P3.read m) &&
            (Core_models.Option.Option_Some?._0 (P3.read m)).P3.f_client = false
         then HS.lemma_read_server_hello_fields m"
    );
    result
}

/// Check that every extension in the list `extensions` is supported_versions
/// (43) or key_share (51).
#[cfg(feature = "client")]
#[hax_lib::decreases(extensions.len().to_int())]
#[hax_lib::fstar::options("--fuel 1 --z3rlimit 30")]
#[hax_lib::ensures(|result| match result {
    Ok(()) => fstar!("forall (offered: t_Slice u8).
        (forall (k: usize). (v k == 43 \\/ v k == 51) ==> P3.has offered k) ==>
        HS.all_offered extensions offered"),
    _ => true.to_prop() })]
fn check_offered_extension_types(extensions: &[U8]) -> Result<(), TLSError> {
    if extensions.is_empty() {
        #[cfg(hax)]
        hax_lib::fstar!("HS.lemma_all_offered_empty extensions");
        Ok(())
    } else if extensions.len() < 4 {
        Err(PARSE_FAILED)
    } else if u8_value(extensions[0]) != 0
        || (u8_value(extensions[1]) != 0x2b && u8_value(extensions[1]) != 0x33)
    {
        Err(UNSUPPORTED)
    } else {
        let len = length_u16_encoded_slice(&extensions[2..extensions.len()])?;
        let result = check_offered_extension_types(&extensions[4 + len..extensions.len()]);
        #[cfg(hax)]
        hax_lib::fstar!(
            "assert (v len == v (P3.uint16 (Seq.slice extensions 2 (Seq.length extensions))));
             HS.lemma_all_offered_step extensions;
             assert (v (P3.uint16 extensions) == 43 \\/ v (P3.uint16 extensions) == 51)"
        );
        result
    }
}

#[cfg(feature = "client")]
#[hax_lib::attributes]
impl Client {
    /// Start a TLS handshake as client.
    /// Note that Bertie clients only support a single ciphersuite at a time and
    /// do not perform ciphersuite negotiation.
    ///
    /// This function takes the
    /// * `ciphersuite` to use for this client
    /// * `server_name` for the server to connect to
    /// * `session_ticket` for an optional session ticket
    /// * `psk` for an optional pre-shared-key
    /// * `entropy` for the randomness required in the handshake
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// client hello record as bytes, and the [`Client`] state as the second element.
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, c)) => fstar!("Client_Client0? c /\\ client_inv c"),
        _ => true.to_prop() })]
    pub fn connect<R: CryptoRng>(
        ciphersuite: Algorithms,
        server_name: &Bytes,
        session_ticket: Option<Bytes>,
        psk: Option<Key>,
        rng: &mut R,
        ks: &mut TLSkeyscheduler,
    ) -> Result<(Bytes, Self), TLSError> {
        ciphersuite.validate()?;
        let (client_hello, cipherstate0, client_state) =
            client_init(ciphersuite, server_name, session_ticket, psk, rng, ks)?;
        #[cfg(all(hax, not(feature = "hax-pv")))]
        hax_lib::fstar!(
            "Bertie_tls.Tls13crypto.lemma_psk_mode_field ciphersuite;
             reveal_opaque (`%H.client_hello_step)
               (H.client_hello_step (H.ClientPostClientHello?._5 client_state) client_hello);
             reveal_opaque (`%client_inv) (client_inv (Client_Client0 client_state cipherstate0))"
        );
        let mut client_hello_record = handshake_record(client_hello)?;
        client_hello_record[2] = U8(0x01);
        Ok((
            client_hello_record,
            Client::Client0(client_state, cipherstate0),
        ))
    }

    // This function reads handshake records and decrypts them using the TLS 1.3 record protocol
    // A slightly modified version would work for QUIC
    /// Read the next handshake Message.
    ///
    /// This function takes the current state and `handshake_bytes` and returns
    /// the next state or a [`TLSError`].
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// next client handshake message as bytes option, and the next [`Client`] state as
    /// the second element.
    /// If there's no handshake message, the first element is [`None`].
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, c1)) => fstar!("client_inv self ==> client_inv c1 /\\ client_read_handshake self handshake_bytes c1"),
        _ => true.to_prop() })]
    #[hax_lib::fstar::options("--split_queries always")]
    pub fn read_handshake(
        self,
        handshake_bytes: &Bytes,
        ks: &mut TLSkeyscheduler,
    ) -> Result<(Option<Bytes>, Self), TLSError> {
        match self {
            Client::Client0(state, cipher_state) => {
                let sf = get_handshake_record(handshake_bytes)?;
                let (cipher1, cstate) = client_set_params(&sf, state, ks)?;
                check_session_id_echo(&sf)?;
                check_server_hello_extensions_offered(&sf)?;
                // The tuple constructor, not `HandshakeData::from`: F* callers
                // do not see the postconditions of trait implementations.
                let buf = handshake_data::HandshakeData(Bytes::new());
                #[cfg(hax)]
                hax_lib::fstar!("lemma_read_client0 self handshake_bytes sf cstate cipher1 buf");
                Ok((None, Client::ClientH(cstate, cipher_state, cipher1, buf)))
            }
            Client::ClientH(cstate, cipher0, cipher_hs, buf) => {
                let (hd, cipher_hs) = decrypt_handshake(handshake_bytes, cipher_hs)?;
                let buf = buf.concat(&hd)?;
                let count = check_server_flight(&buf, 0)?;
                // After the check the two tests agree: the only complete
                // Finished can be the fourth flight message.
                if buf.find_handshake_message(HandshakeType::Finished, 0) || count == 4 {
                    let (cfin, cipher1, cstate1) = client_finish(&buf, cstate, ks)?;
                    #[cfg(hax)]
                    hax_lib::fstar!(
                        "lemma_read_clienth_done self handshake_bytes hd cipher_hs buf cfin cstate1 cipher1"
                    );
                    let (cf_rec, _cipher_hs) = encrypt_handshake(cfin, 0, cipher_hs)?;
                    Ok((Some(cf_rec), Client::Client1(cstate1, cipher1)))
                } else {
                    #[cfg(hax)]
                    hax_lib::fstar!(
                        "Rust_primitives.Integers.mk_int_v_lemma count;
                         assert (v count < 4);
                         assert (flight_state (v (mk_usize 0)) == flight_state 0);
                         assert (match HS.client_receive (flight_state (v (mk_usize 0)))
                                        (Bertie_tls.Tls13formats.Handshake_data.hraw buf) with
                                 | Core_models.Option.Option_Some (s, _) -> s == flight_state (v count)
                                 | _ -> False);
                         lemma_read_clienth_more self handshake_bytes hd cipher_hs buf count"
                    );
                    Ok((None, Client::ClientH(cstate, cipher0, cipher_hs, buf)))
                }
            }
            _ => Err(INCORRECT_STATE),
        }
    }

    /// Read application data and session tickets.
    ///
    /// This function can be used when the TLS handshake is complete, to read
    /// application data and session tickets from the server.
    ///
    /// It takes the current state and `message_bytes` and returns
    /// the next state or a [`TLSError`].
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// application data as bytes option, and the new [`Client`] state as the second element.
    /// If there's no application data, the first element is [`None`].
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, c1)) => fstar!("match self, c1 with
            | Client_Client1 st cs, Client_Client1 st1 _ ->
              client1_tx st1 == client1_tx st /\\
              (match Bertie_tls.Tls13record.decrypt_data_or_hs message_bytes cs with
               | Core_models.Result.Result_Ok (Bertie_tls.Tls13formats.Wire_types.ContentType_Handshake, hd, _) ->
                 (match HS.client_receive HS.ClientState_Connected (Bertie_tls.Tls13formats.Handshake_data.braw hd) with
                  | Core_models.Option.Option_Some (s, used) ->
                    s == HS.ClientState_Connected /\\
                    v used == Seq.length (Bertie_tls.Tls13formats.Handshake_data.braw hd)
                  | _ -> False)
               | Core_models.Result.Result_Ok (Bertie_tls.Tls13formats.Wire_types.ContentType_ApplicationData, _, _) ->
                 HS.client_accepts_application_data HS.ClientState_Connected
               | _ -> False)
            | _ -> False"),
        _ => true.to_prop() })]
    pub fn read(self, message_bytes: &Bytes) -> Result<(Option<AppData>, Self), TLSError> {
        match self {
            Client::Client1(state, cipher1) => {
                let (ty, hd, cipher1) = decrypt_data_or_hs(message_bytes, cipher1)?;
                match ty {
                    ContentType::ApplicationData => {
                        Ok((Some(AppData::new(hd)), Client::Client1(state, cipher1)))
                    }
                    ContentType::Handshake => {
                        check_new_session_tickets(&handshake_data::HandshakeData(hd))?;
                        Ok((None, Client::Client1(state, cipher1)))
                    }
                    _ => Err(PARSE_FAILED),
                }
            }
            _ => Err(INCORRECT_STATE),
        }
    }

    /// Send application data to the server.
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// encrypted `application_data` as bytes, and the new [`Client`] state as the second element.
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, c1)) => fstar!("match self, c1 with
            | Client_Client1 st _, Client_Client1 st1 _ -> st1 == st
            | _ -> False"),
        _ => true.to_prop() })]
    pub fn write(self, application_data: AppData) -> Result<(Bytes, Client), TLSError> {
        match self {
            Client::Client1(cstate, cipher1) => {
                let (by, cipher1) = encrypt_data(application_data, 0, cipher1)?;
                Ok((by, Client::Client1(cstate, cipher1)))
            }
            _ => Err(INCORRECT_STATE),
        }
    }
}

/// The TLS server state.
#[cfg_attr(
    hax,
    hax_lib::fstar::after(
        interface,
        r#"
let serverh_tx (st: Bertie_tls.Tls13handshake.t_ServerPostServerFinished) =
  Bertie_tls.Tls13handshake.txr (Bertie_tls.Tls13handshake.ServerPostServerFinished?._5 st)
let server1_tx (st: Bertie_tls.Tls13handshake.t_ServerPostClientFinished) =
  Bertie_tls.Tls13handshake.txr (Bertie_tls.Tls13handshake.ServerPostClientFinished?._4 st)

/// P5 design 2 for the server: `ServerH` is WAIT_FINISHED, `Server1` CONNECTED,
/// each holding the spec transcript.
let server_inv (s: t_Server) : prop =
  match s with
  | Server_ServerH st _ _ _ ->
    Bertie_tls.Tls13handshake.server_tx
      Bertie_tls.Tls13handshake.Rfc8446_handshake_spec.ServerState_WaitFinished (mk_usize 6) (serverh_tx st)
  | Server_Server1 st _ ->
    Bertie_tls.Tls13handshake.server_tx
      Bertie_tls.Tls13handshake.Rfc8446_handshake_spec.ServerState_Connected (mk_usize 7) (server1_tx st)
"#
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::after(
        r#"
/// `Server::read_handshake` in `ServerH`: the client Finished record.
let lemma_server_read_handshake (s: t_Server) (bytes: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (chs: Bertie_tls.Tls13record.t_DuplexCipherStateH)
    (st1: Bertie_tls.Tls13handshake.t_ServerPostClientFinished)
  : Lemma (requires
             Server_ServerH? s /\
             Bertie_tls.Tls13record.decrypt_handshake bytes (Server_ServerH?._2 s) ==
               Core_models.Result.Result_Ok (cf, chs) /\
             (let st = Server_ServerH?._0 s in
              Bertie_tls.Tls13handshake.client_finished_received_step
                (Bertie_tls.Tls13crypto.impl_5__hash (Bertie_tls.Tls13handshake.ServerPostServerFinished?._2 st))
                (Bertie_tls.Tls13handshake.ServerPostServerFinished?._5 st)
                (Bertie_tls.Tls13handshake.ServerPostClientFinished?._4 st1)
                (Bertie_tls.Tls13handshake.ServerPostServerFinished?._4 st) cf))
          (ensures (let s1 = Server_Server1 st1 (Server_ServerH?._3 s) in
                    (server_inv s ==> server_inv s1) /\
                    server1_tx st1 == Seq.append (serverh_tx (Server_ServerH?._0 s))
                                        (Bertie_tls.Tls13formats.Handshake_data.hraw cf)))
  = let st = Server_ServerH?._0 s in
    reveal_opaque (`%Bertie_tls.Tls13handshake.client_finished_received_step)
      (Bertie_tls.Tls13handshake.client_finished_received_step
        (Bertie_tls.Tls13crypto.impl_5__hash (Bertie_tls.Tls13handshake.ServerPostServerFinished?._2 st))
        (Bertie_tls.Tls13handshake.ServerPostServerFinished?._5 st)
        (Bertie_tls.Tls13handshake.ServerPostClientFinished?._4 st1)
        (Bertie_tls.Tls13handshake.ServerPostServerFinished?._4 st) cf)
"#
    )
)]
pub enum Server {
    /// The initial server state. The server accepts a new connection in this state.
    ServerH(
        ServerPostServerFinished,
        Option<ServerCipherState0>,
        DuplexCipherStateH,
        DuplexCipherState1,
    ),

    /// The final server state. The server communicates via the encrypted TLS
    /// channel in this state.
    Server1(ServerPostClientFinished, DuplexCipherState1),
}

#[hax_lib::attributes]
impl Server {
    /// Start a new TLS handshake as server.
    /// Note that Bertie servers only support a single ciphersuite at a time and
    /// do not perform ciphersuite negotiation.
    ///
    /// This function takes the
    /// * `ciphersuite` to use for this server
    /// * `db` for the server database containing certificates and keys
    /// * `client_hello` for the initial client hello message
    /// * `entropy` for the randomness required in the handshake
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a three-tuple with the first element the
    /// server hello record as bytes, the second the server finished record as bytes,
    /// and the new [`Server`] state as the third element.
    /// If an error occurs, it returns a [`TLSError`].
    #[requires(client_hello.len() >= 5)]
    #[hax_lib::ensures(|result| match result {
        Ok((_, _, s)) => fstar!("Server_ServerH? s /\\ server_inv s"),
        _ => true.to_prop() })]
    pub fn accept<R: CryptoRng>(
        ciphersuite: Algorithms,
        db: ServerDB,
        client_hello: &Bytes,
        rng: &mut R,
        ks: &mut TLSkeyscheduler,
    ) -> Result<(Bytes, Bytes, Self), TLSError> {
        ciphersuite.validate()?;
        if client_hello.len() < 5 {
            return Err(PARSE_FAILED);
        }
        let mut ch_rec = client_hello.clone();
        ch_rec[2] = U8(0x03);
        let ch = get_handshake_record(&ch_rec)?;
        let (server_hello, server_finished, cipher0, cipher_hs, cipher1, sstate) =
            server_init(ciphersuite, &ch, db, rng, ks)?;
        #[cfg(all(hax, not(feature = "hax-pv")))]
        hax_lib::fstar!(
            "reveal_opaque (`%Bertie_tls.Tls13handshake.server_init_step)
               (Bertie_tls.Tls13handshake.server_init_step
                  (Bertie_tls.Tls13handshake.ServerPostServerFinished?._5 sstate) ch server_hello
                  server_finished)"
        );
        let sh_rec = handshake_record(server_hello)?;
        let (sf_rec, cipher_hs) = encrypt_handshake(server_finished, 0, cipher_hs)?;
        Ok((
            sh_rec,
            sf_rec,
            Server::ServerH(sstate, cipher0, cipher_hs, cipher1),
        ))
    }

    /// Read the next handshake Message.
    ///
    /// This function takes the current state and `handshake_bytes` and returns
    /// the next state or a [`TLSError`].
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns the next [`Server`] state.
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok(s1) => fstar!("(server_inv self ==> server_inv s1) /\\
            (match self, s1 with
             | Server_ServerH st _ cs _, Server_Server1 st1 _ ->
               (match Bertie_tls.Tls13record.decrypt_handshake handshake_bytes cs with
                | Core_models.Result.Result_Ok (cf, _) ->
                  server1_tx st1 == Seq.append (serverh_tx st) (Bertie_tls.Tls13formats.Handshake_data.hraw cf)
                | _ -> False)
             | _ -> False)"),
        _ => true.to_prop() })]
    pub fn read_handshake(
        self,
        handshake_bytes: &Bytes,
        ks: &mut TLSkeyscheduler,
    ) -> Result<Self, TLSError> {
        match self {
            Server::ServerH(sstate, _cipher0, cipher_hs, cipher1) => {
                let (cf, _cipher_hs) = decrypt_handshake(handshake_bytes, cipher_hs)?;
                let sstate = server_finish(&cf, sstate, ks)?;
                #[cfg(hax)]
                hax_lib::fstar!(
                    "lemma_server_read_handshake self handshake_bytes cf e_cipher_hs sstate"
                );
                Ok(Server::Server1(sstate, cipher1))
            }
            _ => Err(INCORRECT_STATE),
        }
    }

    /// Send application data to the client.
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// encrypted `application_data` as bytes, and the new [`Server`] state as the second element.
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, s1)) => fstar!("match self, s1 with
            | Server_Server1 st _, Server_Server1 st1 _ -> st1 == st
            | _ -> False"),
        _ => true.to_prop() })]
    pub fn write(self, application_data: AppData) -> Result<(Bytes, Self), TLSError> {
        match self {
            Server::Server1(sstate, cipher1) => {
                let (by, cipher1) = encrypt_data(application_data, 0, cipher1)?;
                Ok((by, Server::Server1(sstate, cipher1)))
            }
            _ => Err(INCORRECT_STATE),
        }
    }

    /// Read application data.
    ///
    /// This function can be used when the TLS handshake is complete, to read
    /// application data from the client.
    ///
    /// It takes the current state and `application_data` and returns
    /// the next state or a [`TLSError`].
    ///
    /// The function returns a [`Result`].
    /// When successful, the function returns a tuple with the first element the
    /// application data as bytes option, and the new [`Server`] state as the second element.
    /// If there's no application data, the first element is [`None`].
    /// If an error occurs, it returns a [`TLSError`].
    #[hax_lib::ensures(|result| match result {
        Ok((_, s1)) => fstar!("match self, s1 with
            | Server_Server1 st _, Server_Server1 st1 _ -> st1 == st
            | _ -> False"),
        _ => true.to_prop() })]
    pub fn read(self, application_data: &Bytes) -> Result<(Option<AppData>, Self), TLSError> {
        match self {
            Server::Server1(sstate, cipher1) => {
                let (ad, cipher1) = decrypt_data(application_data, cipher1)?;
                Ok((Some(ad), Server::Server1(sstate, cipher1)))
            }
            _ => Err(INCORRECT_STATE),
        }
    }

    /// Close the connection with an encrypted `close_notify` alert.
    ///
    /// The function returns a [`Result`].
    /// When successful, it returns the alert record to send to the client.
    /// The server state is consumed, so no further data can be sent.
    /// If the handshake has not completed, it returns [`INCORRECT_STATE`].
    #[hax_lib::ensures(|result| match result {
        Ok(_) => fstar!("Server_Server1? self"),
        _ => true.to_prop() })]
    pub fn close_notify(self) -> Result<Bytes, TLSError> {
        match self {
            Server::Server1(_, cipher1) => encrypt_close_notify(cipher1),
            _ => Err(INCORRECT_STATE),
        }
    }
}
