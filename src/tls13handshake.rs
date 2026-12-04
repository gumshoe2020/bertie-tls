#[cfg(hax)]
use hax_lib::ToProp;
use rand::CryptoRng;

use crate::{
    server::{lookup_db, ServerDB, ServerInfo, ServerPubInfo},
    tls13cert::{cert_public_key, rsa_public_key, verification_key_from_cert},
    tls13crypto::{
        hmac_tag, hmac_verify, kem_decap, kem_encap, kem_keygen, sign, verify, Algorithms, Digest,
        KemSk, MacKey, Psk, Random, SignatureScheme,
    },
    tls13formats::{handshake_data::HandshakeData, *},
    tls13keyscheduler::{
        key_schedule::{TLSnames::*, *},
        *,
    },
    tls13record::*,
    tls13utils::*,
};

// RFC 8446 handshake state-machine spec (P5): extracted for proofs, never shipped.
#[cfg(any(test, hax))]
pub(crate) mod rfc8446_handshake_spec;

/* Handshake State Machine */
/* We implement a simple linear state machine:
PostClientHello -> PostServerHello -> PostCertificateVerify ->
PostServerFinished -> PostClientFinished
There are no optional steps, all states must be traversed, even if the traversals are NOOPS.
See "put_psk_skip_server_signature" below */

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
// P5 M2: contracts of the handshake step functions against the RFC 8446
// handshake spec (src/tls13handshake/rfc8446_handshake_spec.rs; extracted,
// test/hax only). State mapping: that file's header.
module HS = Bertie_tls.Tls13handshake.Rfc8446_handshake_spec

module P3 = Bertie_tls.Tls13formats.Rfc8446_spec

/// The spec reads `m` as a ServerHello that no receiver rule rejects (P3a).
let sh_received (m: t_Slice u8) : prop =
  match P3.read m with
  | Core_models.Option.Option_Some h -> h.P3.f_client == false /\ ~(P3.receiver_must_reject h)
  | _ -> False

/// The spec reads `m` as the ClientHello bertie sends: a 32-byte zero
/// legacy_session_id, offering supported_versions (43) and key_share (51).
let ch_sent (m: t_Slice u8) : prop =
  match P3.read m with
  | Core_models.Option.Option_Some h ->
    h.P3.f_client == true /\ P3.vec h.P3.f_session == Seq.create 32 (mk_u8 0) /\
    P3.has (P3.vec h.P3.f_extensions) Bertie_tls.Tls13formats.ext_supported_versions /\
    P3.has (P3.vec h.P3.f_extensions) Bertie_tls.Tls13formats.ext_key_share
  | _ -> False

/// The transcript bytes bertie holds.
let txr (t: Bertie_tls.Tls13formats.t_Transcript) : t_Slice u8 =
  Bertie_tls.Tls13formats.Handshake_data.hraw t.Bertie_tls.Tls13formats.f_transcript

/// The bytes `t` are the spec transcript of `n` messages after which the
/// spec client is in state `s` (RFC 8446 §4.4.1 with A.1, restricted).
/// Opaque: callers that only pass it on never unfold the walks.
[@@ "opaque_to_smt"]
let client_tx (s: HS.t_ClientState) (n: usize) (t: t_Slice u8) : prop =
  HS.run_client HS.ClientState_Start t == Core_models.Option.Option_Some s /\
  HS.messages_length t n == Core_models.Option.Option_Some (mk_usize (Seq.length t))

/// As `client_tx`, for the server (A.2, restricted).
[@@ "opaque_to_smt"]
let server_tx (s: HS.t_ServerState) (n: usize) (t: t_Slice u8) : prop =
  HS.run_server HS.ServerState_Start t == Core_models.Option.Option_Some s /\
  HS.messages_length t n == Core_models.Option.Option_Some (mk_usize (Seq.length t))

/// The bytes `b` as `Bytes`.
let as_bytes (b: t_Slice u8) : Bertie_tls.Tls13utils.Byte_types.t_Bytes =
  Bertie_tls.Tls13utils.Byte_types.Bytes (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global b)

/// The Finished `m` was received and checked: its verify_data is what
/// `hmac_verify` accepts as HMAC(`key`, Transcript-Hash of the §4.4.1 input
/// at `point` of the spec transcript `t`) (RFC 8446:3951–3953, 3998–4001).
[@@ "opaque_to_smt"]
let finished_checked (ha tha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (key: Bertie_tls.Tls13utils.Byte_types.t_Bytes) (t: t_Slice u8)
    (point: HS.t_TranscriptPoint) (m: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  match HS.context t point with
  | Core_models.Option.Option_Some c ->
    (match Bertie_tls.Tls13crypto.hash tha (as_bytes c), Bertie_tls.Tls13formats.parse_finished m with
     | Core_models.Result.Result_Ok th, Core_models.Result.Result_Ok vd ->
       Bertie_tls.Tls13crypto.hmac_verify ha key th vd == Core_models.Result.Result_Ok ()
     | _ -> False)
  | _ -> False

/// The Finished `m` was built by bertie over the spec input: its verify_data
/// is HMAC(`key`, Transcript-Hash of the §4.4.1 input at `point` of `t`).
[@@ "opaque_to_smt"]
let finished_tagged (ha tha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (key: Bertie_tls.Tls13utils.Byte_types.t_Bytes) (t: t_Slice u8)
    (point: HS.t_TranscriptPoint) (m: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  match HS.context t point with
  | Core_models.Option.Option_Some c ->
    (match Bertie_tls.Tls13crypto.hash tha (as_bytes c) with
     | Core_models.Result.Result_Ok th ->
       (match Bertie_tls.Tls13crypto.hmac_tag ha key th with
        | Core_models.Result.Result_Ok vd ->
          Bertie_tls.Tls13formats.finished_written (Bertie_tls.Tls13formats.Handshake_data.hraw m) vd
        | _ -> False)
     | _ -> False)
  | _ -> False

/// The CertificateVerify `m` was received and checked: the signature it
/// carries verifies under `pk` over the signature content, the 98-byte
/// prefix of RFC 8446:3850–3856 (context string 3877–3878) then the
/// Transcript-Hash of the §4.4.1 input at ServerSignature of `t` (3440–3441,
/// 3846–3848).
[@@ "opaque_to_smt"]
let certificate_verify_checked (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (tha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (pk: Bertie_tls.Tls13crypto.Algorithm_types.t_PublicVerificationKey) (t: t_Slice u8)
    (m: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  match HS.context t HS.TranscriptPoint_ServerSignature with
  | Core_models.Option.Option_Some c ->
    (match Bertie_tls.Tls13crypto.hash tha (as_bytes c),
           Bertie_tls.Tls13formats.parse_certificate_verify algs m with
     | Core_models.Result.Result_Ok th, Core_models.Result.Result_Ok sig ->
       if Seq.length (Bertie_tls.Tls13formats.Handshake_data.braw th) <= 64 then
         Bertie_tls.Tls13crypto.verify (Bertie_tls.Tls13crypto.impl_5__signature algs) pk
           (as_bytes (Seq.append HS.v_SERVER_SIGNATURE_PREFIX
                       (Bertie_tls.Tls13formats.Handshake_data.braw th))) sig ==
           Core_models.Result.Result_Ok ()
       else False
     | _ -> False)
  | _ -> False

// P5 step facts. Each packages what one step function establishes about the
// transcript, the spec state and the CertificateVerify/Finished gates, so a
// step's postcondition is one opaque atom for callers that only pass it on.

/// `build_client_hello`: the transcript is exactly the ClientHello bertie
/// sent (A.1: START → WAIT_SH).
[@@ "opaque_to_smt"]
let client_hello_step (t: Bertie_tls.Tls13formats.t_Transcript)
    (ch: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  txr t == Bertie_tls.Tls13formats.Handshake_data.hraw ch /\ ch_sent (txr t) /\
  client_tx HS.ClientState_WaitSh (mk_usize 1) (txr t)

/// `put_server_hello`: the ServerHello `sh` joins the transcript (WAIT_SH →
/// WAIT_EE); the result is the HandshakeKeys input (RFC 8446:5178–5184).
[@@ "opaque_to_smt"]
let server_hello_step (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (sh: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sh) /\
  sh_received (Bertie_tls.Tls13formats.Handshake_data.hraw sh) /\
  (client_tx HS.ClientState_WaitSh (mk_usize 1) (txr t0) ==>
     client_tx HS.ClientState_WaitEe (mk_usize 2) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_HandshakeKeys == Core_models.Option.Option_Some (txr t1))

/// `put_server_signature`: EncryptedExtensions, Certificate and
/// CertificateVerify join the transcript (WAIT_EE → WAIT_FINISHED), and the
/// CertificateVerify was checked under the certificate's key `pk`.
[@@ "opaque_to_smt"]
let server_auth_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (pk: Core_models.Option.t_Option Bertie_tls.Tls13crypto.Algorithm_types.t_PublicVerificationKey)
    (ee sc scv: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (Seq.append (Seq.append (txr t0)
              (Bertie_tls.Tls13formats.Handshake_data.hraw ee))
              (Bertie_tls.Tls13formats.Handshake_data.hraw sc))
              (Bertie_tls.Tls13formats.Handshake_data.hraw scv) /\
  (client_tx HS.ClientState_WaitEe (mk_usize 2) (txr t0) ==>
     client_tx HS.ClientState_WaitFinished (mk_usize 5) (txr t1) /\
     (match pk with
      | Core_models.Option.Option_Some k ->
        certificate_verify_checked algs t0.Bertie_tls.Tls13formats.f_hash_algorithm k (txr t1) scv
      | _ -> False))

/// `put_server_finished`: the server Finished joins the transcript
/// (WAIT_FINISHED → after "Recv Finished") once its verify_data was checked;
/// the result is the ClientFinished input (application keys, client Finished).
[@@ "opaque_to_smt"]
let server_finished_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (sfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (sf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sf) /\
  (client_tx HS.ClientState_WaitFinished (mk_usize 5) (txr t0) ==>
     client_tx HS.ClientState_RecvdFinished (mk_usize 6) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_ClientFinished == Core_models.Option.Option_Some (txr t1) /\
     finished_checked ha t0.Bertie_tls.Tls13formats.f_hash_algorithm sfk (txr t1)
       HS.TranscriptPoint_ServerFinished sf)

/// `get_client_finished`: the client Finished bertie built over the spec
/// input joins the transcript (→ CONNECTED); the result is the Resumption input.
[@@ "opaque_to_smt"]
let client_finished_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (cfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw cf) /\
  (client_tx HS.ClientState_RecvdFinished (mk_usize 6) (txr t0) ==>
     client_tx HS.ClientState_Connected (mk_usize 7) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_Resumption == Core_models.Option.Option_Some (txr t1) /\
     finished_tagged ha t0.Bertie_tls.Tls13formats.f_hash_algorithm cfk (txr t1)
       HS.TranscriptPoint_ClientFinished cf)

/// `client_finish`: the whole buffered flight `payload`, then the client
/// Finished `cf`, join the transcript (WAIT_EE → CONNECTED).
[@@ "opaque_to_smt"]
let client_flight_step (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (payload cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  txr t1 == Seq.append (Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw payload))
              (Bertie_tls.Tls13formats.Handshake_data.hraw cf) /\
  (client_tx HS.ClientState_WaitEe (mk_usize 2) (txr t0) ==>
     client_tx HS.ClientState_Connected (mk_usize 7) (txr t1))

/// `put_client_hello`: the transcript is exactly the received ClientHello
/// (A.2: START → NEGOTIATED).
[@@ "opaque_to_smt"]
let client_hello_received_step (t: Bertie_tls.Tls13formats.t_Transcript)
    (ch: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  txr t == Bertie_tls.Tls13formats.Handshake_data.hraw ch /\
  server_tx HS.ServerState_Negotiated (mk_usize 1) (txr t)

/// `get_server_hello`: the ServerHello bertie built joins the transcript
/// (NEGOTIATED → sent ServerHello); the result is the HandshakeKeys input.
[@@ "opaque_to_smt"]
let server_hello_sent_step (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (sh: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sh) /\
  (server_tx HS.ServerState_Negotiated (mk_usize 1) (txr t0) ==>
     server_tx HS.ServerState_SentServerHello (mk_usize 2) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_HandshakeKeys == Core_models.Option.Option_Some (txr t1))

/// `get_server_signature`: EncryptedExtensions, Certificate and
/// CertificateVerify bertie built join the transcript (→ sent
/// CertificateVerify).
[@@ "opaque_to_smt"]
let server_auth_sent_step (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (ee sc scv: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (Seq.append (Seq.append (txr t0)
              (Bertie_tls.Tls13formats.Handshake_data.hraw ee))
              (Bertie_tls.Tls13formats.Handshake_data.hraw sc))
              (Bertie_tls.Tls13formats.Handshake_data.hraw scv) /\
  (server_tx HS.ServerState_SentServerHello (mk_usize 2) (txr t0) ==>
     server_tx HS.ServerState_SentCertificateVerify (mk_usize 5) (txr t1))

/// `get_server_finished`: the server Finished bertie built over the spec
/// input joins the transcript (→ WAIT_FINISHED); the result is the
/// ClientFinished input.
[@@ "opaque_to_smt"]
let server_finished_sent_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (sfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (sf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sf) /\
  (server_tx HS.ServerState_SentCertificateVerify (mk_usize 5) (txr t0) ==>
     server_tx HS.ServerState_WaitFinished (mk_usize 6) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_ClientFinished == Core_models.Option.Option_Some (txr t1) /\
     finished_tagged ha t0.Bertie_tls.Tls13formats.f_hash_algorithm sfk (txr t1)
       HS.TranscriptPoint_ServerFinished sf)

/// `put_client_finished`: the client Finished joins the transcript once its
/// verify_data was checked (WAIT_FINISHED → CONNECTED).
[@@ "opaque_to_smt"]
let client_finished_received_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (cfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
  txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw cf) /\
  (server_tx HS.ServerState_WaitFinished (mk_usize 6) (txr t0) ==>
     server_tx HS.ServerState_Connected (mk_usize 7) (txr t1) /\
     HS.context (txr t1) HS.TranscriptPoint_Resumption == Core_models.Option.Option_Some (txr t1) /\
     finished_checked ha t0.Bertie_tls.Tls13formats.f_hash_algorithm cfk (txr t1)
       HS.TranscriptPoint_ClientFinished cf)

/// `server_init`: the received ClientHello, then the ServerHello and the
/// flight bertie sent, are the transcript of the spec server's WAIT_FINISHED.
[@@ "opaque_to_smt"]
let server_init_step (t: Bertie_tls.Tls13formats.t_Transcript)
    (ch sh flight: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData) : prop =
  txr t == Seq.append (Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw ch)
             (Bertie_tls.Tls13formats.Handshake_data.hraw sh))
             (Bertie_tls.Tls13formats.Handshake_data.hraw flight) /\
  server_tx HS.ServerState_WaitFinished (mk_usize 6) (txr t)

"#
    )
)]
pub struct ClientPostClientHello(
    Random,
    Algorithms,
    ServerPubInfo,
    KemSk,
    Option<Psk>,
    Transcript,
);
pub struct ClientPostServerHello(
    Random,
    Random,
    Algorithms,
    ServerPubInfo,
    Handle,
    MacKey,
    MacKey,
    Transcript,
);
pub struct ClientPostCertificateVerify(
    Random,
    Random,
    Algorithms,
    ServerPubInfo,
    Handle,
    MacKey,
    MacKey,
    Transcript,
);
pub struct ClientPostServerFinished(
    Random,
    Random,
    Algorithms,
    ServerPubInfo,
    Handle,
    MacKey,
    Transcript,
);
// We do not use most of this state, but we keep the unused parts for verification purposes.
#[allow(dead_code)]
pub struct ClientPostClientFinished(
    Random,
    Random,
    Algorithms,
    ServerPubInfo,
    Handle,
    Transcript,
);

#[cfg(feature = "client")]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
// P5 M2 proof lemmas (F* only; no executable code).

let lemma_as_bytes (b: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (as_bytes (Bertie_tls.Tls13formats.Handshake_data.braw b) == b)
  = match b with
    | Bertie_tls.Tls13utils.Byte_types.Bytes (Alloc.Vec.Vec _ Core_models.Marker.PhantomData) -> ()

/// The hash `transcript_hash` returns is the hash of the transcript bytes.
let lemma_hash_tx (t: Bertie_tls.Tls13formats.t_Transcript) (th: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13crypto.hash t.Bertie_tls.Tls13formats.f_hash_algorithm
                      t.Bertie_tls.Tls13formats.f_transcript._0 == Core_models.Result.Result_Ok th)
          (ensures Bertie_tls.Tls13crypto.hash t.Bertie_tls.Tls13formats.f_hash_algorithm
                     (as_bytes (txr t)) == Core_models.Result.Result_Ok th)
  = lemma_as_bytes t.Bertie_tls.Tls13formats.f_transcript._0

#push-options "--fuel 1 --ifuel 1"
/// The empty transcript, before any message.
let lemma_client_start (t: t_Slice u8)
  : Lemma (requires Seq.length t == 0) (ensures client_tx HS.ClientState_Start (mk_usize 0) t)
  = reveal_opaque (`%client_tx) (client_tx HS.ClientState_Start (mk_usize 0) t);
    assert (HS.run_client HS.ClientState_Start t == Core_models.Option.Option_Some HS.ClientState_Start);
    assert (HS.messages_length t (mk_usize 0) == Core_models.Option.Option_Some (mk_usize 0))

let lemma_server_start (t: t_Slice u8)
  : Lemma (requires Seq.length t == 0) (ensures server_tx HS.ServerState_Start (mk_usize 0) t)
  = reveal_opaque (`%server_tx) (server_tx HS.ServerState_Start (mk_usize 0) t);
    assert (HS.run_server HS.ServerState_Start t == Core_models.Option.Option_Some HS.ServerState_Start);
    assert (HS.messages_length t (mk_usize 0) == Core_models.Option.Option_Some (mk_usize 0))
#pop-options

/// One step of the client relation: `t'` is `t` and the whole message `m`,
/// which the relation allows from `s` to `s'`.
let lemma_client_step (s s': HS.t_ClientState) (n n': usize) (t m t': t_Slice u8)
  : Lemma (requires HS.whole m /\ Seq.length m >= 4 /\ t' == Seq.append t m /\ v n' == v n + 1 /\
                    HS.client_step s (HS.kind m) == Core_models.Option.Option_Some s')
          (ensures client_tx s n t ==> client_tx s' n' t')
  = reveal_opaque (`%client_tx) (client_tx s n t);
    reveal_opaque (`%client_tx) (client_tx s' n' t');
    Rust_primitives.Integers.mk_int_v_lemma n';
    HS.lemma_run_client_append HS.ClientState_Start t m;
    HS.lemma_run_client_one s m;
    HS.lemma_messages_one m;
    match HS.messages_length t n with
    | Core_models.Option.Option_Some la ->
      if v la = Seq.length t then
        HS.lemma_messages_append t m n (mk_usize 1) la (mk_usize (Seq.length m))
    | _ -> ()

/// As `lemma_client_step`, for the server.
let lemma_server_step (s s': HS.t_ServerState) (n n': usize) (t m t': t_Slice u8)
  : Lemma (requires HS.whole m /\ Seq.length m >= 4 /\ t' == Seq.append t m /\ v n' == v n + 1 /\
                    HS.server_step s (HS.kind m) == Core_models.Option.Option_Some s')
          (ensures server_tx s n t ==> server_tx s' n' t')
  = reveal_opaque (`%server_tx) (server_tx s n t);
    reveal_opaque (`%server_tx) (server_tx s' n' t');
    Rust_primitives.Integers.mk_int_v_lemma n';
    HS.lemma_run_server_append HS.ServerState_Start t m;
    HS.lemma_run_server_one s m;
    HS.lemma_messages_one m;
    match HS.messages_length t n with
    | Core_models.Option.Option_Some la ->
      if v la = Seq.length t then
        HS.lemma_messages_append t m n (mk_usize 1) la (mk_usize (Seq.length m))
    | _ -> ()

/// The §4.4.1 input at `point` of `t` extended by `m` is `t`, when `t` holds
/// exactly the point's messages.
let lemma_client_context (s: HS.t_ClientState) (n: usize) (t m: t_Slice u8) (point: HS.t_TranscriptPoint)
  : Lemma (requires HS.context_messages point == n /\ Seq.length t + Seq.length m <= max_usize)
          (ensures client_tx s n t ==> HS.context (Seq.append t m) point == Core_models.Option.Option_Some t)
  = reveal_opaque (`%client_tx) (client_tx s n t);
    match HS.messages_length t n with
    | Core_models.Option.Option_Some la -> if v la = Seq.length t then HS.lemma_context t m point
    | _ -> ()

let lemma_server_context (s: HS.t_ServerState) (n: usize) (t m: t_Slice u8) (point: HS.t_TranscriptPoint)
  : Lemma (requires HS.context_messages point == n /\ Seq.length t + Seq.length m <= max_usize)
          (ensures server_tx s n t ==> HS.context (Seq.append t m) point == Core_models.Option.Option_Some t)
  = reveal_opaque (`%server_tx) (server_tx s n t);
    match HS.messages_length t n with
    | Core_models.Option.Option_Some la -> if v la = Seq.length t then HS.lemma_context t m point
    | _ -> ()

/// The transcript is the §4.4.1 input at `point` itself.
let lemma_client_held (s: HS.t_ClientState) (n: usize) (t: t_Slice u8) (point: HS.t_TranscriptPoint)
  : Lemma (requires HS.context_messages point == n)
          (ensures client_tx s n t ==> HS.context t point == Core_models.Option.Option_Some t)
  = lemma_client_context s n t Seq.empty point; Seq.append_empty_r t

let lemma_server_held (s: HS.t_ServerState) (n: usize) (t: t_Slice u8) (point: HS.t_TranscriptPoint)
  : Lemma (requires HS.context_messages point == n)
          (ensures server_tx s n t ==> HS.context t point == Core_models.Option.Option_Some t)
  = lemma_server_context s n t Seq.empty point; Seq.append_empty_r t

let lemma_kind_ch_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (m: t_Slice u8)
    (cr sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.client_hello_written algs m cr sn gx))
          (ensures HS.whole m /\ HS.kind m == mk_usize 1 /\ ch_sent m)
  = Bertie_tls.Tls13formats.rfc_elim (Bertie_tls.Tls13formats.client_hello_written algs m cr sn gx);
    Bertie_tls.Tls13formats.reveal_read_hello m;
    HS.lemma_read_whole m;
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_ch_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (m: t_Slice u8)
    (cr sid sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.client_hello_sound algs m cr sid sn gx))
          (ensures HS.whole m /\ HS.kind m == mk_usize 1)
  = Bertie_tls.Tls13formats.rfc_elim (Bertie_tls.Tls13formats.client_hello_sound algs m cr sid sn gx);
    Bertie_tls.Tls13formats.reveal_read_hello m;
    HS.lemma_read_whole m;
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_sh (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (m: t_Slice u8)
    (sr gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.server_hello_sound algs m sr gy))
          (ensures HS.whole m /\ HS.kind m == mk_usize 2 /\ sh_received m)
  = Bertie_tls.Tls13formats.rfc_elim (Bertie_tls.Tls13formats.server_hello_sound algs m sr gy);
    Bertie_tls.Tls13formats.reveal_read_hello m;
    HS.lemma_read_whole m;
    HS.lemma_server_hello_kind m;
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_ee (m: t_Slice u8)
  : Lemma (requires Bertie_tls.Tls13formats.encrypted_extensions_sound m \/
                    Bertie_tls.Tls13formats.encrypted_extensions_written m)
          (ensures HS.whole m /\ HS.kind m == mk_usize 8)
  = reveal_opaque (`%Bertie_tls.Tls13formats.encrypted_extensions_sound)
      (Bertie_tls.Tls13formats.encrypted_extensions_sound m);
    reveal_opaque (`%Bertie_tls.Tls13formats.encrypted_extensions_written)
      (Bertie_tls.Tls13formats.encrypted_extensions_written m);
    HS.lemma_body_whole m (mk_u8 8);
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_cert (m: t_Slice u8) (c: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.certificate_sound m c \/
                    Bertie_tls.Tls13formats.certificate_written m c)
          (ensures HS.whole m /\ HS.kind m == mk_usize 11)
  = reveal_opaque (`%Bertie_tls.Tls13formats.certificate_sound) (Bertie_tls.Tls13formats.certificate_sound m c);
    reveal_opaque (`%Bertie_tls.Tls13formats.certificate_written) (Bertie_tls.Tls13formats.certificate_written m c);
    HS.lemma_body_whole m (mk_u8 11);
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_cv (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (m: t_Slice u8)
    (s: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.certificate_verify_sound algs m s \/
                    Bertie_tls.Tls13formats.certificate_verify_written algs m s)
          (ensures HS.whole m /\ HS.kind m == mk_usize 15)
  = reveal_opaque (`%Bertie_tls.Tls13formats.certificate_verify_sound)
      (Bertie_tls.Tls13formats.certificate_verify_sound algs m s);
    reveal_opaque (`%Bertie_tls.Tls13formats.certificate_verify_written)
      (Bertie_tls.Tls13formats.certificate_verify_written algs m s);
    HS.lemma_body_whole m (mk_u8 15);
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

let lemma_kind_fin (m: t_Slice u8) (vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires Bertie_tls.Tls13formats.finished_sound m vd \/
                    Bertie_tls.Tls13formats.finished_written m vd)
          (ensures HS.whole m /\ HS.kind m == mk_usize 20)
  = reveal_opaque (`%Bertie_tls.Tls13formats.finished_sound) (Bertie_tls.Tls13formats.finished_sound m vd);
    reveal_opaque (`%Bertie_tls.Tls13formats.finished_written) (Bertie_tls.Tls13formats.finished_written m vd);
    HS.lemma_body_whole m (mk_u8 20);
    Rust_primitives.Integers.mk_int_v_lemma (HS.kind m)

/// bertie's CertificateVerify prefix is the spec's (RFC 8446:3850–3856).
let lemma_signature_prefix ()
  : Lemma (Bertie_tls.Tls13formats.v_PREFIX_SERVER_SIGNATURE == HS.v_SERVER_SIGNATURE_PREFIX)
  = assert_norm (Bertie_tls.Tls13formats.v_PREFIX_SERVER_SIGNATURE == HS.v_SERVER_SIGNATURE_PREFIX)

// Step lemmas: each proves one step fact from the contracts of the functions
// the step calls, in a small context, at the point where the step function
// has every argument in scope.

let lemma_client_hello_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t t': Bertie_tls.Tls13formats.t_Transcript)
    (ch nch: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (cr sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.client_hello_written algs
               (Bertie_tls.Tls13formats.Handshake_data.hraw ch) cr sn gx) /\
             Seq.length (txr t) == 0 /\ nch == ch /\
             txr t' == Seq.append (txr t) (Bertie_tls.Tls13formats.Handshake_data.hraw nch))
          (ensures client_hello_step t' nch)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw ch in
    reveal_opaque (`%client_hello_step) (client_hello_step t' nch);
    HS.lemma_edges ();
    lemma_kind_ch_written algs m cr sn gx;
    Seq.lemma_empty (txr t);
    Seq.append_empty_l m;
    lemma_client_start (txr t);
    lemma_client_step HS.ClientState_Start HS.ClientState_WaitSh (mk_usize 0) (mk_usize 1) (txr t) m (txr t')

let lemma_server_hello_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (sh: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (sr gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.server_hello_sound algs
               (Bertie_tls.Tls13formats.Handshake_data.hraw sh) sr gy) /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sh))
          (ensures server_hello_step t0 t1 sh)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw sh in
    reveal_opaque (`%server_hello_step) (server_hello_step t0 t1 sh);
    HS.lemma_edges ();
    lemma_kind_sh algs m sr gy;
    lemma_client_step HS.ClientState_WaitSh HS.ClientState_WaitEe (mk_usize 1) (mk_usize 2) (txr t0) m (txr t1);
    lemma_client_held HS.ClientState_WaitEe (mk_usize 2) (txr t1) HS.TranscriptPoint_HandshakeKeys

#push-options "--z3rlimit 40"
let lemma_server_auth_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (pk: Bertie_tls.Tls13crypto.Algorithm_types.t_PublicVerificationKey)
    (ee sc scv: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (cert sig th sigval: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             (let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
              let c = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
              let cv = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
              let tc = Seq.append (Seq.append (txr t0) e) c in
              Bertie_tls.Tls13formats.encrypted_extensions_sound e /\
              Bertie_tls.Tls13formats.certificate_sound c cert /\
              Bertie_tls.Tls13formats.certificate_verify_sound algs cv sig /\
              t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
              txr t1 == Seq.append tc cv /\
              Bertie_tls.Tls13crypto.hash t0.Bertie_tls.Tls13formats.f_hash_algorithm (as_bytes tc) ==
                Core_models.Result.Result_Ok th /\
              Seq.length (Bertie_tls.Tls13formats.Handshake_data.braw th) <= 64 /\
              Bertie_tls.Tls13formats.Handshake_data.braw sigval ==
                Seq.append Bertie_tls.Tls13formats.v_PREFIX_SERVER_SIGNATURE
                  (Bertie_tls.Tls13formats.Handshake_data.braw th) /\
              Bertie_tls.Tls13formats.parse_certificate_verify algs scv == Core_models.Result.Result_Ok sig /\
              Bertie_tls.Tls13crypto.verify (Bertie_tls.Tls13crypto.impl_5__signature algs) pk sigval sig ==
                Core_models.Result.Result_Ok ()))
          (ensures server_auth_step algs t0 t1 (Core_models.Option.Option_Some pk) ee sc scv)
  = let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
    let c = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
    let cv = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
    let tee = Seq.append (txr t0) e in
    let tc = Seq.append tee c in
    reveal_opaque (`%server_auth_step) (server_auth_step algs t0 t1 (Core_models.Option.Option_Some pk) ee sc scv);
    HS.lemma_edges ();
    lemma_kind_ee e;
    lemma_kind_cert c cert;
    lemma_kind_cv algs cv sig;
    lemma_client_step HS.ClientState_WaitEe HS.ClientState_WaitCertCr (mk_usize 2) (mk_usize 3) (txr t0) e tee;
    lemma_client_step HS.ClientState_WaitCertCr HS.ClientState_WaitCv (mk_usize 3) (mk_usize 4) tee c tc;
    lemma_client_step HS.ClientState_WaitCv HS.ClientState_WaitFinished (mk_usize 4) (mk_usize 5) tc cv (txr t1);
    lemma_client_context HS.ClientState_WaitCv (mk_usize 4) tc cv HS.TranscriptPoint_ServerSignature;
    lemma_as_bytes sigval;
    lemma_signature_prefix ();
    reveal_opaque (`%certificate_verify_checked)
      (certificate_verify_checked algs t0.Bertie_tls.Tls13formats.f_hash_algorithm pk (txr t1) scv)
#pop-options

let lemma_server_finished_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (sfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (sf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (th vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.finished_sound (Bertie_tls.Tls13formats.Handshake_data.hraw sf) vd /\
             Bertie_tls.Tls13crypto.hash t0.Bertie_tls.Tls13formats.f_hash_algorithm (as_bytes (txr t0)) ==
               Core_models.Result.Result_Ok th /\
             Bertie_tls.Tls13formats.parse_finished sf == Core_models.Result.Result_Ok vd /\
             Bertie_tls.Tls13crypto.hmac_verify ha sfk th vd == Core_models.Result.Result_Ok () /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sf))
          (ensures server_finished_step ha t0 t1 sfk sf)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw sf in
    reveal_opaque (`%server_finished_step) (server_finished_step ha t0 t1 sfk sf);
    HS.lemma_edges ();
    lemma_kind_fin m vd;
    lemma_client_step HS.ClientState_WaitFinished HS.ClientState_RecvdFinished (mk_usize 5) (mk_usize 6) (txr t0) m (txr t1);
    lemma_client_context HS.ClientState_WaitFinished (mk_usize 5) (txr t0) m HS.TranscriptPoint_ServerFinished;
    lemma_client_held HS.ClientState_RecvdFinished (mk_usize 6) (txr t1) HS.TranscriptPoint_ClientFinished;
    reveal_opaque (`%finished_checked)
      (finished_checked ha t0.Bertie_tls.Tls13formats.f_hash_algorithm sfk (txr t1) HS.TranscriptPoint_ServerFinished sf)

let lemma_client_finished_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (cfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (th vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.finished_written (Bertie_tls.Tls13formats.Handshake_data.hraw cf) vd /\
             Bertie_tls.Tls13crypto.hash t0.Bertie_tls.Tls13formats.f_hash_algorithm (as_bytes (txr t0)) ==
               Core_models.Result.Result_Ok th /\
             Bertie_tls.Tls13crypto.hmac_tag ha cfk th == Core_models.Result.Result_Ok vd /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw cf))
          (ensures client_finished_step ha t0 t1 cfk cf)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw cf in
    reveal_opaque (`%client_finished_step) (client_finished_step ha t0 t1 cfk cf);
    HS.lemma_edges ();
    lemma_kind_fin m vd;
    lemma_client_step HS.ClientState_RecvdFinished HS.ClientState_Connected (mk_usize 6) (mk_usize 7) (txr t0) m (txr t1);
    lemma_client_context HS.ClientState_RecvdFinished (mk_usize 6) (txr t0) m HS.TranscriptPoint_ClientFinished;
    lemma_client_held HS.ClientState_Connected (mk_usize 7) (txr t1) HS.TranscriptPoint_Resumption;
    reveal_opaque (`%finished_tagged)
      (finished_tagged ha t0.Bertie_tls.Tls13formats.f_hash_algorithm cfk (txr t1) HS.TranscriptPoint_ClientFinished cf)

let lemma_client_flight_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (pk: Core_models.Option.t_Option Bertie_tls.Tls13crypto.Algorithm_types.t_PublicVerificationKey)
    (ha ha': Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (sfk cfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (t0 tcv tsf t1: Bertie_tls.Tls13formats.t_Transcript)
    (payload ee sc scv sf cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
  : Lemma (requires
             Bertie_tls.Tls13formats.Handshake_data.hraw payload ==
               Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw ee)
                 (Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw sc)
                   (Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw scv)
                     (Bertie_tls.Tls13formats.Handshake_data.hraw sf))) /\
             server_auth_step algs t0 tcv pk ee sc scv /\
             server_finished_step ha tcv tsf sfk sf /\
             client_finished_step ha' tsf t1 cfk cf)
          (ensures client_flight_step t0 t1 payload cf)
  = let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
    let c = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
    let cv = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
    let f = Bertie_tls.Tls13formats.Handshake_data.hraw sf in
    reveal_opaque (`%server_auth_step) (server_auth_step algs t0 tcv pk ee sc scv);
    reveal_opaque (`%server_finished_step) (server_finished_step ha tcv tsf sfk sf);
    reveal_opaque (`%client_finished_step) (client_finished_step ha' tsf t1 cfk cf);
    reveal_opaque (`%client_flight_step) (client_flight_step t0 t1 payload cf);
    Seq.append_assoc (txr t0) e (Seq.append c (Seq.append cv f));
    Seq.append_assoc (Seq.append (txr t0) e) c (Seq.append cv f);
    Seq.append_assoc (Seq.append (Seq.append (txr t0) e) c) cv f

let lemma_client_hello_received_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t t': Bertie_tls.Tls13formats.t_Transcript)
    (ch: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (cr sid sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.client_hello_sound algs
               (Bertie_tls.Tls13formats.Handshake_data.hraw ch) cr sid sn gx) /\
             Seq.length (txr t) == 0 /\
             txr t' == Seq.append (txr t) (Bertie_tls.Tls13formats.Handshake_data.hraw ch))
          (ensures client_hello_received_step t' ch)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw ch in
    reveal_opaque (`%client_hello_received_step) (client_hello_received_step t' ch);
    HS.lemma_edges ();
    lemma_kind_ch_sound algs m cr sid sn gx;
    Seq.lemma_empty (txr t);
    Seq.append_empty_l m;
    lemma_server_start (txr t);
    lemma_server_step HS.ServerState_Start HS.ServerState_Negotiated (mk_usize 0) (mk_usize 1) (txr t) m (txr t')

let lemma_server_hello_sent_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (sh: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (sr gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.rfc (Bertie_tls.Tls13formats.server_hello_sound algs
               (Bertie_tls.Tls13formats.Handshake_data.hraw sh) sr gy) /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sh))
          (ensures server_hello_sent_step t0 t1 sh)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw sh in
    reveal_opaque (`%server_hello_sent_step) (server_hello_sent_step t0 t1 sh);
    HS.lemma_edges ();
    lemma_kind_sh algs m sr gy;
    lemma_server_step HS.ServerState_Negotiated HS.ServerState_SentServerHello (mk_usize 1) (mk_usize 2) (txr t0) m (txr t1);
    lemma_server_held HS.ServerState_SentServerHello (mk_usize 2) (txr t1) HS.TranscriptPoint_HandshakeKeys

let lemma_server_auth_sent_step (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript)
    (ee sc scv: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (cert sig: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             (let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
              let c = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
              let cv = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
              Bertie_tls.Tls13formats.encrypted_extensions_written e /\
              Bertie_tls.Tls13formats.certificate_written c cert /\
              Bertie_tls.Tls13formats.certificate_verify_written algs cv sig /\
              t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
              txr t1 == Seq.append (Seq.append (Seq.append (txr t0) e) c) cv))
          (ensures server_auth_sent_step t0 t1 ee sc scv)
  = let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
    let c = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
    let cv = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
    let tee = Seq.append (txr t0) e in
    let tc = Seq.append tee c in
    reveal_opaque (`%server_auth_sent_step) (server_auth_sent_step t0 t1 ee sc scv);
    HS.lemma_edges ();
    lemma_kind_ee e;
    lemma_kind_cert c cert;
    lemma_kind_cv algs cv sig;
    lemma_server_step HS.ServerState_SentServerHello HS.ServerState_SentEncryptedExtensions (mk_usize 2) (mk_usize 3) (txr t0) e tee;
    lemma_server_step HS.ServerState_SentEncryptedExtensions HS.ServerState_SentCertificate (mk_usize 3) (mk_usize 4) tee c tc;
    lemma_server_step HS.ServerState_SentCertificate HS.ServerState_SentCertificateVerify (mk_usize 4) (mk_usize 5) tc cv (txr t1)

let lemma_server_finished_sent_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (sfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (sf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (th vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.finished_written (Bertie_tls.Tls13formats.Handshake_data.hraw sf) vd /\
             Bertie_tls.Tls13crypto.hash t0.Bertie_tls.Tls13formats.f_hash_algorithm (as_bytes (txr t0)) ==
               Core_models.Result.Result_Ok th /\
             Bertie_tls.Tls13crypto.hmac_tag ha sfk th == Core_models.Result.Result_Ok vd /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw sf))
          (ensures server_finished_sent_step ha t0 t1 sfk sf)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw sf in
    reveal_opaque (`%server_finished_sent_step) (server_finished_sent_step ha t0 t1 sfk sf);
    HS.lemma_edges ();
    lemma_kind_fin m vd;
    lemma_server_step HS.ServerState_SentCertificateVerify HS.ServerState_WaitFinished (mk_usize 5) (mk_usize 6) (txr t0) m (txr t1);
    lemma_server_context HS.ServerState_SentCertificateVerify (mk_usize 5) (txr t0) m HS.TranscriptPoint_ServerFinished;
    lemma_server_held HS.ServerState_WaitFinished (mk_usize 6) (txr t1) HS.TranscriptPoint_ClientFinished;
    reveal_opaque (`%finished_tagged)
      (finished_tagged ha t0.Bertie_tls.Tls13formats.f_hash_algorithm sfk (txr t1) HS.TranscriptPoint_ServerFinished sf)

let lemma_client_finished_received_step (ha: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    (t0 t1: Bertie_tls.Tls13formats.t_Transcript) (cfk: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
    (cf: Bertie_tls.Tls13formats.Handshake_data.t_HandshakeData)
    (th vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
             Bertie_tls.Tls13formats.finished_sound (Bertie_tls.Tls13formats.Handshake_data.hraw cf) vd /\
             Bertie_tls.Tls13crypto.hash t0.Bertie_tls.Tls13formats.f_hash_algorithm (as_bytes (txr t0)) ==
               Core_models.Result.Result_Ok th /\
             Bertie_tls.Tls13formats.parse_finished cf == Core_models.Result.Result_Ok vd /\
             Bertie_tls.Tls13crypto.hmac_verify ha cfk th vd == Core_models.Result.Result_Ok () /\
             t1.Bertie_tls.Tls13formats.f_hash_algorithm == t0.Bertie_tls.Tls13formats.f_hash_algorithm /\
             txr t1 == Seq.append (txr t0) (Bertie_tls.Tls13formats.Handshake_data.hraw cf))
          (ensures client_finished_received_step ha t0 t1 cfk cf)
  = let m = Bertie_tls.Tls13formats.Handshake_data.hraw cf in
    reveal_opaque (`%client_finished_received_step) (client_finished_received_step ha t0 t1 cfk cf);
    HS.lemma_edges ();
    lemma_kind_fin m vd;
    lemma_server_step HS.ServerState_WaitFinished HS.ServerState_Connected (mk_usize 6) (mk_usize 7) (txr t0) m (txr t1);
    lemma_server_context HS.ServerState_WaitFinished (mk_usize 6) (txr t0) m HS.TranscriptPoint_ClientFinished;
    lemma_server_held HS.ServerState_Connected (mk_usize 7) (txr t1) HS.TranscriptPoint_Resumption;
    reveal_opaque (`%finished_checked)
      (finished_checked ha t0.Bertie_tls.Tls13formats.f_hash_algorithm cfk (txr t1) HS.TranscriptPoint_ClientFinished cf)
"#
    )
)]
pub fn algs_post_client_hello(st: &ClientPostClientHello) -> Algorithms {
    st.1
}
#[cfg(feature = "client")]
pub fn algs_post_server_hello(st: &ClientPostServerHello) -> Algorithms {
    st.2
}
#[cfg(feature = "client")]
pub fn algs_post_client_finished(st: &ClientPostClientFinished) -> Algorithms {
    st.2
}

#[cfg(feature = "client")]
pub fn server_info_post_client_hello(st: &ClientPostClientHello) -> ServerPubInfo {
    st.2.clone()
}
#[cfg(feature = "client")]
pub fn server_info_post_server_hello(st: &ClientPostServerHello) -> ServerPubInfo {
    st.3.clone()
}
#[cfg(feature = "client")]
pub fn server_info_post_client_finished(st: &ClientPostClientFinished) -> ServerPubInfo {
    st.3.clone()
}

/// Server state after processing the client hello.
pub struct ServerPostClientHello {
    client_randomness: Random,
    ciphersuite: Algorithms,
    session_id: Bytes,
    gx: Bytes,
    server: ServerInfo,
    transcript: Transcript,
}

/// Server state after generating the server hello.
pub struct ServerPostServerHello {
    client_random: Random,
    server_random: Random,
    ciphersuite: Algorithms,
    server: ServerInfo,
    master_secret: Handle,
    cfk: MacKey,
    sfk: MacKey,
    transcript: Transcript,
}

pub struct ServerPostCertificateVerify(
    Random,
    Random,
    Algorithms,
    Handle,
    MacKey,
    MacKey,
    Transcript,
);
pub struct ServerPostServerFinished(Random, Random, Algorithms, Handle, MacKey, Transcript);
// We do not use most of this state, but we keep the unsused parts for verification purposes.
#[allow(dead_code)]
pub struct ServerPostClientFinished(Random, Random, Algorithms, Handle, Transcript);

/* Handshake Core Functions: See RFC 8446 Section 4 */
/* We delegate all details of message formatting and transcript Digestes to the caller */

/* TLS 1.3 Client Side Handshake Functions */

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((ch, _, st)) => fstar!("st._1 == ciphersuite /\\
        (~(ciphersuite.Bertie_tls.Tls13crypto.Algorithm_types.f_psk_mode) ==> client_hello_step st._5 ch)"),
    _ => true.to_prop() })]
fn build_client_hello<R: CryptoRng>(
    ciphersuite: Algorithms,
    server_name: &Bytes,
    session_ticket: Option<Bytes>,
    psk: Option<Psk>,
    rng: &mut R,
    ks: &mut TLSkeyscheduler,
) -> Result<
    (
        HandshakeData,
        Option<ClientCipherState0>,
        ClientPostClientHello,
    ),
    TLSError,
> {
    let tx = Transcript::new(ciphersuite.hash());
    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);
    let (kem_sk, kem_pk) = kem_keygen(ciphersuite.kem(), rng)?;
    let (client_hello, trunc_len) = client_hello(
        &ciphersuite,
        bytes(&client_random),
        &kem_pk,
        server_name,
        &session_ticket,
    )?;
    let (nch, cipher0, tx_ch) =
        compute_psk_binder_zero_rtt(ciphersuite, client_hello, trunc_len, &psk, tx, ks)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "if not ciphersuite.Bertie_tls.Tls13crypto.Algorithm_types.f_psk_mode then
           lemma_client_hello_step ciphersuite tx tx_ch client_hello nch
             (Bertie_tls.Tls13utils.bytes (client_random <: t_Slice u8)) server_name kem_pk"
    );
    Ok((
        nch,
        cipher0,
        ClientPostClientHello(
            client_random.into(),
            ciphersuite,
            ServerPubInfo {
                server_name: server_name.clone(),
                certificate: None,
                public_key: None,
                session_ticket,
            },
            kem_sk,
            psk,
            tx_ch,
        ),
    ))
}

#[hax_lib::requires(trunc_len <= ch.len())]
#[hax_lib::ensures(|result| match result {
    Result::Ok((nch, _, tx_ch)) => fstar!("~(algs0.Bertie_tls.Tls13crypto.Algorithm_types.f_psk_mode) ==>
        (nch == ch /\\
         tx_ch.Bertie_tls.Tls13formats.f_hash_algorithm == tx.Bertie_tls.Tls13formats.f_hash_algorithm /\\
         txr tx_ch == Seq.append (txr tx) (Bertie_tls.Tls13formats.Handshake_data.hraw ch))"),
    _ => true.to_prop() })]
#[cfg(feature = "client")]
fn compute_psk_binder_zero_rtt(
    algs0: Algorithms,
    ch: HandshakeData,
    trunc_len: usize,
    psk: &Option<Psk>,
    tx: Transcript,
    ks: &mut TLSkeyscheduler,
) -> Result<(HandshakeData, Option<ClientCipherState0>, Transcript), TLSError> {
    let Algorithms {
        hash: ha,
        aead: ae,
        signature: _sa,
        kem: _ks,
        psk_mode,
        zero_rtt,
    } = algs0;
    match (psk_mode, psk, trunc_len as u8) {
        (true, Some(k), _) => {
            let psk_handle = Handle {
                name: PSK,
                alg: ha,
                level: 0,
            };
            set_by_handle(ks, &psk_handle, k.clone());

            let th_trunc = tx.transcript_hash_without_client_hello(&ch, trunc_len)?;
            let mk_handle = derive_binder_key(&ha, &psk_handle, ks)?;

            let binder_handle = XPD(ks, Binder, 0, &mk_handle, true, &th_trunc)?;
            let binder = tagkey_from_handle(ks, &binder_handle)?.val;

            let nch = set_client_hello_binder(&algs0, &Some(binder), ch, Some(trunc_len))?;
            let tx_ch = tx.add(&nch)?;
            if zero_rtt {
                let th = tx_ch.transcript_hash()?;
                let (aek, handle) = derive_0rtt_keys(&ha, &ae, &psk_handle, &th, ks)?;
                let key = tagkey_from_handle(ks, &handle)?;
                let cipher0 = Some(client_cipher_state0(ae, aek, 0, key));
                Ok((nch, cipher0, tx_ch))
            } else {
                Ok((nch, None, tx_ch))
            }
        }
        (false, None, 0) => {
            let tx_ch = tx.add(&ch)?;
            Ok((ch, None, tx_ch))
        }
        _ => Err(PSK_MODE_MISMATCH),
    }
}

#[cfg(feature = "client")]
// P3a M3: parse_server_hello's contract enlarges this proof (peak 7.7).
// P5 M2: the transcript postcondition makes the solver follow the whole
// key-schedule result to the returned state: peak 43.2 measured (8.7 without
// it), so 100.
#[hax_lib::fstar::options("--z3rlimit 100")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((_, st)) => fstar!("st._2 == state._1 /\\ server_hello_step state._5 st._7 handshake"),
    _ => true.to_prop() })]
fn put_server_hello(
    handshake: &HandshakeData,
    state: ClientPostClientHello,
    ks: &mut TLSkeyscheduler,
) -> Result<(DuplexCipherStateH, ClientPostServerHello), TLSError> {
    let ClientPostClientHello(client_random, ciphersuite, server_info, sk, psk, tx) = state;

    let (sr, ct) = parse_server_hello(&ciphersuite, handshake)?;
    let tx = tx.add(handshake)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_server_hello_step ciphersuite state._5 tx handshake sr ct");
    let shared_secret = kem_decap(ciphersuite.kem, &ct, &sk)?;
    let th = tx.transcript_hash()?;

    // KEM
    let shared_secret_handle = Handle {
        name: KEM,
        alg: ciphersuite.hash,
        level: 0,
    };
    set_by_handle(ks, &shared_secret_handle, shared_secret);

    // hax-issue: can't use mutating map here
    let psk_handle = match psk {
        Some(bytes) => {
            let handle = Handle {
                name: PSK,
                alg: ciphersuite.hash,
                level: 0,
            };
            set_by_handle(ks, &handle, bytes);
            Some(handle)
        }
        None => None,
    };

    let (ch_handle, sh_handle, ms_handle) = derive_hk_handles(
        &ciphersuite.hash,
        &shared_secret_handle,
        &psk_handle,
        &th,
        ks,
    )?;

    let (chk, shk, cfk, sfk) = derive_hk_ms(
        &ciphersuite.hash,
        &ciphersuite.aead,
        &ch_handle,
        &sh_handle,
        ks,
    )?;

    Ok((
        DuplexCipherStateH::new(chk, 0, shk, 0),
        ClientPostServerHello(
            client_random,
            sr,
            ciphersuite,
            server_info,
            ms_handle,
            cfk,
            sfk,
            tx,
        ),
    ))
}

// ProVerif assumes abstract hashes have their algorithm's output length (at
// most 64 bytes); see TRUSTED.md, "ProVerif model assumptions".
#[cfg_attr(
    feature = "hax-pv",
    hax_lib::proverif::replace_body(
        "${Bytes::concat}(${Bytes::from_slice}(${PREFIX_SERVER_SIGNATURE}), digest)"
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(r) => fstar!("Seq.length (Bertie_tls.Tls13formats.Handshake_data.braw digest) <= 64 /\\
        Bertie_tls.Tls13formats.Handshake_data.braw r ==
          Seq.append Bertie_tls.Tls13formats.v_PREFIX_SERVER_SIGNATURE
            (Bertie_tls.Tls13formats.Handshake_data.braw digest)"),
    _ => true.to_prop() })]
fn server_signature_input(digest: Digest) -> Result<Bytes, TLSError> {
    // All supported TLS transcript hashes fit in 64 bytes. Check the abstract
    // crypto result before adding the CertificateVerify context string.
    if digest.len() > 64 {
        Err(PAYLOAD_TOO_LONG)
    } else {
        Ok(Bytes::from_slice(&PREFIX_SERVER_SIGNATURE).concat(digest))
    }
}

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok(st) => fstar!("server_auth_step handshake_state._2 handshake_state._7 st._7
        st._3.Bertie_tls.Server.f_public_key encrypted_extensions server_certificate
        server_certificate_verify"),
    _ => true.to_prop() })]
fn put_server_signature(
    encrypted_extensions: &HandshakeData,
    server_certificate: &HandshakeData,
    server_certificate_verify: &HandshakeData,
    handshake_state: ClientPostServerHello,
) -> Result<ClientPostCertificateVerify, TLSError> {
    let ClientPostServerHello(
        client_random,
        server_random,
        algorithms,
        server_info,
        master_secret_handle,
        client_finished_key,
        server_finished_key,
        transcript,
    ) = handshake_state;
    if !algorithms.psk_mode() {
        parse_encrypted_extensions(&algorithms, encrypted_extensions)?;
        let transcript = transcript.add(encrypted_extensions)?;
        let certificate = parse_server_certificate(server_certificate)?;
        let transcript = transcript.add(server_certificate)?;
        let transcript_hash_server_certificate = transcript.transcript_hash()?;
        #[cfg(all(hax, not(feature = "hax-pv")))]
        hax_lib::fstar!("lemma_hash_tx transcript transcript_hash_server_certificate");
        let spki = verification_key_from_cert(&certificate)?;
        let public_key = cert_public_key(&certificate, &spki)?;
        let cert_signature = parse_certificate_verify(&algorithms, server_certificate_verify)?;
        let sigval = server_signature_input(transcript_hash_server_certificate)?;
        verify(
            &algorithms.signature(),
            &public_key,
            &sigval,
            &cert_signature,
        )?;
        let transcript = transcript.add(server_certificate_verify)?;
        #[cfg(all(hax, not(feature = "hax-pv")))]
        hax_lib::fstar!(
            "lemma_server_auth_step algorithms handshake_state._7 transcript public_key
               encrypted_extensions server_certificate server_certificate_verify certificate
               cert_signature transcript_hash_server_certificate sigval"
        );
        Ok(ClientPostCertificateVerify(
            client_random,
            server_random,
            algorithms,
            ServerPubInfo {
                server_name: server_info.server_name,
                certificate: Some(certificate),
                public_key: Some(public_key),
                session_ticket: server_info.session_ticket,
            },
            master_secret_handle,
            client_finished_key,
            server_finished_key,
            transcript,
        ))
    } else {
        Err(PSK_MODE_MISMATCH)
    }
}

#[cfg(feature = "client")]
fn put_psk_skip_server_signature(
    encrypted_extensions: &HandshakeData,
    handshake_state: ClientPostServerHello,
) -> Result<ClientPostCertificateVerify, TLSError> {
    let ClientPostServerHello(
        client_random,
        server_random,
        algorithms,
        server_info,
        master_secret_handle,
        client_finished_key,
        server_finished_key,
        transcript,
    ) = handshake_state;
    if algorithms.psk_mode() {
        parse_encrypted_extensions(&algorithms, encrypted_extensions)?;
        let transcript = transcript.add(encrypted_extensions)?;
        Ok(ClientPostCertificateVerify(
            client_random,
            server_random,
            algorithms,
            server_info,
            master_secret_handle,
            client_finished_key,
            server_finished_key,
            transcript,
        ))
    } else {
        Err(PSK_MODE_MISMATCH)
    }
}

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((_, st)) => fstar!("server_finished_step handshake_state._2.Bertie_tls.Tls13crypto.Algorithm_types.f_hash
        handshake_state._7 st._6 handshake_state._6 server_finished"),
    _ => true.to_prop() })]
fn put_server_finished(
    server_finished: &HandshakeData,
    handshake_state: ClientPostCertificateVerify,
    ks: &mut TLSkeyscheduler,
) -> Result<(DuplexCipherState1, ClientPostServerFinished), TLSError> {
    let ClientPostCertificateVerify(
        client_random,
        server_random,
        algorithms,
        server_info,
        master_secret_handle,
        client_finished_key,
        server_finished_key,
        transcript,
    ) = handshake_state;
    let Algorithms {
        hash,
        aead,
        signature,
        kem,
        psk_mode,
        zero_rtt,
    } = algorithms;
    let transcript_hash = transcript.transcript_hash()?;
    let verify_data = parse_finished(server_finished)?;
    hmac_verify(&hash, &server_finished_key, &transcript_hash, &verify_data)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_hash_tx transcript transcript_hash");
    let transcript = transcript.add(server_finished)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "lemma_server_finished_step hash handshake_state._7 transcript server_finished_key
           server_finished transcript_hash verify_data"
    );
    let transcript_hash_server_finished = transcript.transcript_hash()?;
    let (ca_handle, sa_handle, exp_handle) = derive_app_handles(
        &hash,
        &master_secret_handle,
        &transcript_hash_server_finished,
        ks,
    )?;
    let (cak, sak) = derive_app_keys(&hash, &aead, &ca_handle, &sa_handle, ks)?;
    let exp = tagkey_from_handle(ks, &exp_handle)?;

    let cipher1 = duplex_cipher_state1(aead, cak, 0, sak, 0, exp);
    Ok((
        cipher1,
        ClientPostServerFinished(
            client_random,
            server_random,
            algorithms,
            server_info,
            master_secret_handle,
            client_finished_key,
            transcript,
        ),
    ))
}

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((cfin, st)) => fstar!("client_finished_step (Bertie_tls.Tls13crypto.impl_5__hash handshake_state._2)
        handshake_state._6 st._5 handshake_state._5 cfin"),
    _ => true.to_prop() })]
fn get_client_finished(
    handshake_state: ClientPostServerFinished,
    ks: &mut TLSkeyscheduler,
) -> Result<(HandshakeData, ClientPostClientFinished), TLSError> {
    let ClientPostServerFinished(
        client_random,
        server_random,
        algorithms,
        server_info,
        master_secret_handle,
        client_finished_key,
        transcript,
    ) = handshake_state;
    let transcript_hash = transcript.transcript_hash()?;
    let verify_data = hmac_tag(&algorithms.hash(), &client_finished_key, &transcript_hash)?;
    let client_finished = finished(&verify_data)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_hash_tx transcript transcript_hash");
    let transcript = transcript.add(&client_finished)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "lemma_client_finished_step (Bertie_tls.Tls13crypto.impl_5__hash algorithms)
           handshake_state._6 transcript client_finished_key client_finished transcript_hash
           verify_data"
    );
    let transcript_hash = transcript.transcript_hash()?;
    let resumption_master_secret = derive_rms(
        &algorithms.hash(),
        &master_secret_handle,
        &transcript_hash,
        ks,
    )?;
    Ok((
        client_finished,
        ClientPostClientFinished(
            client_random,
            server_random,
            algorithms,
            server_info,
            resumption_master_secret,
            transcript,
        ),
    ))
}

// Client-Side Handshake API: Usable by Quic and TLS
// client_init -> (encrypt_zerortt)* ->
// client_set_params -> (encrypt_handshake | decrypt_handshake)* ->
// client_finish -> (encrypt_data | decrypt_data)*

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((ch, _, st)) => fstar!("st._1 == algs /\\
        (~(algs.Bertie_tls.Tls13crypto.Algorithm_types.f_psk_mode) ==> client_hello_step st._5 ch)"),
    _ => true.to_prop() })]
pub fn client_init<R: CryptoRng>(
    algs: Algorithms,
    sn: &Bytes,
    tkt: Option<Bytes>,
    psk: Option<Psk>,
    rng: &mut R,
    ks: &mut TLSkeyscheduler,
) -> Result<
    (
        HandshakeData,
        Option<ClientCipherState0>,
        ClientPostClientHello,
    ),
    TLSError,
> {
    build_client_hello(algs, sn, tkt, psk, rng, ks)
}

/// Update the client state after generating the client hello message.
#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((_, st1)) => fstar!("st1._2 == st._1 /\\ server_hello_step st._5 st1._7 payload"),
    _ => true.to_prop() })]
pub(crate) fn client_set_params(
    payload: &HandshakeData,
    st: ClientPostClientHello,
    ks: &mut TLSkeyscheduler,
) -> Result<(DuplexCipherStateH, ClientPostServerHello), TLSError> {
    put_server_hello(payload, st, ks)
}

#[cfg(feature = "client")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((cfin, _, st)) => fstar!("~(Bertie_tls.Tls13crypto.impl_5__psk_mode handshake_state._2) ==>
        client_flight_step handshake_state._7 st._5 payload cfin"),
    _ => true.to_prop() })]
pub fn client_finish(
    payload: &HandshakeData,
    handshake_state: ClientPostServerHello,
    ks: &mut TLSkeyscheduler,
) -> Result<(HandshakeData, DuplexCipherState1, ClientPostClientFinished), TLSError> {
    match algs_post_server_hello(&handshake_state).psk_mode() {
        false => {
            let (
                encrypted_extensions,
                server_certificate,
                server_certificate_verify,
                server_finished,
            ) = payload.to_four()?;
            let client_state_certificate_verify = put_server_signature(
                &encrypted_extensions,
                &server_certificate,
                &server_certificate_verify,
                handshake_state,
            )?;
            let (cipher, client_state_server_finished) =
                put_server_finished(&server_finished, client_state_certificate_verify, ks)?;
            let (client_finished, client_state) =
                get_client_finished(client_state_server_finished, ks)?;
            #[cfg(all(hax, not(feature = "hax-pv")))]
            hax_lib::fstar!(
                "lemma_client_flight_step handshake_state._2
                   client_state_certificate_verify._3.Bertie_tls.Server.f_public_key
                   client_state_certificate_verify._2.Bertie_tls.Tls13crypto.Algorithm_types.f_hash
                   (Bertie_tls.Tls13crypto.impl_5__hash client_state_server_finished._2)
                   client_state_certificate_verify._6 client_state_server_finished._5
                   handshake_state._7 client_state_certificate_verify._7
                   client_state_server_finished._6 client_state._5 payload encrypted_extensions
                   server_certificate server_certificate_verify server_finished client_finished"
            );
            Ok((client_finished, cipher, client_state))
        }
        true => {
            let (encrypted_extensions, server_finished) = payload.to_two()?;
            let client_state_certificate_verify =
                put_psk_skip_server_signature(&encrypted_extensions, handshake_state)?;
            let (cipher, client_state_server_finished) =
                put_server_finished(&server_finished, client_state_certificate_verify, ks)?;
            let (client_finished, client_state) =
                get_client_finished(client_state_server_finished, ks)?;
            Ok((client_finished, cipher, client_state))
        }
    }
}

/* TLS 1.3 Server Side Handshake Functions */

#[hax_lib::ensures(|result| match result {
    Result::Ok((_, st)) => fstar!("~(Bertie_tls.Tls13crypto.impl_5__psk_mode ciphersuite) ==>
        client_hello_received_step st.f_transcript ch"),
    _ => true.to_prop() })]
fn put_client_hello(
    ciphersuite: Algorithms,
    ch: &HandshakeData,
    db: ServerDB,
    ks: &mut TLSkeyscheduler,
) -> Result<(Option<ServerCipherState0>, ServerPostClientHello), TLSError> {
    let (client_randomness, session_id, sni, gx, tkto, bindero, trunc_len) =
        parse_client_hello(&ciphersuite, ch)?;
    let tx = Transcript::new(ciphersuite.hash());
    let th_trunc = tx.transcript_hash_without_client_hello(ch, trunc_len)?;
    let transcript = tx.add(ch)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "if not (Bertie_tls.Tls13crypto.impl_5__psk_mode ciphersuite) then
           lemma_client_hello_received_step ciphersuite tx transcript ch client_randomness
             session_id sni gx"
    );
    let th = transcript.transcript_hash()?;
    let server = lookup_db(ciphersuite, &db, &sni, &tkto)?;
    let cipher0 =
        process_psk_binder_zero_rtt(ciphersuite, th_trunc, th, &server.psk_opt, bindero, ks)?;
    Ok((
        cipher0,
        ServerPostClientHello {
            client_randomness,
            ciphersuite,
            session_id,
            gx,
            server,
            transcript,
        },
    ))
}

/// Process the PSK binder for 0-RTT
fn process_psk_binder_zero_rtt(
    ciphersuite: Algorithms,
    th_trunc: Digest,
    th: Digest,
    psko: &Option<Psk>,
    bindero: Option<Bytes>,
    ks: &mut TLSkeyscheduler,
) -> Result<Option<ServerCipherState0>, TLSError> {
    match (ciphersuite.psk_mode, psko, bindero) {
        (true, Some(k), Some(binder)) => {
            let psk_handle = Handle {
                name: PSK,
                alg: ciphersuite.hash,
                level: 0,
            };
            set_by_handle(ks, &psk_handle, k.clone());

            let mk_handle = derive_binder_key(&ciphersuite.hash, &psk_handle, ks)?;
            let mk = tagkey_from_handle(ks, &mk_handle)?.val;

            let binder_handle = XPD(ks, Binder, 0, &mk_handle, true, &th_trunc)?;
            let binder = tagkey_from_handle(ks, &binder_handle)?.val;

            hmac_verify(&ciphersuite.hash, &mk, &th_trunc, &binder)?;
            if ciphersuite.zero_rtt {
                let (key_iv, early_exporter_ms_handle) =
                    derive_0rtt_keys(&ciphersuite.hash, &ciphersuite.aead, &psk_handle, &th, ks)?;
                let early_exporter_ms = tagkey_from_handle(ks, &early_exporter_ms_handle)?;
                Ok(Some(server_cipher_state0(key_iv, 0, early_exporter_ms)))
            } else {
                Ok(None)
            }
        }
        (false, None, None) => Ok(None),
        _ => Err(PSK_MODE_MISMATCH),
    }
}

// P3a M3: the value contracts of server_hello's callees enlarge this proof;
// its largest query needs about 23 resource units alone and more in the
// full module (measured), above the default 15.
#[hax_lib::fstar::options("--z3rlimit 100")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((sh, _, st)) => fstar!("server_hello_sent_step state.f_transcript st.f_transcript sh"),
    _ => true.to_prop() })]
fn get_server_hello<R: CryptoRng>(
    state: ServerPostClientHello,
    rng: &mut R,
    ks: &mut TLSkeyscheduler,
) -> Result<(HandshakeData, DuplexCipherStateH, ServerPostServerHello), TLSError> {
    let mut server_random = [0u8; 32];
    rng.fill_bytes(&mut server_random);
    let (shared_secret, gy) = kem_encap(state.ciphersuite.kem, &state.gx, rng)?;

    // KEM
    let shared_secret_handle = Handle {
        name: KEM,
        alg: state.ciphersuite.hash,
        level: 0,
    };
    set_by_handle(ks, &shared_secret_handle, shared_secret);

    let sh = server_hello(
        &state.ciphersuite,
        bytes(&server_random),
        &state.session_id,
        &gy,
    )?;
    let transcript = state.transcript.add(&sh)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "match Bertie_tls.Tls13formats.parse_server_hello state.f_ciphersuite sh with
         | Core_models.Result.Result_Ok (sr, gy) ->
           lemma_server_hello_sent_step state.f_ciphersuite state.f_transcript transcript sh sr gy
         | _ -> ()"
    );
    let transcript_hash = transcript.transcript_hash()?;

    // hax-issue: can't use mutating map here
    let psk_handle = state.server.psk_opt.clone();
    let psk_handle = match psk_handle {
        Some(bytes) => {
            let handle = Handle {
                name: PSK,
                alg: state.ciphersuite.hash,
                level: 0,
            };
            set_by_handle(ks, &handle, bytes);
            Some(handle)
        }
        None => None,
    };

    let (ch_handle, sh_handle, ms_handle) = derive_hk_handles(
        &state.ciphersuite.hash,
        &shared_secret_handle,
        &psk_handle,
        &transcript_hash,
        ks,
    )?;

    let (chk, shk, cfk, sfk) = derive_hk_ms(
        &state.ciphersuite.hash,
        &state.ciphersuite.aead,
        &ch_handle,
        &sh_handle,
        ks,
    )?;
    Ok((
        sh,
        DuplexCipherStateH::new(shk, 0, chk, 0),
        ServerPostServerHello {
            client_random: state.client_randomness,
            server_random: server_random.into(),
            ciphersuite: state.ciphersuite,
            server: state.server,
            master_secret: ms_handle,
            cfk,
            sfk,
            transcript,
        },
    ))
}

#[cfg(feature = "rsa")]
fn get_rsa_signature(
    cert: &Bytes,
    sk: &Bytes,
    sigval: &Bytes,
    rng: &mut impl CryptoRng,
) -> Result<Bytes, TLSError> {
    // To avoid cyclic dependencies between the modules we pull out
    // the values from the RSA certificate here.
    // We could really read this from the key as well.
    let (cert_scheme, cert_slice) = verification_key_from_cert(cert)?;
    let pk = rsa_public_key(cert, cert_slice)?;
    crate::tls13crypto::sign_rsa(sk, &pk.modulus, &pk.exponent, cert_scheme, sigval, rng)
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((ee, sc, scv, st)) => fstar!("server_auth_sent_step state.f_transcript st._6 ee sc scv"),
    _ => true.to_prop() })]
fn get_server_signature_no_psk<R: CryptoRng>(
    state: ServerPostServerHello,
    rng: &mut R,
) -> Result<
    (
        HandshakeData,
        HandshakeData,
        HandshakeData,
        ServerPostCertificateVerify,
    ),
    TLSError,
> {
    let ee = encrypted_extensions(&state.ciphersuite)?;
    let transcript = state.transcript.add(&ee)?;
    let sc = server_certificate(&state.ciphersuite, &state.server.cert)?;
    let transcript = transcript.add(&sc)?;
    let transcript_hash = transcript.transcript_hash()?;
    let sigval = server_signature_input(transcript_hash)?;
    let sig = (match state.ciphersuite.signature() {
        SignatureScheme::EcdsaSecp256r1Sha256 => sign(
            &state.ciphersuite.signature(),
            &state.server.sk,
            &sigval,
            rng,
        ),
        #[cfg(feature = "rsa")]
        SignatureScheme::RsaPssRsaSha256 => {
            get_rsa_signature(&state.server.cert, &state.server.sk, &sigval, rng)
        }
        #[cfg(feature = "mldsa65")]
        SignatureScheme::MlDsa65 => sign(
            &state.ciphersuite.signature(),
            &state.server.sk,
            &sigval,
            rng,
        ),
        _ => Err(UNSUPPORTED_ALGORITHM),
    })?;
    let scv = certificate_verify(&state.ciphersuite, &sig)?;
    let transcript = transcript.add(&scv)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "lemma_server_auth_sent_step state.f_ciphersuite state.f_transcript transcript ee sc scv
           state.f_server.Bertie_tls.Server.f_cert sig"
    );
    Ok((
        ee,
        sc,
        scv,
        ServerPostCertificateVerify(
            state.client_random,
            state.server_random,
            state.ciphersuite,
            state.master_secret,
            state.cfk,
            state.sfk,
            transcript,
        ),
    ))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((ee, sc, scv, st)) => fstar!("server_auth_sent_step state.f_transcript st._6 ee sc scv"),
    _ => true.to_prop() })]
fn get_server_signature<R: CryptoRng>(
    state: ServerPostServerHello,
    rng: &mut R,
) -> Result<
    (
        HandshakeData,
        HandshakeData,
        HandshakeData,
        ServerPostCertificateVerify,
    ),
    TLSError,
> {
    if !state.ciphersuite.psk_mode() {
        get_server_signature_no_psk(state, rng)
    } else {
        Err(PSK_MODE_MISMATCH)
    }
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((sfin, _, st1)) => fstar!("server_finished_sent_step st._2.Bertie_tls.Tls13crypto.Algorithm_types.f_hash st._6 st1._5
        st._5 sfin"),
    _ => true.to_prop() })]
fn get_server_finished(
    st: ServerPostCertificateVerify,
    ks: &mut TLSkeyscheduler,
) -> Result<(HandshakeData, DuplexCipherState1, ServerPostServerFinished), TLSError> {
    let ServerPostCertificateVerify(cr, sr, algs, ms_handle, cfk, sfk, tx) = st;
    let Algorithms {
        hash: ha,
        aead: ae,
        signature: _sa,
        kem: _gn,
        psk_mode: _psk_mode,
        zero_rtt: _zero_rtt,
    } = algs;
    let th_scv = tx.transcript_hash()?;
    let vd = hmac_tag(&ha, &sfk, &th_scv)?;
    let sfin = finished(&vd)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_hash_tx tx th_scv");
    let tx = tx.add(&sfin)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_server_finished_sent_step ha st._6 tx sfk sfin th_scv vd");
    let th_sfin = tx.transcript_hash()?;
    let (ca_handle, sa_handle, exp_handle) = derive_app_handles(&ha, &ms_handle, &th_sfin, ks)?;
    let (cak, sak) = derive_app_keys(&ha, &ae, &ca_handle, &sa_handle, ks)?;
    let exp = tagkey_from_handle(ks, &exp_handle)?;
    let cipher1 = duplex_cipher_state1(ae, sak, 0, cak, 0, exp);
    Ok((
        sfin,
        cipher1,
        ServerPostServerFinished(cr, sr, algs, ms_handle, cfk, tx),
    ))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(st1) => fstar!("client_finished_received_step (Bertie_tls.Tls13crypto.impl_5__hash st._2) st._5 st1._4
        st._4 cfin"),
    _ => true.to_prop() })]
fn put_client_finished(
    cfin: &HandshakeData,
    st: ServerPostServerFinished,
    ks: &mut TLSkeyscheduler,
) -> Result<ServerPostClientFinished, TLSError> {
    let ServerPostServerFinished(cr, sr, algs, ms, cfk, tx) = st;
    let th = tx.transcript_hash()?;
    let vd = parse_finished(cfin)?;
    hmac_verify(&algs.hash(), &cfk, &th, &vd)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!("lemma_hash_tx tx th");
    let tx = tx.add(cfin)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "lemma_client_finished_received_step (Bertie_tls.Tls13crypto.impl_5__hash algs) st._5 tx cfk
           cfin th vd"
    );
    let th = tx.transcript_hash()?;
    let rms = derive_rms(&algs.hash(), &ms, &th, ks)?;
    Ok(ServerPostClientFinished(cr, sr, algs, rms, tx))
}

// Server-Side Handshake API: Usable by Quic and TLS
// server_init -> (decrypt_zerortt)* | (encrypt_handshake | decrypt_handshake)* ->
// server_finish -> (encrypt_data | decrypt_data)*

#[hax_lib::ensures(|result| match result {
    Result::Ok((sh, flight, _, _, _, st)) => fstar!("~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==>
        server_init_step st._5 ch sh flight"),
    _ => true.to_prop() })]
#[allow(clippy::type_complexity)]
pub fn server_init_no_psk<R: CryptoRng>(
    algs: Algorithms,
    ch: &HandshakeData,
    db: ServerDB,
    rng: &mut R,
    ks: &mut TLSkeyscheduler,
) -> Result<
    (
        HandshakeData,
        HandshakeData,
        Option<ServerCipherState0>,
        DuplexCipherStateH,
        DuplexCipherState1,
        ServerPostServerFinished,
    ),
    TLSError,
> {
    let (cipher0, st) = put_client_hello(algs, ch, db, ks)?;
    let (sh, cipher_hs, st) = get_server_hello(st, rng, ks)?;

    let (ee, sc, scv, st) = get_server_signature(st, rng)?;
    let (sfin, cipher1, st) = get_server_finished(st, ks)?;
    let flight = ee.concat(&sc)?.concat(&scv)?.concat(&sfin)?;
    #[cfg(all(hax, not(feature = "hax-pv")))]
    hax_lib::fstar!(
        "let c = Bertie_tls.Tls13formats.Handshake_data.hraw ch in
         let s = Bertie_tls.Tls13formats.Handshake_data.hraw sh in
         let e = Bertie_tls.Tls13formats.Handshake_data.hraw ee in
         let a = Bertie_tls.Tls13formats.Handshake_data.hraw sc in
         let b = Bertie_tls.Tls13formats.Handshake_data.hraw scv in
         let f = Bertie_tls.Tls13formats.Handshake_data.hraw sfin in
         let cs = Seq.append c s in
         reveal_opaque (`%client_hello_received_step) client_hello_received_step;
         reveal_opaque (`%server_hello_sent_step) server_hello_sent_step;
         reveal_opaque (`%server_auth_sent_step) server_auth_sent_step;
         reveal_opaque (`%server_finished_sent_step) server_finished_sent_step;
         reveal_opaque (`%server_init_step) (server_init_step st._5 ch sh flight);
         Seq.append_assoc cs (Seq.append (Seq.append e a) b) f;
         Seq.append_assoc cs (Seq.append e a) b;
         Seq.append_assoc cs e a"
    );
    Ok((sh, flight, cipher0, cipher_hs, cipher1, st))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((sh, flight, _, _, _, st)) => fstar!("server_init_step st._5 ch sh flight"),
    _ => true.to_prop() })]
#[allow(clippy::type_complexity)]
pub fn server_init<R: CryptoRng>(
    algs: Algorithms,
    ch: &HandshakeData,
    db: ServerDB,
    rng: &mut R,
    ks: &mut TLSkeyscheduler,
) -> Result<
    (
        HandshakeData,
        HandshakeData,
        Option<ServerCipherState0>,
        DuplexCipherStateH,
        DuplexCipherState1,
        ServerPostServerFinished,
    ),
    TLSError,
> {
    match algs.psk_mode() {
        false => server_init_no_psk(algs, ch, db, rng, ks),
        true => Err(UNSUPPORTED_ALGORITHM),
    }
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(st1) => fstar!("client_finished_received_step (Bertie_tls.Tls13crypto.impl_5__hash st._2) st._5 st1._4
        st._4 cf"),
    _ => true.to_prop() })]
pub fn server_finish(
    cf: &HandshakeData,
    st: ServerPostServerFinished,
    ks: &mut TLSkeyscheduler,
) -> Result<ServerPostClientFinished, TLSError> {
    put_client_finished(cf, st, ks)
}

#[cfg(feature = "hax-pv")]
/// This module exists only to guide hax towards extracting the
/// definitions it depends on earlier that they would normally be
/// extracted.
mod proverif_extra {
    use crate::tls13utils::Bytes;

    #[hax_lib::proverif::replace("")]
    fn f() {
        let b = Bytes::new();
    }
}

#[cfg(test)]
mod signature_input_tests {
    use super::*;

    #[test]
    fn signature_input_checks_digest_capacity() {
        for len in [32, 48, 64] {
            let digest = Bytes::zeroes(len);
            let expected = Bytes::from_slice(&PREFIX_SERVER_SIGNATURE).concat(digest.clone());
            assert_eq!(server_signature_input(digest).unwrap(), expected);
        }
        assert!(matches!(
            server_signature_input(Bytes::zeroes(65)),
            Err(PAYLOAD_TOO_LONG)
        ));
    }
}

// RFC 8446 client rejects (D1–D5 of the P5 audit): a child module so that it
// reaches the client and server step functions.
#[cfg(all(
    test,
    feature = "std",
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "x25519",
    feature = "ecdsa-p256",
    feature = "rsa"
))]
#[path = "test_client_rejects.rs"]
mod test_client_rejects;

// P5 M1 audit: a child module so that it reaches the state internals.
#[cfg(all(
    test,
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "x25519",
    feature = "ecdsa-p256",
    feature = "rsa"
))]
#[path = "test_rfc8446_handshake_audit.rs"]
mod test_rfc8446_handshake_audit;

// ML-DSA-65 D3: a tampered CertificateVerify signature; a child module so
// that it reaches `server_init` and the record layer.
#[cfg(all(
    test,
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "mlkem768",
    feature = "mldsa65"
))]
#[path = "test_mldsa65_handshake.rs"]
mod test_mldsa65_handshake;
