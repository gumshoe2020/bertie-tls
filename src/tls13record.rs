// TLS 1.3 Record Layer Computations

use crate::tls13crypto::*;
use crate::tls13formats::*;
use crate::tls13keyscheduler::key_schedule::TagKey;
use crate::tls13utils::*;

#[cfg(hax)]
use hax_lib::{ToInt, ToProp};

/* CipherStates Exported by the TLS 1.3 Handshake */
pub struct ClientCipherState0(AeadAlgorithm, AeadKeyIV, u64, TagKey);

/// Build the initial client cipher state.
pub(crate) fn client_cipher_state0(
    ae: AeadAlgorithm,
    kiv: AeadKeyIV,
    c: u64,
    k: TagKey,
) -> ClientCipherState0 {
    ClientCipherState0(ae, kiv, c, k)
}

/// The AEAD state of the server with the key, iv, and counter.
pub struct ServerCipherState0 {
    key_iv: AeadKeyIV,
    counter: u64,
    early_exporter_ms: TagKey,
}

/// Create the initial cipher state for the server.
pub(crate) fn server_cipher_state0(
    key_iv: AeadKeyIV,
    counter: u64,
    early_exporter_ms: TagKey,
) -> ServerCipherState0 {
    ServerCipherState0 {
        key_iv,
        counter,
        early_exporter_ms,
    }
}

/// Duplex cipher state with hello keys.
pub struct DuplexCipherStateH {
    sender_key_iv: AeadKeyIV,
    sender_counter: u64,
    receiver_key_iv: AeadKeyIV,
    receiver_counter: u64,
}

impl DuplexCipherStateH {
    /// Create a new state
    pub(crate) fn new(
        sender_key_iv: AeadKeyIV,
        sender_counter: u64,
        receiver_key_iv: AeadKeyIV,
        receiver_counter: u64,
    ) -> Self {
        Self {
            sender_key_iv,
            sender_counter,
            receiver_key_iv,
            receiver_counter,
        }
    }
}

pub struct DuplexCipherState1(AeadAlgorithm, AeadKeyIV, u64, AeadKeyIV, u64, TagKey);

/// Create the next cipher state.
pub(crate) fn duplex_cipher_state1(
    ae: AeadAlgorithm,
    kiv1: AeadKeyIV,
    c1: u64,
    kiv2: AeadKeyIV,
    c2: u64,
    k: TagKey,
) -> DuplexCipherState1 {
    DuplexCipherState1(ae, kiv1, c1, kiv2, c2, k)
}

// RFC 8446 record limits: TLSPlaintext.length (4402–4405), TLSInnerPlaintext
// (4671–4673) and TLSCiphertext.length (4504–4507).
const MAX_PLAINTEXT: usize = 16384;
const MAX_INNER_PLAINTEXT: usize = MAX_PLAINTEXT + 1;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

/// [`check`] with the length error.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
// P4: contracts relate the record layer to the RFC 8446 §5 spec in
// src/tls13formats/rfc8446_record_spec.rs (extracted, test/hax only).
// The AEAD is trusted (TRUSTED.md): the contracts state equality with
// `aead_encrypt` / `aead_decrypt` on the arguments the spec computes.
module RSpec = Bertie_tls.Tls13formats.Rfc8446_record_spec

let rraw (b: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : t_Slice u8 =
  b.Bertie_tls.Tls13utils.Byte_types._0._0

/// The `Bytes` value holding exactly `s`.
let mk_bytes (s: t_Slice u8) : Bertie_tls.Tls13utils.Byte_types.t_Bytes =
  Bertie_tls.Tls13utils.Byte_types.Bytes (Alloc.Vec.from_seq s)

let lemma_mk_bytes (b: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (mk_bytes (rraw b) == b)
  = match b with
    | Bertie_tls.Tls13utils.Byte_types.Bytes (Alloc.Vec.Vec _ p) ->
      (match p with Core_models.Marker.PhantomData -> ())

/// The per-record nonce (RFC 8446:4605–4614), byte by byte `RSpec.nonce_byte`.
let nonce_seq (iv: t_Slice u8{Seq.length iv >= 8}) (n: u64) : t_Slice u8 =
  Seq.init (Seq.length iv) (fun (i: nat{i < Seq.length iv}) -> RSpec.nonce_byte iv n (mk_usize i))

let spec_nonce (iv: t_Slice u8{Seq.length iv >= 8}) (n: u64)
    : Bertie_tls.Tls13utils.Byte_types.t_Bytes =
  mk_bytes (nonce_seq iv n)

/// The inner content types the record layer protects, with non-empty
/// handshake and alert content (RFC 8446:4304–4306,4634–4638).
let protected_content (t: u8) (len: nat) : prop =
  v t == 23 \/ ((v t == 22 \/ v t == 21) /\ len > 0)

/// `r` is the record the RFC 8446 §5.2 sender writes for `content` of type
/// `t` with `pad` zeros at sequence number `n`: a well-formed TLSCiphertext
/// whose encrypted_record is the AEAD, under the spec nonce and with the
/// header as additional data, of a well-formed TLSInnerPlaintext reading as
/// (`content`, `t`, `pad`).
let record_written (kiv: Bertie_tls.Tls13crypto.t_AeadKeyIV) (n: u64) (t: u8)
    (content: t_Slice u8) (pad: usize) (r: t_Slice u8) : prop =
  Seq.length (rraw kiv.Bertie_tls.Tls13crypto.f_iv) >= 8 /\
  Seq.length content + 1 + v pad <= v RSpec.v_MAX_INNER_PLAINTEXT /\
  Seq.length r >= 5 /\
  (match RSpec.read_ciphertext r with
   | Core_models.Option.Option_Some c -> RSpec.ciphertext_well_formed c == true
   | _ -> False) /\
  (match RSpec.read_inner_plaintext (RSpec.inner content t (v pad)) with
   | Core_models.Option.Option_Some p ->
     RSpec.inner_plaintext_well_formed p == true /\ RSpec.vec p.RSpec.f_content == content /\
     p.RSpec.f_content_type == t /\ p.RSpec.f_padding == pad
   | _ -> False) /\
  Bertie_tls.Tls13crypto.aead_encrypt kiv.Bertie_tls.Tls13crypto.f_key
    (spec_nonce (rraw kiv.Bertie_tls.Tls13crypto.f_iv) n)
    (mk_bytes (RSpec.inner content t (v pad)))
    (mk_bytes (Seq.slice r 0 5)) ==
  Core_models.Result.Result_Ok (mk_bytes (Seq.slice r 5 (Seq.length r)))

/// `r` is a record the RFC 8446 §5.2 and §5.4 receiver accepts at sequence
/// number `n`, reading (`t`, `content`): no receiver rule rejects the
/// TLSCiphertext, it decrypts under the spec nonce with its header as
/// additional data, and no receiver rule rejects the TLSInnerPlaintext.
let record_read (kiv: Bertie_tls.Tls13crypto.t_AeadKeyIV) (n: u64) (r: t_Slice u8) (t: u8)
    (content: t_Slice u8) : prop =
  Seq.length (rraw kiv.Bertie_tls.Tls13crypto.f_iv) >= 8 /\
  Seq.length r >= 5 /\
  (match RSpec.read_ciphertext r with
   | Core_models.Option.Option_Some c -> RSpec.ciphertext_must_reject c == false
   | _ -> False) /\
  (match Bertie_tls.Tls13crypto.aead_decrypt kiv.Bertie_tls.Tls13crypto.f_key
      (spec_nonce (rraw kiv.Bertie_tls.Tls13crypto.f_iv) n)
      (mk_bytes (Seq.slice r 5 (Seq.length r)))
      (mk_bytes (Seq.slice r 0 5)) with
   | Core_models.Result.Result_Ok plain ->
     (match RSpec.read_inner_plaintext (rraw plain) with
      | Core_models.Option.Option_Some p ->
        RSpec.inner_plaintext_must_reject p == false /\ p.RSpec.f_content_type == t /\
        RSpec.vec p.RSpec.f_content == content
      | _ -> False)
   | _ -> False)
"#
    )
)]
#[hax_lib::ensures(|result| match result {
                             Result::Ok(()) => b == true,
                              _ => true
                    })]
fn check_record_length(b: bool) -> Result<(), TLSError> {
    if b {
        Ok(())
    } else {
        Err(PAYLOAD_TOO_LONG)
    }
}

/// The record layer protects only handshake, alert and application_data
/// (RFC 8446:4304–4306), and handshake and alert content is never empty
/// (4634–4638). The one place both directions check the inner content type.
#[hax_lib::ensures(|result| match result {
    Result::Ok(()) => fstar!("protected_content (Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct) (v content_len)"),
    _ => true.to_prop()
})]
fn check_protected_content(ct: ContentType, content_len: usize) -> Result<(), TLSError> {
    match ct {
        ContentType::ApplicationData => Ok(()),
        ContentType::Handshake | ContentType::Alert => check(content_len > 0),
        _ => Err(parse_failed()),
    }
}

/// RFC 8446:4353–4356, 4800–4803: an alert record holds exactly one alert.
/// Sender only: the receiver does not check it.
#[hax_lib::ensures(|result| match result {
    Result::Ok(()) => fstar!("v (Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct) == 21 ==> v content_len == 2"),
    _ => true.to_prop()
})]
fn check_alert_length(ct: ContentType, content_len: usize) -> Result<(), TLSError> {
    match ct {
        ContentType::Alert => check(content_len == 2),
        _ => Ok(()),
    }
}

/// The per-record nonce (RFC 8446:4605–4614): the sequence number `n`,
/// big-endian and left-padded with zeros to the IV length, XORed with `iv`.
/// The counter bytes are written with shifts so F* sees their values
/// (`u64::to_be_bytes` is opaque in the hax library).
#[hax_lib::requires(iv.len() >= 8)]
#[hax_lib::ensures(|result| fstar!("result == spec_nonce (rraw iv) n"))]
fn derive_iv_ctr(iv: &AeadIV, n: u64) -> AeadIV {
    let mut iv_ctr = AeadIV::zeroes(iv.len());
    for i in 0..iv.len() {
        hax_lib::loop_invariant!(|i: usize| {
            (iv_ctr.len() == iv.len()).to_prop().and(fstar!(
            "forall (j: nat). j < v i ==> Seq.index (rraw iv_ctr) j == RSpec.nonce_byte (rraw iv) n (mk_usize j)"
        ))
        });
        let byte = if i < iv.len() - 8 {
            iv[i]
        } else {
            iv[i] ^ U8((n >> (8 * (iv.len() - 1 - i))) as u8)
        };
        #[cfg(hax)]
        hax_lib::fstar!(
            "assert (byte == RSpec.nonce_byte (rraw iv) n i);
             let s = rraw iv_ctr in
             assert (forall (j: nat). j < v i ==> Seq.index (Seq.upd s (v i) byte) j == Seq.index s j)"
        );
        iv_ctr[i] = byte;
    }
    #[cfg(hax)]
    hax_lib::fstar!(
        "assert (Seq.equal (rraw iv_ctr) (nonce_seq (rraw iv) n));
         lemma_mk_bytes iv_ctr"
    );
    iv_ctr
}

/// The TLSCiphertext header (RFC 8446:4456–4461) for `len` bytes of
/// encrypted_record: opaque_type 23, legacy_record_version 0x0303, uint16
/// length. The length is written with shifts so F* sees its bytes
/// (`u16::to_be_bytes` is opaque in the hax library).
#[hax_lib::requires(len < 65536)]
#[hax_lib::ensures(|result| fstar!("let r = rraw result in
    Seq.length r == 5 /\\ v (Seq.index r 0) == 23 /\\ v (Seq.index r 1) == 3 /\\
    v (Seq.index r 2) == 3 /\\ 256 * v (Seq.index r 3) + v (Seq.index r 4) == v len"))]
fn record_header(len: usize) -> Bytes {
    #[cfg(hax)]
    hax_lib::fstar!("FStar.Math.Lemmas.euclidean_division_definition (v len) 256");
    bytes1(23)
        .concat(bytes2(3, 3))
        .concat(bytes2((len >> 8) as u8, len as u8))
}

/// Encrypt the record `payload` with the given `key_iv` (RFC 8446 §5.2).
#[hax_lib::fstar::options("--z3rlimit 60 --split_queries always")]
#[hax_lib::ensures(|result| match result {
    Result::Ok(record) => fstar!("record_written key_iv n (Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct) (rraw payload) pad (rraw record)"),
    _ => true.to_prop()
})]
pub(crate) fn encrypt_record_payload(
    key_iv: &AeadKeyIV,
    n: u64,
    ct: ContentType,
    payload: Bytes,
    pad: usize,
) -> Result<Bytes, TLSError> {
    check(key_iv.iv.len() >= 8)?;
    check_protected_content(ct, payload.len())?;
    check_alert_length(ct, payload.len())?;
    // payload + type + padding <= MAX_INNER_PLAINTEXT, without overflow.
    check_record_length(payload.len() <= MAX_PLAINTEXT)?;
    check_record_length(pad <= MAX_PLAINTEXT - payload.len())?;
    let iv_ctr = derive_iv_ctr(&key_iv.iv, n);
    let content_type = bytes1(ct as u8);
    let padding = Bytes::zeroes(pad);
    let inner_plaintext = payload.concat(content_type).concat(padding);
    let clen = inner_plaintext.len() + 16;
    if clen <= MAX_CIPHERTEXT {
        let ad = record_header(clen);
        let cip = aead_encrypt(&key_iv.key, &iv_ctr, &inner_plaintext, &ad)?;
        // AEAD output is plaintext plus a 16-byte tag; checking it bounds the
        // record length for F* without trusting the AEAD model.
        check(cip.len() == clen)?;
        let record = ad.concat(cip);
        #[cfg(hax)]
        hax_lib::fstar!(
            "let t = Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct in
             let r = rraw record in
             Bertie_tls.Tls13utils.lemma_zeroes pad;
             assert (Seq.equal (rraw content_type) (Seq.create 1 t));
             assert (Seq.equal (rraw inner_plaintext) (RSpec.inner (rraw payload) t (v pad)));
             lemma_mk_bytes inner_plaintext;
             lemma_mk_bytes ad;
             lemma_mk_bytes cip;
             assert (Seq.equal (Seq.slice r 0 5) (rraw ad));
             assert (Seq.equal (Seq.slice r 5 (Seq.length r)) (rraw cip));
             RSpec.lemma_read_ciphertext r;
             RSpec.lemma_read_inner (rraw payload) t (v pad)"
        );
        Ok(record)
    } else {
        Err(PAYLOAD_TOO_LONG)
    }
}

/// The number of zero bytes at the end of `b[0..n]`: the backward scan of
/// RFC 8446:4655–4659.
#[hax_lib::requires(b.len() >= n)]
#[hax_lib::ensures(|out| (out <= n).to_prop().and(fstar!(
    "out == RSpec.padding_length (Seq.slice (rraw b) 0 (v n))"
)))]
#[hax_lib::decreases(n.to_int())]
#[hax_lib::fstar::options("--fuel 1")]
fn padlen(b: &Bytes, n: usize) -> usize {
    #[cfg(hax)]
    hax_lib::fstar!(
        "if v n > 0 then
           assert (Seq.equal (Seq.slice (Seq.slice (rraw b) 0 (v n)) 0 (v n - 1))
                             (Seq.slice (rraw b) 0 (v n - 1)))"
    );
    if n > 0 && u8_value(b[n - 1]) == 0 {
        1 + padlen(b, n - 1)
    } else {
        0
    }
}

/// AEAD decrypt the record `ciphertext` (RFC 8446 §5.2, §5.4).
#[hax_lib::fstar::options("--z3rlimit 60 --split_queries always")]
#[hax_lib::ensures(|result| match result {
    Result::Ok((ct, payload)) => fstar!("record_read kiv n (rraw ciphertext) (Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct) (rraw payload)"),
    _ => true.to_prop()
})]
fn decrypt_record_payload(
    kiv: &AeadKeyIV,
    n: u64,
    ciphertext: &Bytes,
) -> Result<(ContentType, Bytes), TLSError> {
    check(kiv.iv.len() >= 8)?;
    let iv_ctr = derive_iv_ctr(&kiv.iv, n);
    if ciphertext.len() <= 5 + MAX_CIPHERTEXT && ciphertext.len() > 21 {
        let clen = ciphertext.len() - 5;
        let ad = record_header(clen);
        check_eq(&ad, &ciphertext.slice_range(0..5))?;

        let cip = ciphertext.slice_range(5..ciphertext.len());
        let plain = aead_decrypt(&kiv.key, &iv_ctr, &cip, &ad)?;
        // Before padlen, whose recursion depth is the padding length.
        check_record_length(plain.len() <= MAX_INNER_PLAINTEXT)?;

        let padding = padlen(&plain, plain.len());
        check(padding < plain.len())?;
        let payload_len = plain.len() - padding - 1;
        let ct = ContentType::try_from_u8(u8_value(plain[payload_len]) as u8)?;
        check_protected_content(ct, payload_len)?;
        let payload = plain.slice_range(0..payload_len);
        #[cfg(hax)]
        hax_lib::fstar!(
            "let r = rraw ciphertext in
             lemma_mk_bytes ad;
             lemma_mk_bytes cip;
             RSpec.lemma_read_ciphertext r;
             assert (Seq.equal (Seq.slice (rraw plain) 0 (Seq.length (rraw plain))) (rraw plain));
             RSpec.lemma_read_inner_at (rraw plain)"
        );
        Ok((ct, payload))
    } else {
        Err(PAYLOAD_TOO_LONG)
    }
}

/* Record Encryption/Decryption API */

/// Encrypt 0-RTT `payload`.
/// TODO: Implement 0-RTT
#[allow(dead_code)]
fn encrypt_zerortt(
    payload: AppData,
    pad: usize,
    st: ClientCipherState0,
) -> Result<(Bytes, ClientCipherState0), TLSError> {
    let ClientCipherState0(ae, kiv, n, exp) = st;
    let rec = encrypt_record_payload(
        &kiv,
        n,
        ContentType::ApplicationData,
        payload.into_raw(),
        pad,
    )?;
    check(n < u64::MAX)?;
    Ok((rec, ClientCipherState0(ae, kiv, n + 1, exp)))
}

/// Decrypt 0-RTT `ciphertext`.
/// TODO: Implement 0-RTT
#[allow(dead_code)]
pub fn decrypt_zerortt(
    ciphertext: &Bytes,
    state: ServerCipherState0,
) -> Result<(AppData, ServerCipherState0), TLSError> {
    let (ct, payload) = decrypt_record_payload(&state.key_iv, state.counter, ciphertext)?;
    check(ct == ContentType::ApplicationData)?;
    check(state.counter < u64::MAX)?;
    Ok((
        AppData::new(payload),
        ServerCipherState0 {
            key_iv: state.key_iv,
            counter: state.counter + 1,
            early_exporter_ms: state.early_exporter_ms,
        },
    ))
}

/// Encrypt the `payload` [`HandshakeData`].
///
/// Returns the ciphertext, new [`DuplexCipherStateH`] if successful, or a
/// [`TLSError`] otherwise.
#[cfg_attr(
    feature = "hax-pv",
    hax_lib::proverif::replace(
        "
fun bertie_tls__tls13record__encrypt_handshake(
      bertie_tls__tls13formats__handshake_data__t_HandshakeData,
      nat,
      bertie_tls__tls13record__t_DuplexCipherStateH
    )
    : bitstring.
"
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok((record, st)) => fstar!("v state.f_sender_counter < v Core_models.Num.impl_u64__MAX /\\
        st == { state with f_sender_counter = state.f_sender_counter +! mk_u64 1 } /\\
        encrypt_record_payload state.f_sender_key_iv state.f_sender_counter
          Bertie_tls.Tls13formats.Wire_types.ContentType_Handshake
          (Bertie_tls.Tls13formats.Handshake_data.impl_HandshakeData__to_bytes payload) pad ==
        Core_models.Result.Result_Ok record"),
    _ => true.to_prop()
})]
pub(crate) fn encrypt_handshake(
    payload: handshake_data::HandshakeData,
    pad: usize,
    mut state: DuplexCipherStateH,
) -> Result<(Bytes, DuplexCipherStateH), TLSError> {
    let payload = payload.to_bytes();

    let rec = encrypt_record_payload(
        &state.sender_key_iv,
        state.sender_counter,
        ContentType::Handshake,
        payload,
        pad,
    )?;

    check(state.sender_counter < u64::MAX)?;
    state.sender_counter += 1;
    Ok((rec, state))
}

#[cfg_attr(
    feature = "hax-pv",
    hax_lib::proverif::replace(
        "reduc forall payload: $:{handshake_data::HandshakeData},
              pad: nat,
              sender_key_iv: bertie_tls__tls13crypto__t_AeadKeyIV,
              sender_counter: nat,
              receiver_key_iv: bertie_tls__tls13crypto__t_AeadKeyIV,
              receiver_counter: nat;
${decrypt_handshake}(
           ${encrypt_handshake}(
           payload,
           pad,
           bertie_tls__tls13record__DuplexCipherStateH(
                 receiver_key_iv,
                 receiver_counter,
                 sender_key_iv,
                 sender_counter
               )
           ),
bertie_tls__tls13record__DuplexCipherStateH(
      sender_key_iv,
      sender_counter,
      receiver_key_iv,
      receiver_counter
    )
) = payload.
"
    )
)]
/// Decrypt a handshake message.
#[hax_lib::ensures(|result| match result {
    Result::Ok((hd, st)) => fstar!("v state.f_receiver_counter < v Core_models.Num.impl_u64__MAX /\\
        st == { state with f_receiver_counter = state.f_receiver_counter +! mk_u64 1 } /\\
        decrypt_record_payload state.f_receiver_key_iv state.f_receiver_counter ciphertext ==
        Core_models.Result.Result_Ok
          (Bertie_tls.Tls13formats.Wire_types.ContentType_Handshake,
           hd.Bertie_tls.Tls13formats.Handshake_data._0)"),
    _ => true.to_prop()
})]
pub(crate) fn decrypt_handshake(
    ciphertext: &Bytes,
    mut state: DuplexCipherStateH,
) -> Result<(handshake_data::HandshakeData, DuplexCipherStateH), TLSError> {
    let (ct, payload) =
        decrypt_record_payload(&state.receiver_key_iv, state.receiver_counter, ciphertext)?;
    if ct == ContentType::Alert {
        Result::<(handshake_data::HandshakeData, DuplexCipherStateH), TLSError>::Err(
            GOT_HANDSHAKE_FAILURE_ALERT,
        )
    } else {
        check(ct == ContentType::Handshake)?;
        check(state.receiver_counter < u64::MAX)?;
        state.receiver_counter += 1;
        // The tuple constructor, not `HandshakeData::from`: F* callers do not
        // see the postconditions of trait implementations.
        Ok((handshake_data::HandshakeData(payload), state))
    }
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((record, st1)) => fstar!("match st with
        | DuplexCipherState1 ae kiv n x y exp ->
          v n < v Core_models.Num.impl_u64__MAX /\\
          st1 == DuplexCipherState1 ae kiv (n +! mk_u64 1) x y exp /\\
          encrypt_record_payload kiv n Bertie_tls.Tls13formats.Wire_types.ContentType_ApplicationData
            (Bertie_tls.Tls13utils.impl_4__into_raw payload) pad ==
          Core_models.Result.Result_Ok record"),
    _ => true.to_prop()
})]
pub fn encrypt_data(
    payload: AppData,
    pad: usize,
    st: DuplexCipherState1,
) -> Result<(Bytes, DuplexCipherState1), TLSError> {
    let DuplexCipherState1(ae, kiv, n, x, y, exp) = st;
    let rec = encrypt_record_payload(
        &kiv,
        n,
        ContentType::ApplicationData,
        payload.into_raw(),
        pad,
    )?;
    check(n < u64::MAX)?;
    Ok((rec, DuplexCipherState1(ae, kiv, n + 1, x, y, exp)))
}

/// Encrypt a `close_notify` alert under the sender's application traffic key.
///
/// RFC 8446 §6 requires alerts to be encrypted as specified by the current
/// connection state. The cipher state is consumed: nothing may be sent after
/// `close_notify`.
#[hax_lib::ensures(|result| match result {
    Result::Ok(record) => fstar!("match st with
        | DuplexCipherState1 _ kiv n _ _ _ ->
          exists (alert: Bertie_tls.Tls13utils.Byte_types.t_Bytes).
            Seq.length (rraw alert) == 2 /\\
            encrypt_record_payload kiv n Bertie_tls.Tls13formats.Wire_types.ContentType_Alert alert
              (mk_usize 0) == Core_models.Result.Result_Ok record"),
    _ => true.to_prop()
})]
pub(crate) fn encrypt_close_notify(st: DuplexCipherState1) -> Result<Bytes, TLSError> {
    let DuplexCipherState1(_, kiv, n, _, _, _) = st;
    let alert = bytes2(
        AlertLevel::Warning as u8,
        AlertDescription::CloseNotify as u8,
    );
    encrypt_record_payload(&kiv, n, ContentType::Alert, alert, 0)
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((ct, payload, st1)) => fstar!("match st with
        | DuplexCipherState1 ae x y kiv n exp ->
          v n < v Core_models.Num.impl_u64__MAX /\\
          st1 == DuplexCipherState1 ae x y kiv (n +! mk_u64 1) exp /\\
          decrypt_record_payload kiv n ciphertext == Core_models.Result.Result_Ok (ct, payload)"),
    _ => true.to_prop()
})]
pub fn decrypt_data_or_hs(
    ciphertext: &Bytes,
    st: DuplexCipherState1,
) -> Result<(ContentType, Bytes, DuplexCipherState1), TLSError> {
    let DuplexCipherState1(ae, x, y, kiv, n, exp) = st;
    let (ct, payload) = decrypt_record_payload(&kiv, n, ciphertext)?;
    check(n < u64::MAX)?;
    Ok((ct, payload, DuplexCipherState1(ae, x, y, kiv, n + 1, exp)))
}
#[hax_lib::ensures(|result| match result {
    Result::Ok((data, st1)) => fstar!("match st with
        | DuplexCipherState1 ae x y kiv n exp ->
          v n < v Core_models.Num.impl_u64__MAX /\\
          st1 == DuplexCipherState1 ae x y kiv (n +! mk_u64 1) exp /\\
          (match decrypt_record_payload kiv n ciphertext with
           | Core_models.Result.Result_Ok (ct, payload) ->
             ct == Bertie_tls.Tls13formats.Wire_types.ContentType_ApplicationData /\\
             data == Bertie_tls.Tls13utils.impl_4__new payload
           | _ -> False)"),
    _ => true.to_prop()
})]
pub fn decrypt_data(
    ciphertext: &Bytes,
    st: DuplexCipherState1,
) -> Result<(AppData, DuplexCipherState1), TLSError> {
    let DuplexCipherState1(ae, x, y, kiv, n, exp) = st;
    let (ct, payload) = decrypt_record_payload(&kiv, n, ciphertext)?;
    check(ct == ContentType::ApplicationData)?;
    check(n < u64::MAX)?;
    Ok((
        AppData::new(payload),
        DuplexCipherState1(ae, x, y, kiv, n + 1, exp),
    ))
}

/// A record of content type `ct` under the sender key of a handshake cipher
/// state, for the P5 handshake audit (tests only).
#[cfg(all(
    test,
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "x25519",
    feature = "ecdsa-p256",
    feature = "rsa"
))]
pub(crate) fn encrypt_with_handshake_keys(
    ct: ContentType,
    payload: Bytes,
    mut state: DuplexCipherStateH,
) -> Result<(Bytes, DuplexCipherStateH), TLSError> {
    let rec = encrypt_record_payload(&state.sender_key_iv, state.sender_counter, ct, payload, 0)?;
    state.sender_counter += 1;
    Ok((rec, state))
}

/// As `encrypt_with_handshake_keys`, under the application sender key.
#[cfg(all(
    test,
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "x25519",
    feature = "ecdsa-p256",
    feature = "rsa"
))]
pub(crate) fn encrypt_with_application_keys(
    ct: ContentType,
    payload: Bytes,
    st: DuplexCipherState1,
) -> Result<(Bytes, DuplexCipherState1), TLSError> {
    let DuplexCipherState1(ae, kiv, n, x, y, exp) = st;
    let rec = encrypt_record_payload(&kiv, n, ct, payload, 0)?;
    Ok((rec, DuplexCipherState1(ae, kiv, n + 1, x, y, exp)))
}

// Sealed with ChaCha20-Poly1305, bertie's only AEAD. A child module so that
// the tests reach the private record functions.
#[cfg(all(test, feature = "chacha20poly1305"))]
#[path = "test_record_rejects.rs"]
mod test_record_rejects;

// The audit seals records with ChaCha20-Poly1305, bertie's only AEAD.
#[cfg(all(test, feature = "chacha20poly1305"))]
#[path = "test_rfc8446_record_audit.rs"]
mod test_rfc8446_record_audit;
