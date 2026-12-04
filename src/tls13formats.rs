//! A module that for the formatting code needed by TLS 1.3
#![allow(clippy::manual_range_contains)]

use crate::der;

// #[cfg(not(feature = "secret_integers"))]
use crate::{
    tls13crypto::{hash, Algorithms, Digest, HashAlgorithm, Hmac, KemPk, Random, SignatureScheme},
    tls13utils::*,
};

pub(crate) mod handshake_data;
mod handshake_type;
#[cfg(any(test, hax))]
pub(crate) mod rfc8446_record_spec;
#[cfg(any(test, hax))]
pub(crate) mod rfc8446_spec;
mod wire_types;

#[cfg(not(bench))]
use handshake_data::{HandshakeData, HandshakeType};
#[cfg(bench)]
pub use handshake_data::{HandshakeData, HandshakeType};
pub use wire_types::{AlertDescription, AlertLevel, ContentType};

#[cfg(feature = "hax-pv")]
use hax_lib::{proverif, pv_constructor};
#[cfg(hax)]
use hax_lib::{ToInt, ToProp};

// Well Known Constants

pub const PREFIX_SERVER_SIGNATURE: [u8; 98] = [
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x54, 0x4c, 0x53, 0x20, 0x31, 0x2e, 0x33, 0x2c, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20,
    0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x56, 0x65, 0x72, 0x69, 0x66,
    0x79, 0x00,
];

/// Build the server name out of the `name` bytes for the client hello.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
// P3a: contracts relate the hello parsers and builders to the RFC 8446 spec
// reader in src/tls13formats/rfc8446_spec.rs (extracted, test/hax only).
module Spec = Bertie_tls.Tls13formats.Rfc8446_spec

let raw (b: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : t_Slice u8 =
  b.Bertie_tls.Tls13utils.Byte_types._0._0

/// Extension types (RFC 8446:1959–1983) that bertie returns values for.
let ext_server_name : usize = mk_usize 0
let ext_key_share : usize = mk_usize 51
let ext_pre_shared_key : usize = mk_usize 41
let ext_supported_versions : usize = mk_usize 43
let ext_supported_groups : usize = mk_usize 10
let ext_signature_algorithms : usize = mk_usize 13

/// legacy_version 0x0303 (RFC 8446:1547,1696).
let legacy_version : usize = mk_usize 771

/// Byte constants for the ClientHello round-trip lemmas (literals inside
/// heavy proof contexts can fail their range check).
let u8_0 : u8 = mk_u8 0
let u8_1 : u8 = mk_u8 1
let u8_3 : u8 = mk_u8 3
let u8_32 : u8 = mk_u8 32

/// The uint16 id of the group bertie offers and accepts (0 if unsupported).
let group_id (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) : usize =
  match Bertie_tls.Tls13crypto.impl_5__supported_group algs with
  | Core_models.Result.Result_Ok g ->
    if Seq.length (raw g) >= 2 then Spec.uint16 (raw g) else mk_usize 0
  | _ -> mk_usize 0

/// `Spec.read`, hidden from the solver except in the proofs that reveal it:
/// its large body otherwise floods every query that mentions it.
[@@ "opaque_to_smt"]
let read_hello (m: t_Slice u8) : Core_models.Option.t_Option Spec.t_Hello = Spec.read m

let reveal_read_hello (m: t_Slice u8) : Lemma (read_hello m == Spec.read m) =
  reveal_opaque (`%read_hello) (read_hello m)

/// The RFC facts a builder establishes. Opaque to the solver so that proofs
/// which do not need them (e.g. the defensive reparse in `server_hello`)
/// stay fast; a proof that needs them uses `rfc_elim`.
[@@ "opaque_to_smt"]
let rfc (p: prop) : prop = p

let rfc_intro (p: prop) : Lemma (requires p) (ensures rfc p) = reveal_opaque (`%rfc) (rfc p)

let rfc_elim (p: prop) : Lemma (requires rfc p) (ensures p) = reveal_opaque (`%rfc) (rfc p)

let rfc_or_elim (a b: prop) : Lemma (requires a \/ rfc b) (ensures a \/ b) =
  reveal_opaque (`%rfc) (rfc b)

/// `r` is what `merge_opts o1 o2` returns on success.
let merged (#t: Type0) (o1 o2 r: Core_models.Option.t_Option t) : prop =
  match o1 with
  | Core_models.Option.Option_Some _ -> Core_models.Option.Option_None? o2 /\ r == o1
  | _ -> r == o2

/// A returned SNI value and the server_name extension body it came from.
let sni_rel (s: Bertie_tls.Tls13utils.Byte_types.t_Bytes) (d: t_Slice u8) : prop =
  raw s == Spec.host_name d

/// A returned key share and the ClientHello key_share extension body.
let key_share_rel (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (k: Bertie_tls.Tls13utils.Byte_types.t_Bytes) (d: t_Slice u8) : prop =
  Seq.length d >= 2 /\
  Spec.client_share (Seq.slice d 2 (Seq.length d)) (group_id algs) ==
    Core_models.Option.Option_Some (raw k)

// The M3 predicates below need SMT for their well-formedness; give them
// the module default limit instead of F*'s interface default (5).
#push-options "--fuel 0 --z3rlimit 30"
/// The extension-list part of `client_hello_sound`.
let client_list_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (list: t_Slice u8) (sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  Spec.extensions_valid true list /\
  Spec.has list ext_supported_versions /\ Spec.has list ext_supported_groups /\
  Spec.has list ext_signature_algorithms /\
  Spec.offers_tls13 true list /\ ~(Spec.has list ext_pre_shared_key) /\
  (match Spec.find list ext_server_name with
   | Core_models.Option.Option_Some d -> sni_rel sn d /\ Seq.length (raw sn) > 0
   | _ -> Seq.length (raw sn) == 0) /\
  (match Spec.find list ext_key_share with
   | Core_models.Option.Option_Some d -> key_share_rel algs gx d /\ Seq.length (raw gx) > 0
   | _ -> False)

/// The extension-list facts of the ClientHello bertie builds.
let client_ext_list_facts (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (ext: t_Slice u8) (snb gxb: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
      Spec.extensions_valid true ext /\ Seq.length ext >= 8 /\
      Spec.offers_tls13 true ext /\ Spec.unique_extension_types ext /\
      Spec.has ext ext_signature_algorithms /\ Spec.has ext ext_supported_groups /\
      Spec.has ext ext_key_share /\ ~(Spec.has ext ext_pre_shared_key) /\
      ~(Spec.has ext (mk_usize 42)) /\ ~(Spec.has ext (mk_usize 44)) /\
      (forall (k: usize). Core_models.Option.Option_Some? (Spec.find ext k) <==>
         (k == ext_server_name \/ k == ext_supported_versions \/ k == ext_supported_groups \/
          k == ext_signature_algorithms \/ k == ext_key_share)) /\
      (match Spec.find ext ext_server_name with
       | Core_models.Option.Option_Some d -> Spec.host_name d == raw snb
       | _ -> False) /\
      (match Spec.find ext ext_key_share with
       | Core_models.Option.Option_Some d -> key_share_rel algs gxb d
       | _ -> False)

/// What `client_hello_extensions` returns: the server_name extension comes
/// first, and for a non-empty name and key share the full list facts hold.
let client_ext_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (ext: t_Slice u8) (snb gxb: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  Core_models.Option.Option_Some? (Spec.find ext ext_server_name) /\
  ((Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0) ==> client_ext_list_facts algs ext snb gxb)

/// What `parse_server_hello` establishes (P3a M3): the spec reads `m` as a
/// ServerHello that no receiver rule rejects, with the fixed values bertie
/// enforces (legacy_version 0x0303, its own cipher suite, compression 0, a
/// supported_versions selecting TLS 1.3, a key_share), and bertie returns the
/// spec's random and key_exchange.
let server_hello_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (sr gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match read_hello m with
  | Core_models.Option.Option_Some h ->
    let list = Spec.vec h.Spec.f_extensions in
    h.Spec.f_client == false /\ ~(Spec.receiver_must_reject h) /\
    h.Spec.f_version == legacy_version /\
    Seq.length (Spec.vec h.Spec.f_compression) == 1 /\
    v (Seq.index (Spec.vec h.Spec.f_compression) 0) == 0 /\
    Spec.offers_tls13 false list /\
    (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
     | Core_models.Result.Result_Ok cs -> Spec.vec h.Spec.f_suites == raw cs
     | _ -> False) /\
    raw sr == Spec.vec h.Spec.f_random /\
    (match Spec.find list ext_key_share with
     | Core_models.Option.Option_Some d -> Seq.length d > 4 /\ raw gy == Seq.slice d 4 (Seq.length d)
     | _ -> False)
  | _ -> False
/// What `parse_client_hello` establishes with PSK off (P3a M3): the spec
/// reads `m` as a ClientHello that no receiver rule rejects, with the values
/// bertie enforces (legacy_version 0x0303, an offer of TLS 1.3 and of
/// bertie's cipher suite, no pre_shared_key), and bertie returns the spec's
/// random, session id, host_name (empty without server_name) and the
/// key_exchange for its group.
let client_hello_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (cr sid sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match read_hello m with
  | Core_models.Option.Option_Some h ->
    let list = Spec.vec h.Spec.f_extensions in
    let suites = Spec.vec h.Spec.f_suites in
    h.Spec.f_client == true /\ ~(Spec.receiver_must_reject h) /\
    h.Spec.f_version == legacy_version /\
    Spec.offers_tls13 true list /\ ~(Spec.has list ext_pre_shared_key) /\
    (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
     | Core_models.Result.Result_Ok cs ->
       exists (j: nat). 2 * (j + 1) <= Seq.length suites /\
         Seq.slice suites (2 * j) (2 * (j + 1)) == raw cs
     | _ -> False) /\
    raw cr == Spec.vec h.Spec.f_random /\
    raw sid == Spec.vec h.Spec.f_session /\
    (match Spec.find list ext_server_name with
     | Core_models.Option.Option_Some d -> sni_rel sn d /\ Seq.length (raw sn) > 0
     | _ -> Seq.length (raw sn) == 0) /\
    (match Spec.find list ext_key_share with
     | Core_models.Option.Option_Some d -> key_share_rel algs gx d /\ Seq.length (raw gx) > 0
     | _ -> False)
  | _ -> False
/// What `server_hello` writes with PSK off (P3a M3 round trip): bytes the
/// spec reads as a `well_formed` ServerHello whose random, session id,
/// cipher suite and key_exchange are the inputs, with exactly the key_share
/// and supported_versions extensions.
let server_hello_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (sr sid gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match read_hello m with
  | Core_models.Option.Option_Some h ->
    let list = Spec.vec h.Spec.f_extensions in
    Spec.well_formed h /\ h.Spec.f_client == false /\
    Spec.vec h.Spec.f_random == raw sr /\ Spec.vec h.Spec.f_session == raw sid /\
    (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
     | Core_models.Result.Result_Ok cs -> Spec.vec h.Spec.f_suites == raw cs
     | _ -> False) /\
    (match Spec.find list ext_key_share with
     | Core_models.Option.Option_Some d -> Seq.length d > 4 /\ Seq.slice d 4 (Seq.length d) == raw gy
     | _ -> False) /\
    (forall (k: usize). Core_models.Option.Option_Some? (Spec.find list k) <==>
                        (k == ext_key_share \/ k == ext_supported_versions))
  | _ -> False
/// What `client_hello` writes (P3a M3 round trip; it never builds a PSK
/// hello): bytes the spec reads as a `well_formed` ClientHello whose random,
/// cipher suite, host_name and key_exchange (for bertie's group) are the
/// inputs, with bertie's fixed 32-byte zero session id and exactly the
/// server_name, supported_versions, supported_groups, signature_algorithms
/// and key_share extensions.
let client_hello_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (cr sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match read_hello m with
  | Core_models.Option.Option_Some h ->
    let list = Spec.vec h.Spec.f_extensions in
    Spec.well_formed h /\ h.Spec.f_client == true /\
    Spec.vec h.Spec.f_random == raw cr /\
    Spec.vec h.Spec.f_session == Seq.create 32 (mk_u8 0) /\
    (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
     | Core_models.Result.Result_Ok cs -> Spec.vec h.Spec.f_suites == raw cs
     | _ -> False) /\
    (match Spec.find list ext_server_name with
     | Core_models.Option.Option_Some d -> Spec.host_name d == raw sn
     | _ -> False) /\
    (match Spec.find list ext_key_share with
     | Core_models.Option.Option_Some d -> key_share_rel algs gx d
     | _ -> False) /\
    (forall (k: usize). Core_models.Option.Option_Some? (Spec.find list k) <==>
       (k == ext_server_name \/ k == ext_supported_versions \/ k == ext_supported_groups \/
        k == ext_signature_algorithms \/ k == ext_key_share))
  | _ -> False
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
                                Result::Ok(b) => (name.len() < 65536 && b.len() == name.len() + 9).to_prop().and(fstar!(
    "rfc (Spec.envelope (mk_usize 0) (raw b)) /\\
     (Seq.length (raw name) > 0 ==>
       rfc (Spec.single_extension true (mk_usize 0) (raw b) /\\
            Spec.host_name (Seq.slice (raw b) 4 (Seq.length (raw b))) == raw name))")),
                                _ => true.to_prop() })]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
let lemma_append_slice_r (#a: Type) (p s: Seq.seq a)
  : Lemma (Seq.slice (Seq.append p s) (Seq.length p) (Seq.length p + Seq.length s) == s)
    [SMTPat (Seq.append p s)]
  = FStar.Seq.Properties.append_slices p s

/// The two-element array literals `[x, y]` the parsers compare against.
let lemma_seq_of_list_pair (#t: Type) (x y: t)
  : Lemma (Seq.length (Seq.seq_of_list [x; y]) == 2 /\
           Seq.index (Seq.seq_of_list [x; y]) 0 == x /\
           Seq.index (Seq.seq_of_list [x; y]) 1 == y)
    [SMTPat (Seq.seq_of_list [x; y])]
  = assert_norm (List.Tot.length [x; y] == 2);
    FStar.Seq.Properties.lemma_seq_of_list_index [x; y] 0;
    FStar.Seq.Properties.lemma_seq_of_list_index [x; y] 1;
    assert_norm (List.Tot.index [x; y] 1 == y)

/// The value of `Spec.uint16`.
let lemma_uint16_value (b: t_Slice u8)
  : Lemma (requires Seq.length b >= 2)
          (ensures v (Spec.uint16 b) == 256 * v (Seq.index b 0) + v (Seq.index b 1))
  = ()

#push-options "--fuel 1"
/// 0x0304 is TLS 1.3 (RFC 8446:2152).
let lemma_contains_tls13_pair (d: t_Slice u8)
  : Lemma (requires Seq.length d == 2 /\ v (Seq.index d 0) == 3 /\ v (Seq.index d 1) == 4)
          (ensures Spec.contains_tls13 d)
  = ()
#pop-options

/// The one byte at offset `i`, as a slice.
let lemma_index_at (b: t_Slice u8) (i: nat)
  : Lemma (requires i < Seq.length b)
          (ensures Seq.length (Seq.slice b i (i + 1)) == 1 /\
                   Seq.index (Seq.slice b i (i + 1)) 0 == Seq.index b i)
  = ()

/// The first byte of a slice of `b`.
let lemma_slice_head (b s: t_Slice u8) (i j: nat)
  : Lemma (requires i < j /\ j <= Seq.length b /\ Seq.slice b i j == s)
          (ensures Seq.length s > 0 /\ Seq.index b i == Seq.index s 0)
  = ()

/// The length byte of a one-byte-length vector.
let lemma_enc8_head (z: t_Slice u8)
  : Lemma (Seq.index (Seq.append (Seq.create 1 (mk_u8 (Seq.length z % 256))) z) 0 ==
           mk_u8 (Seq.length z % 256))
  = ()

/// bertie's 32-byte legacy_session_id has length byte 32.
let lemma_enc8_head_32 (z: t_Slice u8)
  : Lemma (requires Seq.length z == 32)
          (ensures Seq.index (Seq.append (Seq.create 1 (mk_u8 (Seq.length z % 256))) z) 0 ==
                   mk_u8 32)
  = assert_norm (32 % 256 == 32)

/// bertie's legacy_session_id: length byte 32, then the 32 bytes `z`.
let lemma_session_id_32 (sidenc z: t_Slice u8)
  : Lemma (requires Seq.length sidenc == 33 /\ v (Seq.index sidenc 0) == 32 /\
                    Seq.slice sidenc 1 33 == z)
          (ensures sidenc == Seq.append (Seq.create 1 u8_32) z)
  = assert (Seq.index sidenc 0 == u8_32);
    assert (Seq.equal sidenc (Seq.append (Seq.create 1 u8_32) z))

/// The receiver and sender rules for a ClientHello with these properties.
let lemma_client_well_formed (h: Spec.t_Hello) (ext: t_Slice u8)
  : Lemma
    (requires
      h.Spec.f_client == true /\ h.Spec.f_version == legacy_version /\
      Spec.vec h.Spec.f_extensions == ext /\
      Seq.length (Spec.vec h.Spec.f_compression) == 1 /\
      v (Seq.index (Spec.vec h.Spec.f_compression) 0) == 0 /\
      Spec.offers_tls13 true ext /\ Spec.unique_extension_types ext /\
      Spec.has ext ext_signature_algorithms /\ Spec.has ext ext_supported_groups /\
      Spec.has ext ext_key_share /\ ~(Spec.has ext ext_pre_shared_key) /\
      ~(Spec.has ext (mk_usize 42)) /\ ~(Spec.has ext (mk_usize 44)))
    (ensures Spec.well_formed h)
  = ()

/// Six byte strings appended to an empty one: where each lies.
let lemma_concat6 (e p0 p1 p2 p3 p4 p5: t_Slice u8)
  : Lemma
    (requires Seq.length e == 0 /\
              Seq.length p0 + Seq.length p1 + Seq.length p2 + Seq.length p3 + Seq.length p4 +
              Seq.length p5 <= max_usize)
    (ensures
      (let out = Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append e p0) p1) p2)
                    p3) p4) p5 in
       let o1 = Seq.length p0 in
       let o2 = o1 + Seq.length p1 in
       let o3 = o2 + Seq.length p2 in
       let o4 = o3 + Seq.length p3 in
       let o5 = o4 + Seq.length p4 in
       Seq.length out == o5 + Seq.length p5 /\
       Seq.slice out 0 o1 == p0 /\ Seq.slice out o1 o2 == p1 /\ Seq.slice out o2 o3 == p2 /\
       Seq.slice out o3 o4 == p3 /\ Seq.slice out o4 o5 == p4 /\
       Seq.slice out o5 (Seq.length out) == p5))
  = let out = Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append e p0) p1) p2)
                 p3) p4) p5 in
    let o1 = Seq.length p0 in
    let o2 = o1 + Seq.length p1 in
    let o3 = o2 + Seq.length p2 in
    let o4 = o3 + Seq.length p3 in
    let o5 = o4 + Seq.length p4 in
    assert (Seq.equal (Seq.slice out 0 o1) p0);
    assert (Seq.equal (Seq.slice out o1 o2) p1);
    assert (Seq.equal (Seq.slice out o2 o3) p2);
    assert (Seq.equal (Seq.slice out o3 o4) p3);
    assert (Seq.equal (Seq.slice out o4 o5) p4);
    assert (Seq.equal (Seq.slice out o5 (Seq.length out)) p5)

/// `r` is `s` with a uint16 length prefix: what encode_length_u16 returns.
let is_enc16 (r s: t_Slice u8) : prop =
  Seq.length r == Seq.length s + 2 /\
  256 * v (Seq.index r 0) + v (Seq.index r 1) == Seq.length s /\
  Seq.slice r 2 (Seq.length r) == s

let lemma_build_server_name_prefixes ()
  : Lemma (Seq.length (build_server_name__v_PREFIX1 <: t_Slice u8) == 2 /\
           Seq.index (build_server_name__v_PREFIX1 <: t_Slice u8) 0 == mk_u8 0 /\
           Seq.index (build_server_name__v_PREFIX1 <: t_Slice u8) 1 == mk_u8 0 /\
           Seq.length (build_server_name__v_PREFIX2 <: t_Slice u8) == 1 /\
           Seq.index (build_server_name__v_PREFIX2 <: t_Slice u8) 0 == mk_u8 0)
  = assert_norm (Seq.index (build_server_name__v_PREFIX1 <: t_Slice u8) 0 == mk_u8 0);
    assert_norm (Seq.index (build_server_name__v_PREFIX1 <: t_Slice u8) 1 == mk_u8 0);
    assert_norm (Seq.index (build_server_name__v_PREFIX2 <: t_Slice u8) 0 == mk_u8 0)

/// RFC 6066 §3: the server_name extension bertie builds around `name`.
let lemma_server_name_encoding (name x z w b: t_Slice u8)
  : Lemma
    (requires
      Seq.length name > 0 /\
      is_enc16 x name /\
      is_enc16 z (Seq.append (build_server_name__v_PREFIX2 <: t_Slice u8) x) /\
      is_enc16 w z /\
      b == Seq.append (build_server_name__v_PREFIX1 <: t_Slice u8) w)
    (ensures rfc (Spec.single_extension true (mk_usize 0) b /\
                  Spec.host_name (Seq.slice b 4 (Seq.length b)) == name))
  = lemma_build_server_name_prefixes ();
    assert (Seq.slice b 2 (Seq.length b) == w);
    assert (Seq.slice b 4 (Seq.length b) == z);
    assert (Seq.slice z 3 (Seq.length z) == x);
    assert (Seq.index z 2 == Seq.index (Seq.slice z 2 (Seq.length z)) 0);
    assert (Seq.index (Seq.append (build_server_name__v_PREFIX2 <: t_Slice u8) x) 0 == mk_u8 0);
    assert (Seq.index z 2 == mk_u8 0);
    assert (Spec.exact_vector16 z);
    assert (Spec.server_name_valid z);
    assert (Spec.exact_vector16 (Seq.slice b 2 (Seq.length b)));
    assert (Seq.index b 0 == mk_u8 0 /\ Seq.index b 1 == mk_u8 0);
    assert (Spec.uint16 b == mk_usize 0);
    rfc_intro (Spec.single_extension true (mk_usize 0) b /\
               Spec.host_name (Seq.slice b 4 (Seq.length b)) == name)

/// The server_name extension is an Extension envelope of type 0 for any name.
let lemma_server_name_envelope (name x z w b: t_Slice u8)
  : Lemma
    (requires
      is_enc16 x name /\
      is_enc16 z (Seq.append (build_server_name__v_PREFIX2 <: t_Slice u8) x) /\
      is_enc16 w z /\
      b == Seq.append (build_server_name__v_PREFIX1 <: t_Slice u8) w)
    (ensures rfc (Spec.envelope (mk_usize 0) b))
  = lemma_build_server_name_prefixes ();
    assert (Seq.slice b 2 (Seq.length b) == w);
    assert (Seq.index b 0 == mk_u8 0 /\ Seq.index b 1 == mk_u8 0);
    assert (Spec.uint16 b == mk_usize 0);
    assert (Spec.exact_vector16 w);
    rfc_intro (Spec.envelope (mk_usize 0) b)
"#
    )
)]
fn build_server_name(name: &Bytes) -> Result<Bytes, TLSError> {
    const PREFIX1: &[U8; 2] = &[U8(0), U8(0)];
    const PREFIX2: &[U8; 1] = &[U8(0)];
    let host_name = encode_length_u16(name.clone())?;
    let server_name_list = encode_length_u16(host_name.prefix(PREFIX2))?;
    let extension_data = encode_length_u16(server_name_list)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_server_name_envelope (raw name) (raw host_name) (raw server_name_list)
           (raw extension_data)
           (raw (Bertie_tls.Tls13utils.impl_11__prefix extension_data
                   (build_server_name__v_PREFIX1 <: t_Slice u8)));
         if Seq.length (raw name) > 0 then
           lemma_server_name_encoding (raw name) (raw host_name) (raw server_name_list)
             (raw extension_data)
             (raw (Bertie_tls.Tls13utils.impl_11__prefix extension_data
                     (build_server_name__v_PREFIX1 <: t_Slice u8)))"
    );
    Ok(extension_data.prefix(PREFIX1))
}

/// Check the server name for the sni extension.
///
/// Returns the value for the server name indicator when successful, and a `[TLSError`]
/// otherwise.
#[hax_lib::ensures(|result| match result {
    Result::Ok(sni) => fstar!("Spec.server_name_valid extension /\\ raw sni == Spec.host_name extension"),
    _ => true.to_prop() })]
fn check_server_name(extension: &[U8]) -> Result<Bytes, TLSError> {
    check_length_encoding_u16_slice(extension)?;
    if extension.len() > 5 {
        check_eq1(U8(0), extension[2])?;
        check_length_encoding_u16_slice(&extension[3..extension.len()])?;
        Ok(Bytes::from_raw(&extension[5..extension.len()]))
    } else {
        tlserr(parse_failed())
    }
}

/// Build the supported versions bytes for the client hello.
#[hax_lib::ensures(|result| match result {
                                Result::Ok(b) => (b.len() <= 260).to_prop().and(fstar!(
    "rfc (Spec.single_extension true (mk_usize 43) (raw b) /\\ Spec.offers_tls13 true (raw b))")),
                                _ => true.to_prop() })]
#[cfg_attr(hax, hax_lib::fstar::before(r#"
/// `b` is the two-byte type `kind` followed by `w`, which is `data` with its
/// uint16 length: one Extension (RFC 8446:1914–1919).
let lemma_single_extension (client: bool) (kind: usize) (data w b: t_Slice u8)
  : Lemma (requires is_enc16 w data /\ Seq.length b == Seq.length w + 2 /\
                    256 * v (Seq.index b 0) + v (Seq.index b 1) == v kind /\
                    Seq.slice b 2 (Seq.length b) == w /\
                    Spec.extension_body client kind data)
          (ensures Spec.single_extension client kind b /\ Seq.slice b 4 (Seq.length b) == data)
  = assert (Seq.slice b 4 (Seq.length b) == Seq.slice w 2 (Seq.length w))

/// Two bytes `p` in front of `w`.
let lemma_two_byte_prefix (p w: t_Slice u8)
  : Lemma (requires Seq.length p == 2)
          (ensures (let b = Seq.append p w in
                    Seq.length b == Seq.length w + 2 /\
                    Seq.index b 0 == Seq.index p 0 /\ Seq.index b 1 == Seq.index p 1 /\
                    Seq.slice b 2 (Seq.length b) == w))
  = ()

let lemma_versions_bytes ()
  : Lemma (Seq.index (supported_versions__v_VERSIONS <: t_Slice u8) 0 == mk_u8 3 /\
           Seq.index (supported_versions__v_VERSIONS <: t_Slice u8) 1 == mk_u8 4)
  = assert_norm (Seq.index (supported_versions__v_VERSIONS <: t_Slice u8) 0 == mk_u8 3);
    assert_norm (Seq.index (supported_versions__v_VERSIONS <: t_Slice u8) 1 == mk_u8 4)

#push-options "--fuel 2"
/// The ClientHello supported_versions extension offering only TLS 1.3.
let lemma_supported_versions (x w p b: t_Slice u8)
  : Lemma (requires
             x == Seq.append (Seq.create 1 (mk_u8 (Seq.length (supported_versions__v_VERSIONS <: t_Slice u8) % 256)))
                    (supported_versions__v_VERSIONS <: t_Slice u8) /\
             is_enc16 w x /\
             Seq.length p == 2 /\ Seq.index p 0 == mk_u8 0 /\ Seq.index p 1 == mk_u8 43 /\
             b == Seq.append p w)
          (ensures rfc (Spec.single_extension true (mk_usize 43) b /\ Spec.offers_tls13 true b))
  = lemma_versions_bytes ();
    lemma_two_byte_prefix p w;
    assert (Seq.length x == 3);
    assert (Seq.index x 0 == mk_u8 2 /\ Seq.index x 1 == mk_u8 3 /\ Seq.index x 2 == mk_u8 4);
    assert (Spec.exact_vector8 x);
    assert (Seq.slice x 1 (Seq.length x) == (supported_versions__v_VERSIONS <: t_Slice u8));
    assert (Spec.non_empty_pairs (Seq.slice x 1 (Seq.length x)));
    assert (Spec.extension_body true (mk_usize 43) x);
    lemma_single_extension true (mk_usize 43) x w b;
    assert (Spec.contains_tls13 (Seq.slice x 1 (Seq.length x)));
    assert (Spec.uint16 (Seq.slice b 2 (Seq.length b)) == mk_usize 3);
    assert (Seq.slice b 4 (4 + 3) == x);
    assert (Spec.offers_tls13 true b);
    rfc_intro (Spec.single_extension true (mk_usize 43) b /\ Spec.offers_tls13 true b)
#pop-options
"#))]
fn supported_versions() -> Result<Bytes, TLSError> {
    const VERSIONS: &[U8; 2] = &[U8(3), U8(4)];
    let versions = encode_length_u8(VERSIONS)?;
    let extension_data = encode_length_u16(versions)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_supported_versions (raw versions) (raw extension_data)
           (raw (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 43)))
           (raw (Bertie_tls.Tls13utils.impl_17__concat (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 43))
                   extension_data))"
    );
    Ok(bytes2(0, 0x2b).concat(extension_data))
}

/// Check the TLS version in the provided `client_hello`.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// `check_mem` found 0x0304 in the versions list `vs`.
let lemma_versions_member (b1 vs: t_Slice u8)
  : Lemma (requires Seq.length b1 == 2 /\ v (Seq.index b1 0) == 3 /\ v (Seq.index b1 1) == 4 /\
                    (exists (j: nat). (j + 1) * Seq.length b1 <= Seq.length vs /\
                       Seq.slice vs (j * Seq.length b1) ((j + 1) * Seq.length b1) == b1))
          (ensures Spec.contains_tls13 vs)
  = eliminate exists (j: nat). (j + 1) * Seq.length b1 <= Seq.length vs /\
                       Seq.slice vs (j * Seq.length b1) ((j + 1) * Seq.length b1) == b1
    returns Spec.contains_tls13 vs
    with _. (assert (Seq.index vs (2 * j) == Seq.index b1 0);
             assert (Seq.index vs (2 * j + 1) == Seq.index b1 1);
             Spec.lemma_contains_tls13_at vs j)
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.exact_vector8 client_hello /\\
                             Spec.non_empty_pairs (Seq.slice client_hello 1 (Seq.length client_hello)) /\\
                             Spec.contains_tls13 (Seq.slice client_hello 1 (Seq.length client_hello))"),
    _ => true.to_prop() })]
fn check_supported_versions(client_hello: &[U8]) -> Result<(), TLSError> {
    check_length_encoding_u8_slice(client_hello)?;
    let tls13 = [U8(3), U8(4)];
    let found = check_mem(&tls13, &client_hello[1..client_hello.len()]);
    #[cfg(hax)]
    hax_lib::fstar!(
        "match found with
         | Core_models.Result.Result_Ok _ ->
           lemma_versions_member (tls13 <: t_Slice u8) (Seq.slice client_hello 1 (Seq.length client_hello))
         | _ -> ()"
    );
    found
}

#[cfg_attr(hax, hax_lib::fstar::before(r#"
let lemma_supported_version_prefix ()
  : Lemma (Seq.index (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) 0 == mk_u8 0 /\
           Seq.index (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) 1 == mk_u8 43)
  = assert_norm (Seq.index (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) 0 == mk_u8 0);
    assert_norm (Seq.index (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) 1 == mk_u8 43)

#push-options "--fuel 2"
/// The ServerHello supported_versions extension selecting TLS 1.3.
let lemma_server_supported_version (d w b: t_Slice u8)
  : Lemma (requires
             Seq.length d == 2 /\ Seq.index d 0 == mk_u8 3 /\ Seq.index d 1 == mk_u8 4 /\
             is_enc16 w d /\
             b == Seq.append (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) w)
          (ensures rfc (Spec.single_extension false (mk_usize 43) b /\ Spec.offers_tls13 false b))
  = lemma_supported_version_prefix ();
    lemma_two_byte_prefix (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8) w;
    assert (Spec.extension_body false (mk_usize 43) d);
    lemma_single_extension false (mk_usize 43) d w b;
    assert (Spec.contains_tls13 d);
    assert (Seq.slice b 4 (4 + 2) == d);
    assert (Spec.offers_tls13 false b);
    rfc_intro (Spec.single_extension false (mk_usize 43) b /\ Spec.offers_tls13 false b)
#pop-options
"#))]
#[hax_lib::ensures(|result| match result {
    Result::Ok(b) => (b.len() == 6).to_prop().and(fstar!("rfc (Spec.single_extension false (mk_usize 43) (raw b) /\\ Spec.offers_tls13 false (raw b))")),
    _ => true.to_prop() })]
fn server_supported_version(_algorithms: &Algorithms) -> Result<Bytes, TLSError> {
    const SUPPORTED_VERSION_PREFIX: &[U8; 2] = &[U8(0), U8(0x2b)];
    let extension_data = encode_length_u16(bytes2(3, 4))?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_server_supported_version (raw (Bertie_tls.Tls13utils.bytes2 (mk_u8 3) (mk_u8 4)))
           (raw extension_data)
           (raw (Bertie_tls.Tls13utils.impl_11__prefix extension_data
                   (server_supported_version__v_SUPPORTED_VERSION_PREFIX <: t_Slice u8)))"
    );
    Ok(extension_data.prefix(SUPPORTED_VERSION_PREFIX))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Seq.length b == 2 /\\ v (Seq.index b 0) == 3 /\\ v (Seq.index b 1) == 4"),
    _ => true.to_prop() })]
fn check_server_supported_version(_algs: &Algorithms, b: &[U8]) -> Result<(), TLSError> {
    check_eq_slice(&[U8(3), U8(4)], b)
}

#[cfg_attr(hax, hax_lib::fstar::before(r#"
/// supported_groups or signature_algorithms with the one two-byte value `g`.
let lemma_pair_list_extension (kind: usize) (g w1 w p b: t_Slice u8)
  : Lemma (requires
             (kind == mk_usize 10 \/ kind == mk_usize 13) /\
             Seq.length g == 2 /\ is_enc16 w1 g /\ is_enc16 w w1 /\
             Seq.length p == 2 /\ 256 * v (Seq.index p 0) + v (Seq.index p 1) == v kind /\
             b == Seq.append p w)
          (ensures rfc (Spec.single_extension true kind b))
  = lemma_two_byte_prefix p w;
    assert (Spec.exact_vector16 w1);
    assert (Spec.non_empty_pairs (Seq.slice w1 2 (Seq.length w1)));
    assert (Spec.extension_body true kind w1);
    lemma_single_extension true kind w1 w b;
    rfc_intro (Spec.single_extension true kind b)

let lemma_groups_prefix ()
  : Lemma (Seq.index (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8) 0 == mk_u8 0 /\
           Seq.index (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8) 1 == mk_u8 10)
  = assert_norm (Seq.index (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8) 0 == mk_u8 0);
    assert_norm (Seq.index (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8) 1 == mk_u8 10)
"#))]
#[hax_lib::ensures(|result| match result {
    Result::Ok(b) => (b.len() == 8).to_prop().and(fstar!("rfc (Spec.single_extension true (mk_usize 10) (raw b))")),
    _ => true.to_prop() })]
fn supported_groups(algs: &Algorithms) -> Result<Bytes, TLSError> {
    const SUPPORTED_GROUPS_PREFIX: &[U8; 2] = &[U8(0), U8(0x0a)];
    let group = algs.supported_group()?;
    let named_group_list = encode_length_u16(group)?;
    let extension_data = encode_length_u16(named_group_list)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_groups_prefix ();
         lemma_pair_list_extension (mk_usize 10) (raw group) (raw named_group_list) (raw extension_data)
           (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8)
           (raw (Bertie_tls.Tls13utils.impl_11__prefix extension_data
                   (supported_groups__v_SUPPORTED_GROUPS_PREFIX <: t_Slice u8)))"
    );
    Ok(extension_data.prefix(SUPPORTED_GROUPS_PREFIX))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.exact_vector16 ch /\\ Spec.non_empty_pairs (Seq.slice ch 2 (Seq.length ch))"),
    _ => true.to_prop() })]
fn check_supported_groups(algs: &Algorithms, ch: &[U8]) -> Result<(), TLSError> {
    check_length_encoding_u16_slice(ch)?;
    check_mem(algs.supported_group()?.as_raw(), &ch[2..ch.len()])
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(b) => (b.len() == 8).to_prop().and(fstar!("rfc (Spec.single_extension true (mk_usize 13) (raw b))")),
    _ => true.to_prop() })]
fn signature_algorithms(algs: &Algorithms) -> Result<Bytes, TLSError> {
    let scheme = algs.signature_algorithm()?;
    let schemes = encode_length_u16(scheme)?;
    let extension_data = encode_length_u16(schemes)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_pair_list_extension (mk_usize 13) (raw scheme) (raw schemes) (raw extension_data)
           (raw (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 13)))
           (raw (Bertie_tls.Tls13utils.impl_17__concat (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 13))
                   extension_data))"
    );
    Ok(bytes2(0, 0x0d).concat(extension_data))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.exact_vector16 ch /\\ Spec.non_empty_pairs (Seq.slice ch 2 (Seq.length ch))"),
    _ => true.to_prop() })]
fn check_signature_algorithms(algs: &Algorithms, ch: &[U8]) -> Result<(), TLSError> {
    check_length_encoding_u16_slice(ch)?;
    check_mem(algs.signature_algorithm()?.as_raw(), &ch[2..ch.len()])
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.exact_vector8 client_hello /\\ Seq.length client_hello > 1"),
    _ => true.to_prop() })]
fn check_psk_key_exchange_modes(client_hello: &[U8]) -> Result<(), TLSError> {
    check_length_encoding_u8_slice(client_hello)?;
    check_eq_with_slice(&[U8(1)], client_hello, 1, 2)
}

#[cfg_attr(hax, hax_lib::fstar::before(r#"
let lemma_key_share_prefix ()
  : Lemma (Seq.index (key_shares__v_PREFIX <: t_Slice u8) 0 == mk_u8 0 /\
           Seq.index (key_shares__v_PREFIX <: t_Slice u8) 1 == mk_u8 51)
  = assert_norm (Seq.index (key_shares__v_PREFIX <: t_Slice u8) 0 == mk_u8 0);
    assert_norm (Seq.index (key_shares__v_PREFIX <: t_Slice u8) 1 == mk_u8 51)

/// One KeyShareEntry: group `g` and key_exchange `gx` (RFC 8446:2672–2675).
let lemma_key_share_entry (g gx e ks: t_Slice u8)
  : Lemma (requires Seq.length g == 2 /\ Seq.length gx > 0 /\ is_enc16 e gx /\ ks == Seq.append g e)
          (ensures Seq.length ks == Seq.length gx + 4 /\
                   Spec.uint16 ks == Spec.uint16 g /\
                   Spec.uint16 (Seq.slice ks 2 (Seq.length ks)) == sz (Seq.length gx) /\
                   Seq.slice ks 4 (Seq.length ks) == gx /\
                   Spec.exact_vector16 (Seq.slice ks 2 (Seq.length ks)))
  = lemma_two_byte_prefix g e;
    assert (Seq.slice ks 4 (Seq.length ks) == Seq.slice e 2 (Seq.length e))

#push-options "--fuel 2 --z3rlimit 30"
/// The ClientHello key_share extension with the single entry (g, gx).
let lemma_key_shares (g gx e ks w1 w b: t_Slice u8)
  : Lemma (requires Seq.length g == 2 /\ Seq.length gx > 0 /\ is_enc16 e gx /\ ks == Seq.append g e /\
                    is_enc16 w1 ks /\ is_enc16 w w1 /\
                    b == Seq.append (key_shares__v_PREFIX <: t_Slice u8) w)
          (ensures rfc (Spec.single_extension true (mk_usize 51) b /\
                        Spec.client_share (Seq.slice b 6 (Seq.length b)) (Spec.uint16 g) ==
                          Core_models.Option.Option_Some gx))
  = lemma_key_share_prefix ();
    lemma_key_share_entry g gx e ks;
    lemma_two_byte_prefix (key_shares__v_PREFIX <: t_Slice u8) w;
    assert (Seq.slice ks (4 + Seq.length gx) (Seq.length ks) == Seq.empty);
    assert (Spec.client_shares_valid (Seq.slice ks (4 + Seq.length gx) (Seq.length ks)));
    assert (Spec.client_shares_valid ks);
    assert (Seq.slice ks 4 (4 + Seq.length gx) == gx);
    assert (Spec.client_share ks (Spec.uint16 g) == Core_models.Option.Option_Some gx);
    assert (Spec.extension_body true (mk_usize 51) w1);
    lemma_single_extension true (mk_usize 51) w1 w b;
    assert (Seq.slice b 6 (Seq.length b) == ks);
    rfc_intro (Spec.single_extension true (mk_usize 51) b /\
               Spec.client_share (Seq.slice b 6 (Seq.length b)) (Spec.uint16 g) ==
                 Core_models.Option.Option_Some gx)
#pop-options
"#))]
#[hax_lib::ensures(|result| match result {
    Result::Ok(b) => (gx.len() < 65536 && b.len() == gx.len() + 10).to_prop().and(fstar!("Seq.length (raw gx) > 0 ==>
       rfc (Spec.single_extension true (mk_usize 51) (raw b) /\\
            Spec.client_share (Seq.slice (raw b) 6 (Seq.length (raw b))) (group_id algs) ==
              Core_models.Option.Option_Some (raw gx))")),
    _ => true.to_prop() })]
// P3a M3: measured at the default limit (15) in the full module; given 30.
#[hax_lib::fstar::options("--z3rlimit 30")]
fn key_shares(algs: &Algorithms, gx: KemPk) -> Result<Bytes, TLSError> {
    let group = algs.supported_group()?;
    let key_exchange = encode_length_u16(gx)?;
    let ks = group.concat(key_exchange);
    const PREFIX: &[U8; 2] = &[U8(0), U8(0x33)];
    let client_shares = encode_length_u16(ks)?;
    let extension_data = encode_length_u16(client_shares)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "if Seq.length (raw gx) > 0 then
           lemma_key_shares (raw group) (raw gx) (raw key_exchange) (raw ks) (raw client_shares)
             (raw extension_data)
             (raw (Bertie_tls.Tls13utils.impl_11__prefix extension_data (key_shares__v_PREFIX <: t_Slice u8)))"
    );
    Ok(extension_data.prefix(PREFIX))
}

#[cfg_attr(hax, hax_lib::fstar::before(r#"
/// Two-byte ids are equal exactly when their uint16 values are.
let lemma_uint16_pair (a b: t_Slice u8)
  : Lemma (requires Seq.length a == 2 /\ Seq.length b >= 2)
          (ensures Spec.uint16 a == Spec.uint16 b <==> a == Seq.slice b 0 2)
          [SMTPat (Spec.uint16 a); SMTPat (Spec.uint16 b)]
  = if Spec.uint16 a = Spec.uint16 b
    then Seq.lemma_eq_intro a (Seq.slice b 0 2)

#push-options "--fuel 1"
/// One step of `Spec.client_share` and `Spec.client_shares_valid` on a
/// client_shares list whose first entry has a key_exchange of `n` bytes.
let lemma_client_shares_step (ch: t_Slice u8) (n: usize)
  : Lemma (requires Seq.length ch >= 4 /\ v n + 4 <= Seq.length ch /\
                    v n == v (Spec.uint16 (Seq.slice ch 2 (Seq.length ch))))
          (ensures
            (let rest = Seq.slice ch (4 + v n) (Seq.length ch) in
             (forall (k: usize). Spec.client_share ch k ==
                (if Spec.uint16 ch = k then Core_models.Option.Option_Some (Seq.slice ch 4 (4 + v n))
                 else Spec.client_share rest k)) /\
             (v n > 0 ==> (Spec.client_shares_valid ch <==> Spec.client_shares_valid rest))))
  = ()
#pop-options
"#))]
#[hax_lib::decreases(ch.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(gx) => fstar!("Spec.client_shares_valid ch /\\ Seq.length (raw g) == 2 /\\
       Spec.client_share ch (Spec.uint16 (raw g)) == Core_models.Option.Option_Some (raw gx)"),
    _ => true.to_prop() })]
#[hax_lib::fstar::options("--fuel 1")]
fn find_key_share(g: &Bytes, ch: &[U8]) -> Result<Bytes, TLSError> {
    if ch.len() < 4 {
        tlserr(parse_failed())
    } else {
        let len = length_u16_encoded_slice(&ch[2..ch.len()])?;
        check(len > 0)?;
        #[cfg(hax)]
        hax_lib::fstar!("lemma_client_shares_step ch len");
        if eq_slice(g.as_raw(), &ch[0..2]) {
            check_key_share_entries(&ch[4 + len..ch.len()])?;
            Ok(Bytes::from_raw(&ch[4..4 + len]))
        } else {
            find_key_share(g, &ch[4 + len..ch.len()])
        }
    }
}

/// Check that `ch` is a list of key share entries with non-empty keys.
#[hax_lib::decreases(ch.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.client_shares_valid ch"),
    _ => true.to_prop() })]
// P3a M3: headroom after full-module measurement (peak above 40% of the limit).
#[hax_lib::fstar::options("--fuel 1 --z3rlimit 30")]
fn check_key_share_entries(ch: &[U8]) -> Result<(), TLSError> {
    if ch.is_empty() {
        Ok(())
    } else if ch.len() < 4 {
        tlserr(parse_failed())
    } else {
        let len = length_u16_encoded_slice(&ch[2..ch.len()])?;
        check(len > 0)?;
        check_key_share_entries(&ch[4 + len..ch.len()])
    }
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(gx) => fstar!("Spec.exact_vector16 ch /\\
       Spec.client_shares_valid (Seq.slice ch 2 (Seq.length ch)) /\\
       Spec.client_share (Seq.slice ch 2 (Seq.length ch)) (group_id algs) ==
         Core_models.Option.Option_Some (raw gx)"),
    _ => true.to_prop() })]
fn check_key_shares(algs: &Algorithms, ch: &[U8]) -> Result<Bytes, TLSError> {
    check_length_encoding_u16_slice(ch)?;
    find_key_share(&algs.supported_group()?, &ch[2..ch.len()])
}

#[cfg_attr(hax, hax_lib::fstar::before(r#"
/// The ServerHello key_share extension with the entry (g, gx).
let lemma_server_key_shares (g gx e ks w p b: t_Slice u8)
  : Lemma (requires Seq.length g == 2 /\ Seq.length gx > 0 /\ is_enc16 e gx /\ ks == Seq.append g e /\
                    is_enc16 w ks /\
                    Seq.length p == 2 /\ Seq.index p 0 == mk_u8 0 /\ Seq.index p 1 == mk_u8 51 /\
                    b == Seq.append p w)
          (ensures rfc (Spec.single_extension false (mk_usize 51) b /\
                        Seq.slice b 8 (Seq.length b) == gx))
  = lemma_key_share_entry g gx e ks;
    lemma_two_byte_prefix p w;
    assert (Spec.server_share_valid ks);
    assert (Spec.extension_body false (mk_usize 51) ks);
    lemma_single_extension false (mk_usize 51) ks w b;
    assert (Seq.slice b 8 (Seq.length b) == Seq.slice ks 4 (Seq.length ks));
    rfc_intro (Spec.single_extension false (mk_usize 51) b /\ Seq.slice b 8 (Seq.length b) == gx)
"#))]
#[hax_lib::ensures(|result| match result {
    Result::Ok(b) => (gx.len() < 65536 && b.len() == gx.len() + 8).to_prop().and(fstar!("Seq.length (raw gx) > 0 ==>
       rfc (Spec.single_extension false (mk_usize 51) (raw b) /\\
            Seq.slice (raw b) 8 (Seq.length (raw b)) == raw gx)")),
    _ => true.to_prop() })]
fn server_key_shares(algs: &Algorithms, gx: KemPk) -> Result<Bytes, TLSError> {
    let group = algs.supported_group()?;
    let key_exchange = encode_length_u16(gx)?;
    let ks = group.concat(key_exchange);
    let extension_data = encode_length_u16(ks)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "if Seq.length (raw gx) > 0 then
           lemma_server_key_shares (raw group) (raw gx) (raw key_exchange) (raw ks) (raw extension_data)
             (raw (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 51)))
             (raw (Bertie_tls.Tls13utils.impl_17__concat (Bertie_tls.Tls13utils.bytes2 (mk_u8 0) (mk_u8 51))
                     extension_data))"
    );
    Ok(bytes2(0, 0x33).concat(extension_data))
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(gx) => fstar!("Spec.server_share_valid b /\\ raw gx == Seq.slice b 4 (Seq.length b)"),
    _ => true.to_prop() })]
fn check_server_key_share(algs: &Algorithms, b: &[U8]) -> Result<Bytes, TLSError> {
    if b.len() > 4 {
        check_eq_with_slice(algs.supported_group()?.as_raw(), b, 0, 2)?;
        check_length_encoding_u16_slice(&b[2..b.len()])?;
        // XXX Performance: These conversions aren't necessary. A slice would suffice.
        Ok(Bytes::from_raw(&b[4..b.len()]))
    } else {
        tlserr(parse_failed())
    }
}

// Return ticket (tkt) and binder
fn check_psk_shared_key(algs: &Algorithms, ch: &[U8]) -> Result<(Bytes, Bytes), TLSError> {
    let len_id = length_u16_encoded(ch)?;
    let len_tkt = length_u16_encoded(&ch[2..2 + len_id])?;
    if len_id == len_tkt + 6 {
        check_length_encoding_u16_slice(&ch[2 + len_id..ch.len()])?;
        check_length_encoding_u8_slice(&ch[4 + len_id..ch.len()])?;
        if ch.len() - 5 - len_id != algs.hash().hash_len() {
            tlserr(parse_failed())
        } else {
            // let len_other_u16 = length_u16_encoded(&ch[2 + len_id..ch.len()])?;
            // let len_other_u8 = length_u8_encoded(&ch[4 + len_id..4+len_id+len_other_u16])?;
            Ok((Bytes::from(&ch[4..4 + len_tkt]), Bytes::from([0; 0])))
        }
    } else {
        tlserr(parse_failed())
    }
}

fn server_pre_shared_key(_algs: &Algorithms) -> Result<Bytes, TLSError> {
    Ok(bytes2(0, 41).concat(encode_length_u16(bytes2(0, 0))?))
}

fn check_server_psk_shared_key(_algs: &Algorithms, b: &[U8]) -> Result<(), TLSError> {
    check_eq_slice(&[U8(0), U8(0)], b)
}

/// TLS Extensions
pub struct Extensions {
    sni: Option<Bytes>,
    key_share: Option<Bytes>,
    ticket: Option<Bytes>,
    binder: Option<Bytes>,
}

#[hax_lib::attributes]
impl Extensions {
    /// Merge the two extensions.
    /// This will fail if both have set the same extension.
    #[hax_lib::ensures(|result| match result {
        Result::Ok(r) => fstar!("merged self.f_sni e2.f_sni r.f_sni /\\
           merged self.f_key_share e2.f_key_share r.f_key_share /\\
           merged self.f_ticket e2.f_ticket r.f_ticket /\\
           merged self.f_binder e2.f_binder r.f_binder"),
        _ => true.to_prop() })]
    fn merge(self, e2: Self) -> Result<Self, TLSError> {
        Ok(Extensions {
            sni: merge_opts(self.sni, e2.sni)?,
            key_share: merge_opts(self.key_share, e2.key_share)?,
            ticket: merge_opts(self.ticket, e2.ticket)?,
            binder: merge_opts(self.binder, e2.binder)?,
        })
    }
}

/// Merge two options as xor and return `Some(value)`, `None`, or an error if
/// both are `Some`.
#[hax_lib::ensures(|result| match result {
    Result::Ok(r) => fstar!("merged o1 o2 r"),
    _ => true.to_prop() })]
fn merge_opts<T>(o1: Option<T>, o2: Option<T>) -> Result<Option<T>, TLSError> {
    match (o1, o2) {
        (None, Some(o)) => Ok(Some(o)),
        (Some(o), None) => Ok(Some(o)),
        (None, None) => Ok(None),
        _ => tlserr(parse_failed()),
    }
}

/// Check an extension for validity.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
/// `o` is the field bertie returns for `f`, the body of the spec's first
/// extension of some type; `rel` relates a returned value to that body.
let field_rel (#a: Type) (o: Core_models.Option.t_Option a)
    (f: Core_models.Option.t_Option (t_Slice u8)) (rel: a -> t_Slice u8 -> prop) : prop =
  match o, f with
  | Core_models.Option.Option_Some x, Core_models.Option.Option_Some d -> rel x d
  | Core_models.Option.Option_None, Core_models.Option.Option_None -> True
  | _ -> False

/// The fields bertie returns for one ClientHello extension of type `kind`
/// with body `data`, as the spec reads them.
let client_ext_fields (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (kind: usize) (data: t_Slice u8) (exts: t_Extensions) : prop =
  (match exts.f_sni with
   | Core_models.Option.Option_Some s -> kind == ext_server_name /\ sni_rel s data
   | _ -> kind <> ext_server_name) /\
  (match exts.f_key_share with
   | Core_models.Option.Option_Some k -> kind == ext_key_share /\ key_share_rel algs k data
   | _ -> kind <> ext_key_share) /\
  (kind <> ext_pre_shared_key ==>
     Core_models.Option.Option_None? exts.f_ticket /\ Core_models.Option.Option_None? exts.f_binder) /\
  (kind == ext_pre_shared_key ==> Core_models.Option.Option_Some? exts.f_ticket) /\
  (kind == ext_supported_versions ==> Spec.contains_tls13 (Spec.versions true data))

/// The fields bertie returns for a ClientHello extension list, as the spec
/// reads them: the first (and, by `merge`, only) extension of each type.
let client_list_fields (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (list: t_Slice u8) (exts: t_Extensions) : prop =
  field_rel exts.f_sni (Spec.find list ext_server_name) sni_rel /\
  field_rel exts.f_key_share (Spec.find list ext_key_share) (key_share_rel algs) /\
  (Core_models.Option.Option_None? (Spec.find list ext_pre_shared_key) ==>
     Core_models.Option.Option_None? exts.f_ticket /\ Core_models.Option.Option_None? exts.f_binder) /\
  (Core_models.Option.Option_Some? (Spec.find list ext_pre_shared_key) ==>
     Core_models.Option.Option_Some? exts.f_ticket) /\
  (match Spec.find list ext_supported_versions with
   | Core_models.Option.Option_Some d -> Spec.contains_tls13 (Spec.versions true d)
   | _ -> True)

"#
    )
)]
#[hax_lib::ensures(|result| match result {
                                Result::Ok((len,exts)) => (bytes.len() >= len).to_prop().and(fstar!(
    "v len >= 4 /\\ v len == 4 + 256 * v (Seq.index bytes 2) + v (Seq.index bytes 3) /\\
     Spec.extension_body true (Spec.uint16 bytes) (Seq.slice bytes 4 (v len)) /\\
     client_ext_fields algs (Spec.uint16 bytes) (Seq.slice bytes 4 (v len)) exts")),
                                _ => true.to_prop()})]
// P3a M3: headroom after full-module measurement (peak above 40% of the limit).
#[hax_lib::fstar::options("--z3rlimit 30")]
fn check_extension(algs: &Algorithms, bytes: &[U8]) -> Result<(usize, Extensions), TLSError> {
    if bytes.len() < 4 {
        Err(parse_failed())
    } else {
        let l0 = u8_value(bytes[0]);
        let l1 = u8_value(bytes[1]);
        let len = length_u16_encoded_slice(&bytes[2..bytes.len()])?;
        #[cfg(hax)]
        hax_lib::fstar!(
            "assert (v len + 4 <= Seq.length bytes);
             assert (v (Spec.uint16 bytes) == 256 * v l0 + v l1);
             assert (v (cast (l0 <: usize) <: u8) == v l0 /\\ v (cast (l1 <: usize) <: u8) == v l1)"
        );
        let out = Extensions {
            sni: None,
            key_share: None,
            ticket: None,
            binder: None,
        };

        match (l0 as u8, l1 as u8) {
            (0, 0) => Ok((
                4 + len,
                Extensions {
                    sni: Some(check_server_name(&bytes[4..4 + len])?),
                    key_share: None,
                    ticket: None,
                    binder: None,
                },
            )),
            (0, 0x2d) => {
                check_psk_key_exchange_modes(&bytes[4..4 + len])?;
                Ok((4 + len, out))
            }
            (0, 0x2b) => {
                check_supported_versions(&bytes[4..4 + len])?;
                Ok((4 + len, out))
            }
            (0, 0x0a) => {
                check_supported_groups(algs, &bytes[4..4 + len])?;
                Ok((4 + len, out))
            }
            (0, 0x0d) => {
                check_signature_algorithms(algs, &bytes[4..4 + len])?;
                Ok((4 + len, out))
            }
            (0, 0x33) => match check_key_shares(algs, &bytes[4..4 + len]) {
                Ok(gx) => Ok((
                    4 + len,
                    Extensions {
                        sni: None,
                        key_share: Some(gx),
                        ticket: None,
                        binder: None,
                    },
                )),
                Err(_) => tlserr(MISSING_KEY_SHARE),
            },
            (0, 0x29) => {
                // 41
                let (tkt, binder) = check_psk_shared_key(algs, &bytes[4..4 + len])?;
                Ok((
                    4 + len,
                    Extensions {
                        sni: None,
                        key_share: None,
                        ticket: Some(tkt),
                        binder: Some(binder),
                    },
                ))
            }
            _ => {
                #[cfg(hax)]
                hax_lib::fstar!(
                    "let kind = Spec.uint16 bytes in
                     assert (kind <> mk_usize 0 /\\ kind <> mk_usize 10 /\\ kind <> mk_usize 13 /\\
                             kind <> mk_usize 43 /\\ kind <> mk_usize 45 /\\ kind <> mk_usize 51 /\\
                             kind <> mk_usize 41);
                     assert (Spec.extension_body true kind (Seq.slice bytes 4 (4 + v len)))"
                );
                Ok((4 + len, out))
            }
        }
    }
}

#[hax_lib::ensures(|result| match result {
                                    Result::Ok((len,out)) => (len >= 4 && len <= b.len()).to_prop().and(fstar!(
    "v len == 4 + 256 * v (Seq.index b 2) + v (Seq.index b 3) /\\
     (let kind = Spec.uint16 b in
      let data = Seq.slice b 4 (v len) in
      Spec.extension_body false kind data /\\
      ~(Spec.recognized_but_not_for_server_hello kind) /\\
      (kind == ext_supported_versions ==>
         Seq.length data == 2 /\\ v (Seq.index data 0) == 3 /\\ v (Seq.index data 1) == 4) /\\
      (match out with
       | Core_models.Option.Option_Some k ->
         kind == mk_usize 51 /\\ Seq.length data >= 4 /\\ raw k == Seq.slice data 4 (Seq.length data)
       | _ -> kind <> mk_usize 51))")),
                                    _ => true.to_prop()})]
// P3a M3: headroom after full-module measurement (peak above 40% of the limit).
#[hax_lib::fstar::options("--z3rlimit 30")]
fn check_server_extension(algs: &Algorithms, b: &[U8]) -> Result<(usize, Option<Bytes>), TLSError> {
    if b.len() < 4 {
        Err(parse_failed())
    } else {
        let l0 = u8_value(b[0]);
        let l1 = u8_value(b[1]);
        let len = length_u16_encoded(&b[2..b.len()])?;
        let mut out = None;
        match (l0 as u8, l1 as u8) {
            (0, 0x2b) => check_server_supported_version(algs, &b[4..4 + len])?,
            (0, 0x33) => {
                let gx = check_server_key_share(algs, &b[4..4 + len])?;
                out = Some(gx)
            }
            (0, 41) => check_server_psk_shared_key(algs, &b[4..4 + len])?,
            // RFC 8446 §4.2: server_name, supported_groups, signature_algorithms
            // and psk_key_exchange_modes never appear in a ServerHello.
            (0, 0) | (0, 0x0a) | (0, 0x0d) | (0, 0x2d) => illegal_server_extension()?,
            _ => (),
        }
        Ok((4 + len, out))
    }
}

/// Check that the extension list `b` contains an extension of type `kind`.
#[hax_lib::decreases(b.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("forall (client: bool). Spec.extensions_valid client b ==>
                               Spec.has b (cast (kind <: u8) <: usize)"),
    _ => true.to_prop() })]
#[hax_lib::fstar::options("--fuel 1")]
fn check_extension_present(b: &[U8], kind: u8) -> Result<(), TLSError> {
    if b.len() < 4 {
        tlserr(parse_failed())
    } else if eq_slice(&[U8(0), U8(kind)], &b[0..2]) {
        Ok(())
    } else {
        let len = length_u16_encoded_slice(&b[2..b.len()])?;
        #[cfg(hax)]
        hax_lib::fstar!(
            "let rest = Seq.slice b (4 + v len) (Seq.length b) in
             assert (v len == v (Spec.uint16 (Seq.slice b 2 (Seq.length b))));
             assert (forall (c: bool). Spec.extensions_valid c b ==> Spec.extensions_valid c rest);
             assert (Spec.has rest (cast (kind <: u8) <: usize) ==> Spec.has b (cast (kind <: u8) <: usize))"
        );
        check_extension_present(&b[4 + len..b.len()], kind)
    }
}

#[hax_lib::ensures(|result| result.is_err())]
fn illegal_server_extension() -> Result<(), TLSError> {
    Err(UNSUPPORTED)
}

#[inline(always)]
#[cfg_attr(hax, hax_lib::fstar::before(r#"
#push-options "--fuel 1"
/// One step of the spec's extension-list functions, for an extension of
/// `len` bytes (header included) with a valid body at the start of `b`.
let lemma_extensions_step (client: bool) (b: t_Slice u8) (len: usize)
  : Lemma (requires Seq.length b >= 4 /\ v len <= Seq.length b /\
                    v len == 4 + v (Spec.uint16 (Seq.slice b 2 (Seq.length b))) /\
                    Spec.extension_body client (Spec.uint16 b) (Seq.slice b 4 (v len)))
          (ensures
            (let rest = Seq.slice b (v len) (Seq.length b) in
             (Spec.extensions_valid client b <==> Spec.extensions_valid client rest) /\
             (forall (k: usize). Spec.find b k ==
                (if Spec.uint16 b = k then Core_models.Option.Option_Some (Seq.slice b 4 (v len))
                 else Spec.find rest k)) /\
             (Seq.length rest == 0 ==>
                Spec.extensions_valid client rest /\
                (forall (k: usize). Spec.find rest k == Core_models.Option.Option_None))))
  = ()
#pop-options

let lemma_field_merge (#a: Type) (here: bool) (data: t_Slice u8)
    (o_first o_rest r: Core_models.Option.t_Option a)
    (f_rest: Core_models.Option.t_Option (t_Slice u8)) (rel: a -> t_Slice u8 -> prop)
  : Lemma (requires
             (match o_first with
              | Core_models.Option.Option_Some x -> here /\ rel x data
              | _ -> ~here) /\
             field_rel o_rest f_rest rel /\ merged o_first o_rest r)
          (ensures field_rel r (if here then Core_models.Option.Option_Some data else f_rest) rel)
  = ()

/// The step lemma's requirements, for a ClientHello extension list `b`.
let client_step (b: t_Slice u8) (len: usize) : prop =
  Seq.length b >= 4 /\ v len <= Seq.length b /\
  v len == 4 + 256 * v (Seq.index b 2) + v (Seq.index b 3) /\
  Spec.extension_body true (Spec.uint16 b) (Seq.slice b 4 (v len))

/// `Spec.uint16` of the extension_data length field at offset 2.
let lemma_uint16_at_2 (b: t_Slice u8)
  : Lemma (requires Seq.length b >= 4)
          (ensures v (Spec.uint16 (Seq.slice b 2 (Seq.length b))) == 256 * v (Seq.index b 2) + v (Seq.index b 3))
  = ()

/// A ClientHello extension list holding one extension.
let lemma_client_list_single (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (b: t_Slice u8) (len: usize) (out: t_Extensions)
  : Lemma (requires client_step b len /\ v len == Seq.length b /\
                    client_ext_fields algs (Spec.uint16 b) (Seq.slice b 4 (v len)) out)
          (ensures Spec.extensions_valid true b /\ client_list_fields algs b out)
  = lemma_uint16_at_2 b;
    lemma_extensions_step true b len;
    let data = Seq.slice b 4 (v len) in
    let rest = Seq.slice b (v len) (Seq.length b) in
    let none #t : Core_models.Option.t_Option t = Core_models.Option.Option_None in
    lemma_field_merge (Spec.uint16 b = ext_server_name) data out.f_sni none out.f_sni
      (Spec.find rest ext_server_name) sni_rel;
    lemma_field_merge (Spec.uint16 b = ext_key_share) data out.f_key_share none out.f_key_share
      (Spec.find rest ext_key_share) (key_share_rel algs);
    assert (Spec.find b ext_pre_shared_key ==
            (if Spec.uint16 b = ext_pre_shared_key then Core_models.Option.Option_Some data
             else Spec.find rest ext_pre_shared_key));
    assert (Spec.find b ext_supported_versions ==
            (if Spec.uint16 b = ext_supported_versions then Core_models.Option.Option_Some data
             else Spec.find rest ext_supported_versions))

/// A ClientHello extension list: its first extension, then the rest, for
/// one merge result `r`.
#push-options "--split_queries always --z3rlimit 30"
let lemma_client_list_cons_r (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (b: t_Slice u8) (len: usize) (out out_rest r: t_Extensions)
  : Lemma (requires client_step b len /\ v len < Seq.length b /\
                    client_ext_fields algs (Spec.uint16 b) (Seq.slice b 4 (v len)) out /\
                    client_list_fields algs (Seq.slice b (v len) (Seq.length b)) out_rest /\
                    merged out.f_sni out_rest.f_sni r.f_sni /\
                    merged out.f_key_share out_rest.f_key_share r.f_key_share /\
                    merged out.f_ticket out_rest.f_ticket r.f_ticket /\
                    merged out.f_binder out_rest.f_binder r.f_binder)
          (ensures client_list_fields algs b r)
  =     lemma_uint16_at_2 b;
    lemma_extensions_step true b len;
    let data = Seq.slice b 4 (v len) in
    let rest = Seq.slice b (v len) (Seq.length b) in
    lemma_field_merge (Spec.uint16 b = ext_server_name) data out.f_sni out_rest.f_sni r.f_sni
      (Spec.find rest ext_server_name) sni_rel;
    lemma_field_merge (Spec.uint16 b = ext_key_share) data out.f_key_share out_rest.f_key_share
      r.f_key_share (Spec.find rest ext_key_share) (key_share_rel algs);
    assert (Spec.find b ext_pre_shared_key ==
            (if Spec.uint16 b = ext_pre_shared_key then Core_models.Option.Option_Some data
             else Spec.find rest ext_pre_shared_key));
    assert (Spec.find b ext_supported_versions ==
            (if Spec.uint16 b = ext_supported_versions then Core_models.Option.Option_Some data
             else Spec.find rest ext_supported_versions))
#pop-options

/// A ClientHello extension list: its first extension, then the rest.
let lemma_client_list_cons (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (b: t_Slice u8) (len: usize) (out out_rest: t_Extensions)
  : Lemma (requires client_step b len /\ v len < Seq.length b /\
                    client_ext_fields algs (Spec.uint16 b) (Seq.slice b 4 (v len)) out /\
                    Spec.extensions_valid true (Seq.slice b (v len) (Seq.length b)) /\
                    client_list_fields algs (Seq.slice b (v len) (Seq.length b)) out_rest)
          (ensures Spec.extensions_valid true b /\
                   (forall (r: t_Extensions).
                      (merged out.f_sni out_rest.f_sni r.f_sni /\
                       merged out.f_key_share out_rest.f_key_share r.f_key_share /\
                       merged out.f_ticket out_rest.f_ticket r.f_ticket /\
                       merged out.f_binder out_rest.f_binder r.f_binder) ==>
                      client_list_fields algs b r))
  = lemma_uint16_at_2 b;
    lemma_extensions_step true b len;
    FStar.Classical.forall_intro
      (FStar.Classical.move_requires (lemma_client_list_cons_r algs b len out out_rest))
"#))]
#[hax_lib::decreases(b.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(exts) => fstar!("Seq.length b > 0 /\\ Spec.extensions_valid true b /\\ client_list_fields algs b exts"),
    _ => true.to_prop() })]
#[hax_lib::fstar::options("--fuel 1")]
fn check_extensions_slice(algs: &Algorithms, b: &[U8]) -> Result<Extensions, TLSError> {
    let (len, out) = check_extension(algs, b)?;
    if len == b.len() {
        #[cfg(hax)]
        hax_lib::fstar!("lemma_client_list_single algs b len out");
        Ok(out)
    } else {
        let out_rest = check_extensions_slice(algs, &b[len..b.len()])?;
        #[cfg(hax)]
        hax_lib::fstar!("lemma_client_list_cons algs b len out out_rest");
        out.merge(out_rest)
    }
}

// The list facts are wrapped in `rfc` so that `parse_client_hello`, which
// only passes them on to its soundness lemma, keeps a small proof context.
#[hax_lib::ensures(|result| match result {
    Result::Ok(exts) => fstar!("Seq.length (raw b) > 0 /\\
                                rfc (Spec.extensions_valid true (raw b) /\\
                                     client_list_fields algs (raw b) exts)"),
    _ => true.to_prop() })]
fn check_extensions(algs: &Algorithms, b: &Bytes) -> Result<Extensions, TLSError> {
    let result = check_extensions_slice(algs, b.as_raw());
    #[cfg(hax)]
    hax_lib::fstar!(
        "match result with
         | Core_models.Result.Result_Ok exts ->
           rfc_intro (Spec.extensions_valid true (raw b) /\\ client_list_fields algs (raw b) exts)
         | _ -> ()"
    );
    result
}

#[hax_lib::decreases(b.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(out) => fstar!("Seq.length b > 0 /\\ Spec.extensions_valid false b /\\
       ~(Spec.has_illegal_server_extension b) /\\
       (match Spec.find b ext_supported_versions with
        | Core_models.Option.Option_Some d ->
          Seq.length d == 2 /\\ v (Seq.index d 0) == 3 /\\ v (Seq.index d 1) == 4
        | _ -> True) /\\
       (match out, Spec.find b (mk_usize 51) with
        | Core_models.Option.Option_Some k, Core_models.Option.Option_Some d ->
          Seq.length d >= 4 /\\ raw k == Seq.slice d 4 (Seq.length d)
        | Core_models.Option.Option_None, Core_models.Option.Option_None -> True
        | _ -> False)"),
    _ => true.to_prop() })]
#[hax_lib::fstar::options("--fuel 1 --z3rlimit 30")]
fn check_server_extensions(algs: &Algorithms, b: &[U8]) -> Result<Option<Bytes>, TLSError> {
    let (len, out) = check_server_extension(algs, b)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let rest = Seq.slice b (v len) (Seq.length b) in
         assert (v len == 4 + v (Spec.uint16 (Seq.slice b 2 (Seq.length b))));
         assert (Spec.extensions_valid false rest ==> Spec.extensions_valid false b);
         assert (Spec.has_illegal_server_extension b <==> Spec.has_illegal_server_extension rest);
         assert (Spec.find b (mk_usize 51) ==
                 (if Spec.uint16 b = mk_usize 51
                  then Core_models.Option.Option_Some (Seq.slice b 4 (v len))
                  else Spec.find rest (mk_usize 51)));
         assert (Spec.find b ext_supported_versions ==
                 (if Spec.uint16 b = ext_supported_versions
                  then Core_models.Option.Option_Some (Seq.slice b 4 (v len))
                  else Spec.find rest ext_supported_versions));
         assert (Seq.length rest == 0 ==>
                 Spec.extensions_valid false rest /\\ ~(Spec.has_illegal_server_extension rest) /\\
                 Spec.find rest (mk_usize 51) == Core_models.Option.Option_None /\\
                 Spec.find rest ext_supported_versions == Core_models.Option.Option_None)"
    );
    if len == b.len() {
        Ok(out)
    } else {
        let out_rest = check_server_extensions(algs, &b[len..b.len()])?;
        merge_opts(out, out_rest)
    }
}

// ```TLS
// struct {
//     AlertLevel level;
//     AlertDescription description;
// } Alert;
// ```

impl TryFrom<u8> for AlertLevel {
    type Error = TLSError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(AlertLevel::Warning),
            2 => Ok(AlertLevel::Fatal),
            _ => tlserr(parse_failed()),
        }
    }
}

impl AlertDescription {}

impl TryFrom<u8> for AlertDescription {
    type Error = TLSError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(AlertDescription::CloseNotify),
            10 => Ok(AlertDescription::UnexpectedMessage),
            20 => Ok(AlertDescription::BadRecordMac),
            22 => Ok(AlertDescription::RecordOverflow),
            40 => Ok(AlertDescription::HandshakeFailure),
            42 => Ok(AlertDescription::BadCertificate),
            43 => Ok(AlertDescription::UnsupportedCertificate),
            44 => Ok(AlertDescription::CertificateRevoked),
            45 => Ok(AlertDescription::CertificateExpired),
            46 => Ok(AlertDescription::CertificateUnknown),
            47 => Ok(AlertDescription::IllegalParameter),
            48 => Ok(AlertDescription::UnknownCa),
            49 => Ok(AlertDescription::AccessDenied),
            50 => Ok(AlertDescription::DecodeError),
            51 => Ok(AlertDescription::DecryptError),
            70 => Ok(AlertDescription::ProtocolVersion),
            71 => Ok(AlertDescription::InsufficientSecurity),
            80 => Ok(AlertDescription::InternalError),
            86 => Ok(AlertDescription::InappropriateFallback),
            90 => Ok(AlertDescription::UserCanceled),
            109 => Ok(AlertDescription::MissingExtension),
            110 => Ok(AlertDescription::UnsupportedExtension),
            112 => Ok(AlertDescription::UnrecognizedName),
            113 => Ok(AlertDescription::BadCertificateStatusResponse),
            115 => Ok(AlertDescription::UnknownPskIdentity),
            116 => Ok(AlertDescription::CertificateRequired),
            120 => Ok(AlertDescription::NoApplicationProtocol),
            _ => tlserr(parse_failed()),
        }
    }
}

#[cfg(bench)]
pub fn bench_client_hello(
    algorithms: &Algorithms,
    client_random: Random,
    kem_pk: &KemPk,
    server_name: &Bytes,
    session_ticket: &Option<Bytes>,
) -> Result<(HandshakeData, usize), TLSError> {
    client_hello(
        algorithms,
        client_random,
        kem_pk,
        server_name,
        session_ticket,
    )
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// Five byte strings appended to an empty one, regrouped to the right.
let lemma_concat5_right (p0 p1 p2 p3 p4: t_Slice u8)
  : Lemma (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty p0) p1) p2) p3) p4 ==
           Seq.append p0 (Seq.append p1 (Seq.append p2 (Seq.append p3 p4))))
  = assert (Seq.equal
      (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty p0) p1) p2) p3) p4)
      (Seq.append p0 (Seq.append p1 (Seq.append p2 (Seq.append p3 p4)))))

/// The byte layout of the ClientHello body `build_client_hello` writes.
#push-options "--z3rlimit 60 --split_queries always"
let lemma_ch_layout (m body ver cr z sidenc cs csenc comp encext ext: t_Slice u8)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 1 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\
      body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty ver) cr)
                 sidenc) csenc) comp) encext /\
      Seq.length ver == 2 /\ Seq.index ver 0 == u8_3 /\ Seq.index ver 1 == u8_3 /\
      Seq.length cr == 32 /\ z == Seq.create 32 (u8_0) /\
      sidenc == Seq.append (Seq.create 1 (u8_32)) z /\
      Seq.length cs == 2 /\ is_enc16 csenc cs /\
      Seq.length comp == 2 /\ Seq.index comp 0 == u8_1 /\ Seq.index comp 1 == u8_0 /\
      is_enc16 encext ext)
    (ensures
      Seq.length body >= 75 /\ Spec.body m == body /\
      Spec.header m 1 /\ Spec.client_hello_shape body 32 2 /\
      Spec.client_hello_list body 32 2 == ext /\
      v (Seq.index body 0) == 3 /\ v (Seq.index body 1) == 3 /\
      Seq.slice body 2 34 == cr /\ Seq.slice body 35 67 == z /\ Seq.slice body 69 71 == cs /\
      Seq.index body 72 == u8_0)
  = lemma_concat6 Seq.empty ver cr sidenc csenc comp encext;
    assert (Seq.index body 0 == Seq.index ver 0 /\ Seq.index body 1 == Seq.index ver 1);
    lemma_slice_head body sidenc 34 (34 + Seq.length sidenc);
    assert (v (Seq.index body 34) == 32);
    assert (Seq.slice body 35 67 == z);
    assert (Seq.index body 67 == Seq.index csenc 0 /\ Seq.index body 68 == Seq.index csenc 1);
    assert (Seq.slice body 69 71 == cs);
    assert (Seq.index body 71 == u8_1 /\ Seq.index body 72 == u8_0);
    assert (Seq.slice body 73 (Seq.length body) == encext);
    lemma_uint16_value encext;
    assert (Spec.exact_vector16 (Seq.slice body 73 (Seq.length body)));
    Seq.slice_slice body 73 (Seq.length body) 2 (Seq.length encext);
    assert (Spec.non_empty_pairs (Seq.slice body 69 71))
#pop-options

/// The first extension `build_client_hello` writes is server_name.
#push-options "--z3rlimit 40"
let lemma_ch_first_ext (ext sn sv sg sa ks: t_Slice u8)
  : Lemma
    (requires
      ext == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty sn) sv) sg) sa) ks /\
      Seq.length sn >= 4 /\
      rfc (Spec.envelope ext_server_name sn))
    (ensures Spec.find ext ext_server_name ==
             Core_models.Option.Option_Some (Seq.slice sn 4 (Seq.length sn)))
  = lemma_concat5_right sn sv sg sa ks;
    rfc_elim (Spec.envelope ext_server_name sn);
    Spec.lemma_cons_extension true ext_server_name sn
      (Seq.append sv (Seq.append sg (Seq.append sa ks)))
#pop-options

/// The extension list `build_client_hello` writes, for a non-empty server
/// name and key share.
#push-options "--z3rlimit 160 --split_queries always"
let lemma_ch_extensions (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (ext sn sv sg sa ks: t_Slice u8) (snb gxb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      ext == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty sn) sv) sg) sa) ks /\
      Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0 /\
      Seq.length ks == Seq.length (raw gxb) + 10 /\
      rfc (Spec.single_extension true ext_server_name sn /\
           Spec.host_name (Seq.slice sn 4 (Seq.length sn)) == raw snb) /\
      rfc (Spec.single_extension true ext_supported_versions sv /\ Spec.offers_tls13 true sv) /\
      rfc (Spec.single_extension true ext_supported_groups sg) /\
      rfc (Spec.single_extension true ext_signature_algorithms sa) /\
      rfc (Spec.single_extension true ext_key_share ks /\
           Spec.client_share (Seq.slice ks 6 (Seq.length ks)) (group_id algs) ==
             Core_models.Option.Option_Some (raw gxb)))
    (ensures
      client_ext_list_facts algs ext snb gxb)
  = lemma_concat5_right sn sv sg sa ks;
    let r3 = Seq.append sa ks in
    let r2 = Seq.append sg r3 in
    let r1 = Seq.append sv r2 in
    rfc_elim (Spec.single_extension true ext_server_name sn /\
              Spec.host_name (Seq.slice sn 4 (Seq.length sn)) == raw snb);
    rfc_elim (Spec.single_extension true ext_supported_versions sv /\ Spec.offers_tls13 true sv);
    rfc_elim (Spec.single_extension true ext_supported_groups sg);
    rfc_elim (Spec.single_extension true ext_signature_algorithms sa);
    rfc_elim (Spec.single_extension true ext_key_share ks /\
              Spec.client_share (Seq.slice ks 6 (Seq.length ks)) (group_id algs) ==
                Core_models.Option.Option_Some (raw gxb));
    Spec.lemma_single_envelope true ext_server_name sn;
    Spec.lemma_single_envelope true ext_supported_versions sv;
    Spec.lemma_single_envelope true ext_supported_groups sg;
    Spec.lemma_single_envelope true ext_signature_algorithms sa;
    Spec.lemma_single_envelope true ext_key_share ks;
    Seq.append_empty_r ks;
    Seq.append_empty_r sv;
    Spec.lemma_empty_list true (Seq.empty #u8);
    Spec.lemma_cons_extension true ext_supported_versions sv (Seq.empty #u8);
    Spec.lemma_cons_extension true ext_key_share ks (Seq.empty #u8);
    Spec.lemma_cons_extension true ext_signature_algorithms sa ks;
    Spec.lemma_cons_extension true ext_supported_groups sg r3;
    Spec.lemma_cons_extension true ext_supported_versions sv r2;
    Spec.lemma_cons_extension true ext_server_name sn r1;
    Seq.slice_slice ks 4 (Seq.length ks) 2 (Seq.length ks - 4);
    assert (Spec.extensions_valid true ext /\ Seq.length ext >= 8);
    assert (Spec.offers_tls13 true ext /\ Spec.unique_extension_types ext);
    assert (Spec.has ext ext_signature_algorithms /\ Spec.has ext ext_supported_groups /\
            Spec.has ext ext_key_share);
    assert (~(Spec.has ext ext_pre_shared_key) /\ ~(Spec.has ext (mk_usize 42)) /\
            ~(Spec.has ext (mk_usize 44)));
    assert (Spec.find ext ext_server_name ==
            Core_models.Option.Option_Some (Seq.slice sn 4 (Seq.length sn)));
    assert (Spec.find ext ext_key_share ==
            Core_models.Option.Option_Some (Seq.slice ks 4 (Seq.length ks)));
    assert (key_share_rel algs gxb (Seq.slice ks 4 (Seq.length ks)))
#pop-options

#push-options "--z3rlimit 30"
let lemma_client_ext_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (ext sn sv sg sa ks: t_Slice u8) (snb gxb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma (requires
      ext == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty sn) sv) sg) sa) ks /\
      Seq.length sn >= 4 /\ rfc (Spec.envelope ext_server_name sn) /\
      (Seq.length (raw snb) > 0 ==>
         rfc (Spec.single_extension true ext_server_name sn /\
              Spec.host_name (Seq.slice sn 4 (Seq.length sn)) == raw snb)) /\
      rfc (Spec.single_extension true ext_supported_versions sv /\ Spec.offers_tls13 true sv) /\
      rfc (Spec.single_extension true ext_supported_groups sg) /\
      rfc (Spec.single_extension true ext_signature_algorithms sa) /\
      Seq.length ks == Seq.length (raw gxb) + 10 /\
      (Seq.length (raw gxb) > 0 ==>
         rfc (Spec.single_extension true ext_key_share ks /\
              Spec.client_share (Seq.slice ks 6 (Seq.length ks)) (group_id algs) ==
                Core_models.Option.Option_Some (raw gxb))))
          (ensures rfc (client_ext_written algs ext snb gxb))
  = lemma_ch_first_ext ext sn sv sg sa ks;
    introduce (Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0) ==>
                client_ext_list_facts algs ext snb gxb
    with _. lemma_ch_extensions algs ext sn sv sg sa ks snb gxb;
    rfc_intro (client_ext_written algs ext snb gxb)
#pop-options


/// The ClientHello bytes `client_hello` builds, read by the spec.
#push-options "--z3rlimit 80 --split_queries always"
let lemma_client_hello_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m body ver cr z sidenc cs csenc comp encext ext: t_Slice u8)
    (crb snb gxb crp sidp: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 1 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\
      body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty ver) cr)
                 sidenc) csenc) comp) encext /\
      Seq.length ver == 2 /\ Seq.index ver 0 == u8_3 /\ Seq.index ver 1 == u8_3 /\
      Seq.length cr == 32 /\ cr == raw crb /\
      z == Seq.create 32 (u8_0) /\
      sidenc == Seq.append (Seq.create 1 (u8_32)) z /\
      (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
       | Core_models.Result.Result_Ok c -> raw c == cs
       | _ -> False) /\
      Seq.length cs == 2 /\ is_enc16 csenc cs /\
      Seq.length comp == 2 /\ Seq.index comp 0 == u8_1 /\ Seq.index comp 1 == u8_0 /\
      is_enc16 encext ext /\
      rfc (client_ext_written algs ext snb gxb) /\
      ((Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0) \/
       rfc (client_hello_sound algs m crp sidp snb gxb)))
    (ensures client_hello_written algs m crb snb gxb)
  = lemma_ch_layout m body ver cr z sidenc cs csenc comp encext ext;
    reveal_read_hello m;
    Spec.lemma_read_client_hello m 32 2;
    rfc_elim (client_ext_written algs ext snb gxb);
    rfc_or_elim (Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0)
                (client_hello_sound algs m crp sidp snb gxb);
    assert (Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0);
    lemma_uint16_value body;
    let h = Core_models.Option.Option_Some?._0 (read_hello m) in
    assert (Spec.vec h.Spec.f_extensions == ext);
    assert (h.Spec.f_version == legacy_version);
    lemma_index_at body 72;
    assert (Seq.length (Spec.vec h.Spec.f_compression) == 1);
    assert (v (Seq.index (Spec.vec h.Spec.f_compression) 0) == 0);
    lemma_client_well_formed h ext
#pop-options

/// `lemma_client_hello_written` as an implication, for `build_client_hello`:
/// any reparse result the defensive check might supply.
let lemma_client_hello_built (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m body ver cr z sidenc cs csenc comp encext ext: t_Slice u8)
    (crb snb gxb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 1 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\
      rfc (body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty ver) cr)
                 sidenc) csenc) comp) encext) /\
      Seq.length ver == 2 /\ Seq.index ver 0 == u8_3 /\ Seq.index ver 1 == u8_3 /\
      Seq.length cr == 32 /\ cr == raw crb /\
      z == Seq.create 32 (u8_0) /\
      Seq.length sidenc == 33 /\ v (Seq.index sidenc 0) == 32 /\ Seq.slice sidenc 1 33 == z /\
      (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
       | Core_models.Result.Result_Ok c -> raw c == cs
       | _ -> False) /\
      Seq.length cs == 2 /\ is_enc16 csenc cs /\
      Seq.length comp == 2 /\ Seq.index comp 0 == u8_1 /\ Seq.index comp 1 == u8_0 /\
      is_enc16 encext ext /\
      rfc (client_ext_written algs ext snb gxb))
    (ensures
      forall (crp sidp: Bertie_tls.Tls13utils.Byte_types.t_Bytes).
        ((Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0) \/
         rfc (client_hello_sound algs m crp sidp snb gxb)) ==>
        rfc (client_hello_written algs m crb snb gxb))
  = introduce forall (crp sidp: Bertie_tls.Tls13utils.Byte_types.t_Bytes).
        ((Seq.length (raw snb) > 0 /\ Seq.length (raw gxb) > 0) \/
         rfc (client_hello_sound algs m crp sidp snb gxb)) ==>
        rfc (client_hello_written algs m crb snb gxb)
    with introduce _ ==> _
    with _. (lemma_session_id_32 sidenc z;
             rfc_elim (body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty ver) cr)
                 sidenc) csenc) comp) encext);
             lemma_client_hello_written algs m body ver cr z sidenc cs csenc comp encext ext
               crb snb gxb crp sidp;
             rfc_intro (client_hello_written algs m crb snb gxb))
"#
    )
)]
/// The six fields of a hello body, in order. P3a M3: one function, so the
/// byte layout reaches the ClientHello proof as one opaque fact.
#[hax_lib::requires(a.len() <= 65546 && b.len() <= 65546 && c.len() <= 65546
    && d.len() <= 65546 && e.len() <= 65546 && f.len() <= 65546)]
#[hax_lib::ensures(|result| fstar!("rfc (raw result ==
    Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty (raw a)) (raw b))
      (raw c)) (raw d)) (raw e)) (raw f))"))]
fn hello_body(a: Bytes, b: Bytes, c: Bytes, d: Bytes, e: Bytes, f: Bytes) -> Bytes {
    let out = bytes_concat!(a, b, c, d, e, f);
    #[cfg(hax)]
    hax_lib::fstar!(
        "rfc_intro (raw out ==
           Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty (raw a)) (raw b))
             (raw c)) (raw d)) (raw e)) (raw f))"
    );
    out
}

/// The five ClientHello extensions, in order (see `hello_body`).
#[hax_lib::requires(a.len() <= 65546 && b.len() <= 65546 && c.len() <= 65546
    && d.len() <= 65546 && e.len() <= 65546)]
#[hax_lib::ensures(|result| fstar!("rfc (raw result ==
    Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty (raw a)) (raw b))
      (raw c)) (raw d)) (raw e))"))]
fn hello_extensions(a: Bytes, b: Bytes, c: Bytes, d: Bytes, e: Bytes) -> Bytes {
    let out = bytes_concat!(a, b, c, d, e);
    #[cfg(hax)]
    hax_lib::fstar!(
        "rfc_intro (raw out ==
           Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty (raw a)) (raw b))
             (raw c)) (raw d)) (raw e))"
    );
    out
}

/// The five ClientHello extensions bertie sends (split out of
/// `build_client_hello` so that their proof has a small context).
#[hax_lib::ensures(|result| match result {
    Result::Ok(ext) => fstar!("rfc (client_ext_written algorithms (raw ext) server_name kem_pk)"),
    _ => true.to_prop() })]
fn client_hello_extensions(
    algorithms: &Algorithms,
    kem_pk: &KemPk,
    server_name: &Bytes,
) -> Result<Bytes, TLSError> {
    let server_name_encoded = build_server_name(server_name)?;
    let supported_versions = supported_versions()?;
    let supported_groups = supported_groups(algorithms)?;
    let signature_algorithms = signature_algorithms(algorithms)?;
    let key_shares = key_shares(algorithms, kem_pk.clone())?;
    let extensions = hello_extensions(
        server_name_encoded,
        supported_versions,
        supported_groups,
        signature_algorithms,
        key_shares,
    );
    #[cfg(hax)]
    hax_lib::fstar!(
        "rfc_elim (raw extensions ==
           Seq.append (Seq.append (Seq.append (Seq.append (Seq.append Seq.empty (raw server_name_encoded))
             (raw supported_versions)) (raw supported_groups)) (raw signature_algorithms)) (raw key_shares));
         lemma_client_ext_written algorithms (raw extensions) (raw server_name_encoded)
           (raw supported_versions) (raw supported_groups) (raw signature_algorithms) (raw key_shares)
           server_name kem_pk"
    );
    Ok(extensions)
}

/// The legacy_session_id bertie's ClientHello carries; a ServerHello must
/// echo it (RFC 8446:1720–1726).
pub(crate) const LEGACY_SESSION_ID: [U8; 32] = [U8(0); 32];

// P3a M3: the ClientHello construction, split out of `client_hello` so
// that its round-trip proof has a small context. `client_hello` adds the
// defensive reparse; together they behave exactly as before.
#[hax_lib::requires(client_random.len() == 32)]
#[hax_lib::ensures(|result| match result {
    Result::Ok((ch, trunc_len)) => (trunc_len <= ch.len() && trunc_len == 0).to_prop().and(fstar!(
    "~(Bertie_tls.Tls13crypto.impl_5__psk_mode algorithms) /\\
     Core_models.Option.Option_None? session_ticket /\\
     (forall (crp sidp: Bertie_tls.Tls13utils.Byte_types.t_Bytes).
        ((Seq.length (raw server_name) > 0 /\\ Seq.length (raw kem_pk) > 0) \\/
         rfc (client_hello_sound algorithms (Bertie_tls.Tls13formats.Handshake_data.hraw ch)
                crp sidp server_name kem_pk)) ==>
        rfc (client_hello_written algorithms (Bertie_tls.Tls13formats.Handshake_data.hraw ch)
               client_random server_name kem_pk))")),
    _ => true.to_prop() })]
// One continuation query here (the lemma call after the hax `?` chain)
// needs about 212 resource units (measured) and varies with solver state in
// the full module; 600 gives headroom. (`client_hello` carried 300 in run 4.)
#[hax_lib::fstar::options("--z3rlimit 600 --split_queries always")]
fn build_client_hello(
    algorithms: &Algorithms,
    client_random: Random,
    kem_pk: &KemPk,
    server_name: &Bytes,
    session_ticket: &Option<Bytes>,
) -> Result<(HandshakeData, usize), TLSError> {
    let version = bytes2(3, 3);
    let compression_methods = bytes2(1, 0);
    // const version: &[U8; 2] = &[U8(3), U8(3)];
    // const compression_methods: &[U8; 2] = &[U8(1), U8(0)];
    let legacy_session_id = encode_length_u8(&LEGACY_SESSION_ID)?;
    let ciphersuite = algorithms.ciphersuite()?;
    let cipher_suites = encode_length_u16(ciphersuite)?;
    let extensions = client_hello_extensions(algorithms, kem_pk, server_name)?;
    // The PSK/ticket check, with early returns so that hax does not wrap the
    // rest of the function in a nested match (P3a M3; same results).
    match (algorithms.psk_mode(), session_ticket) {
        (true, Some(_)) => return tlserr(UNSUPPORTED_ALGORITHM),
        (false, None) => (),
        _ => return tlserr(PSK_MODE_MISMATCH),
    }
    let trunc_len = 0;

    let encoded_extensions = encode_length_u16(extensions)?;

    let handshake_bytes = hello_body(
        version,
        client_random,
        legacy_session_id,
        cipher_suites,
        compression_methods,
        encoded_extensions,
    );
    let client_hello = HandshakeData::from_bytes(HandshakeType::ClientHello, &handshake_bytes)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_client_hello_built algorithms
           (Bertie_tls.Tls13formats.Handshake_data.hraw client_hello) (raw handshake_bytes)
           (raw version) (raw client_random)
           (Rust_primitives.Hax.repeat (Bertie_tls.Tls13utils.v_U8 (mk_u8 0)) (mk_usize 32) <: t_Slice u8)
           (raw legacy_session_id) (raw ciphersuite)
           (raw cipher_suites) (raw compression_methods) (raw encoded_extensions) (raw extensions)
           client_random server_name kem_pk"
    );
    Ok((client_hello, trunc_len))
}

/// Build a ClientHello message.

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace_body(
        "(extern__client_hello_c(
         client_random,
         $:{Bytes}_default(),
         server_name,
         kem_pk,
         session_ticket,
         None(),
         0),
     0)"
    )
)]
#[hax_lib::requires(client_random.len() == 32)]
#[hax_lib::ensures(|result| match result {
                                Result::Ok((ch,trunc_len)) => {
                                    (trunc_len <= ch.len() &&
                                    match parse_client_hello(algorithms, &ch) {
                                        Result::Ok((cr,_,sn,pk,st,_,_)) =>
                                            cr == client_random &&
                                            &pk == kem_pk &&
                                            &sn == server_name &&
                                            &st == session_ticket,
                                        _ => false
                                    }).to_prop().and(fstar!(
    "rfc (client_hello_written algorithms (Bertie_tls.Tls13formats.Handshake_data.hraw ch)
            client_random server_name kem_pk)"))},
                                _ => true.to_prop()})]
// The P3a builder bodies (with their spec lemmas) are visible in this module
// and make the defensive-reparse queries here much larger; measured: rlimit
// 150 fails, 300 passes. Precedent: key_schedule.rs uses 400.
#[hax_lib::fstar::options("--z3rlimit 300 --split_queries always")]
pub(crate) fn client_hello(
    algorithms: &Algorithms,
    client_random: Random,
    kem_pk: &KemPk,
    server_name: &Bytes,
    session_ticket: &Option<Bytes>,
) -> Result<(HandshakeData, usize), TLSError> {
    // Copying values for defensive checking at the end of the function
    #[cfg(feature = "defensive")]
    let client_random_copy = client_random.clone();

    let (client_hello, trunc_len) = build_client_hello(
        algorithms,
        client_random,
        kem_pk,
        server_name,
        session_ticket,
    )?;

    // Defensively checking if the serialization is correct
    #[cfg(feature = "defensive")]
    {
        let (
            parsed_client_random,
            _parsed_session_id,
            parsed_server_name,
            parsed_gx,
            parsed_session_ticket,
            _,
            parsed_trunc_len,
        ) = parse_client_hello(algorithms, &client_hello)?;
        check_eq(&parsed_client_random, &client_random_copy)?;
        check_eq(&parsed_server_name, server_name)?;
        check_eq(&parsed_gx, kem_pk)?;
        check_eq_option(&parsed_session_ticket, session_ticket)?;
        #[cfg(hax)]
        hax_lib::fstar!(
            "assert (rfc (client_hello_sound algorithms
               (Bertie_tls.Tls13formats.Handshake_data.hraw client_hello)
               parsed_client_random e_parsed_session_id server_name kem_pk))"
        );
    }

    Ok((client_hello, trunc_len))
}

#[cfg_attr(
    feature = "hax-pv",
    proverif::before(
        "fun extern__client_hello_c(
      $:{Bytes}, (* client_randomness *)
      $:{Bytes}, (* session_id *)
      $:{Bytes}, (*server name /sni*)
      $:{Bytes}, (*kem_pk / gx*)
      Option, (*tkto*)
      Option, (*bindero*)
      nat) (*trunc_len*)
      : $:{HandshakeData} [data]."
    )
)]
#[cfg_attr(
    feature = "hax-pv",
    proverif::replace_body(
        "
       let extern__client_hello_c(client_randomness,
                                  session_id,
                                  server_name,
                                  kem_pk,
                                  tkto,
                                  old_binder,
                                  old_trunc_len)
        = client_hello in
          extern__client_hello_c(client_randomness,
                                  session_id,
                                  server_name,
                                  kem_pk,
                                  tkto,
                                  binder,
                                  0)"
    )
)]
#[hax_lib::requires(match trunc_len {
                     Option::Some(tl) => tl <= client_hello.len(),
                     _ => true})]
pub(crate) fn set_client_hello_binder(
    ciphersuite: &Algorithms,
    binder: &Option<Hmac>,
    client_hello: HandshakeData,
    trunc_len: Option<usize>,
) -> Result<HandshakeData, TLSError> {
    let HandshakeData(ch) = client_hello;
    let chlen = &ch.len();
    let hlen = ciphersuite.hash().hash_len();
    match (binder, trunc_len) {
        (Some(m), Some(trunc_len)) => {
            if chlen - trunc_len == hlen && m.len() >= hlen {
                Ok(HandshakeData(ch.update_slice(trunc_len, m, 0, hlen)))
            } else {
                tlserr(parse_failed())
            }
        }
        (None, None) => Ok(HandshakeData(ch)),
        (_, _) => tlserr(parse_failed()),
    }
}

fn invalid_compression_list() -> Result<(), TLSError> {
    Result::<(), TLSError>::Err(INVALID_COMPRESSION_LIST)
}

/// The extension checks of `parse_client_hello`, split out so that their
/// proof has a small context. Returns the server name, key share, ticket,
/// binder and truncation length.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// A valid ClientHello key_share body holds a valid client_shares list.
let lemma_key_share_body (d: t_Slice u8)
  : Lemma (requires Spec.extension_body true ext_key_share d)
          (ensures Seq.length d >= 2 /\ Spec.client_shares_valid (Seq.slice d 2 (Seq.length d)))
  = ()

#push-options "--z3rlimit 100 --split_queries always"
let lemma_client_list_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (list: t_Slice u8) (exts: t_Extensions) (sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      rfc (Spec.extensions_valid true list /\ client_list_fields algs list exts) /\
      Spec.has list ext_supported_versions /\ Spec.has list ext_supported_groups /\
      Spec.has list ext_signature_algorithms /\
      Core_models.Option.Option_None? exts.f_ticket /\
      exts.f_key_share == Core_models.Option.Option_Some gx /\
      (match exts.f_sni with
       | Core_models.Option.Option_Some s -> s == sn
       | _ -> Seq.length (raw sn) == 0))
    (ensures rfc (client_list_sound algs list sn gx))
  = rfc_elim (Spec.extensions_valid true list /\ client_list_fields algs list exts);
    Spec.lemma_find_offers true list;
    Spec.lemma_find_valid true list ext_server_name;
    Spec.lemma_find_valid true list ext_key_share;
    let fk = Spec.find list ext_key_share in
    assert (Core_models.Option.Option_Some? fk);
    let dk = Core_models.Option.Option_Some?._0 fk in
    lemma_key_share_body dk;
    Spec.lemma_client_share_nonempty (Seq.slice dk 2 (Seq.length dk)) (group_id algs);
    assert (Spec.offers_tls13 true list);
    assert (~(Spec.has list ext_pre_shared_key));
    assert (key_share_rel algs gx dk /\ Seq.length (raw gx) > 0);
    assert (match Spec.find list ext_server_name with
            | Core_models.Option.Option_Some d -> sni_rel sn d /\ Seq.length (raw sn) > 0
            | _ -> Seq.length (raw sn) == 0);
    rfc_intro (client_list_sound algs list sn gx)
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok((sn, gx, tkt, binder, trunc_len)) => (trunc_len <= ch_len).to_prop().and(fstar!(
    "~(Bertie_tls.Tls13crypto.impl_5__psk_mode ciphersuite) ==>
       (rfc (client_list_sound ciphersuite (raw extensions) sn gx) /\\
        Core_models.Option.Option_None? tkt /\\ Core_models.Option.Option_None? binder /\\
        v trunc_len == 0)")),
    _ => true.to_prop() })]
#[allow(clippy::type_complexity)]
fn check_client_hello_extensions(
    ciphersuite: &Algorithms,
    extensions: &Bytes,
    ch_len: usize,
) -> Result<(Bytes, Bytes, Option<Bytes>, Option<Bytes>, usize), TLSError> {
    let exts = check_extensions(ciphersuite, extensions)?;
    // RFC 8446 §4.2.1: without supported_versions the client offers TLS 1.2
    // at most, which bertie never supports.
    (match check_extension_present(extensions.as_raw(), 0x2b) {
        Ok(_) => Ok(()),
        Err(_) => protocol_version_alert(),
    })?;
    // RFC 8446 §9.2: supported_groups always (bertie requires key_share),
    // signature_algorithms unless the hello offers a PSK.
    check_extension_present(extensions.as_raw(), 0x0a)?;
    // One expression, so that hax does not duplicate the rest of the function.
    (if exts.ticket.is_none() {
        check_extension_present(extensions.as_raw(), 0x0d)
    } else {
        Ok(())
    })?;
    match (ciphersuite.psk_mode(), exts) {
        (
            _,
            Extensions {
                sni: _,
                key_share: None,
                ticket: _,
                binder: _,
            },
        ) => Err(MISSING_KEY_SHARE),
        (
            true,
            Extensions {
                sni: Some(sn),
                key_share: Some(gx),
                ticket: Some(tkt),
                binder: Some(binder),
            },
        ) => {
            check(ch_len >= ciphersuite.hash().hash_len() + 3)?;
            let trunc_len = ch_len - ciphersuite.hash().hash_len() - 3;
            Ok((sn, gx, Some(tkt), Some(binder), trunc_len))
        }
        (
            true,
            Extensions {
                sni: None,
                key_share: Some(gx),
                ticket: Some(tkt),
                binder: Some(binder),
            },
        ) => {
            check(ch_len >= ciphersuite.hash().hash_len() + 3)?;
            let trunc_len = ch_len - ciphersuite.hash().hash_len() - 3;
            Ok((Bytes::new(), gx, Some(tkt), Some(binder), trunc_len))
        }
        (
            false,
            Extensions {
                sni: Some(sn),
                key_share: Some(gx),
                ticket: None,
                binder: None,
            },
        ) => {
            #[cfg(hax)]
            hax_lib::fstar!("lemma_client_list_sound ciphersuite (raw extensions) exts sn gx");
            Ok((sn, gx, None, None, 0))
        }
        (
            false,
            Extensions {
                sni: None,
                key_share: Some(gx),
                ticket: None,
                binder: None,
            },
        ) => {
            let sn = Bytes::new();
            #[cfg(hax)]
            hax_lib::fstar!("lemma_client_list_sound ciphersuite (raw extensions) exts sn gx");
            Ok((sn, gx, None, None, 0))
        }
        _ => Err(parse_failed()),
    }
}

#[cfg(bench)]
pub fn bench_parse_client_hello(
    ciphersuite: &Algorithms,
    client_hello: &HandshakeData,
) -> Result<
    (
        Random,
        Bytes,
        Bytes,
        Bytes,
        Option<Bytes>,
        Option<Bytes>,
        usize,
    ),
    TLSError,
> {
    parse_client_hello(ciphersuite, client_hello)
}

/// Parse the provided `client_hello` with the given `ciphersuite`.
#[allow(clippy::type_complexity)]
#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "
fun ${parse_client_hello}(
  $:{Algorithms},
  $:{HandshakeData})
: bitstring
reduc forall
      algs:$:{Algorithms},
      client_random: $:{Bytes},
      server_name: $:{Bytes},
      kem_pk: $:{Bytes},
      session_ticket: Option,
      binder: Option;
    ${parse_client_hello}(
        algs,
        extern__client_hello_c(client_random,
                            $:{Bytes}_default_value,
                            server_name,
                            kem_pk,
                            session_ticket,
                            binder,
                            0))
           = (client_random,
                            $:{Bytes}_default_value,
                            server_name,
                            kem_pk,
                            session_ticket,
                            binder,
                            0)."
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// ClientHello layout, read by the spec: what bertie's checks establish up
/// to the extension list, with a valid list holding two extension types.
#push-options "--z3rlimit 40 --split_queries always"
let lemma_client_hello_read (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m b: t_Slice u8) (sid n: nat) (sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 1 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      b == Seq.slice m 4 (Seq.length m) /\
      Seq.length b >= 41 + sid + n /\
      v (Seq.index b 34) == sid /\ sid <= 32 /\
      256 * v (Seq.index b (35 + sid)) + v (Seq.index b (36 + sid)) == n /\ n >= 2 /\ n % 2 == 0 /\
      v (Seq.index b (37 + sid + n)) == 1 /\
      256 * v (Seq.index b (39 + sid + n)) + v (Seq.index b (40 + sid + n)) ==
        Seq.length b - (41 + sid + n) /\
      rfc (client_list_sound algs (Seq.slice b (41 + sid + n) (Seq.length b)) sn gx))
    (ensures (match read_hello m with
              | Core_models.Option.Option_Some h -> Spec.client_hello_fields b sid n h
              | _ -> False))
  = let list = Seq.slice b (41 + sid + n) (Seq.length b) in
    rfc_elim (client_list_sound algs list sn gx);
    let r3 = Seq.slice b (39 + sid + n) (Seq.length b) in
    lemma_uint16_value r3;
    assert (Spec.exact_vector16 r3);
    Seq.slice_slice b (39 + sid + n) (Seq.length b) 2 (Seq.length r3);
    assert (Spec.body m == b);
    assert (Spec.non_empty_pairs (Seq.slice b (37 + sid) (37 + sid + n)));
    Spec.lemma_two_kinds list ext_supported_versions ext_supported_groups;
    reveal_read_hello m;
    Spec.lemma_read_client_hello m sid n
#pop-options

/// The cipher suite `Algorithms::check` found, as a member of the spec's
/// cipher_suites field.
let lemma_suite_member (b: t_Slice u8) (sid n: nat) (cs: t_Slice u8)
  : Lemma
    (requires
      Seq.length b >= 37 + sid + n /\
      (exists (j: nat). 2 + 2 * (j + 1) <= n + 2 /\
         Seq.slice (Seq.slice b (35 + sid) (Seq.length b)) (2 + 2 * j) (2 + 2 * (j + 1)) == cs))
    (ensures
      (let suites = Seq.slice b (37 + sid) (37 + sid + n) in
       exists (j: nat). 2 * (j + 1) <= Seq.length suites /\ Seq.slice suites (2 * j) (2 * (j + 1)) == cs))
  = let suites = Seq.slice b (37 + sid) (37 + sid + n) in
    let r = Seq.slice b (35 + sid) (Seq.length b) in
    eliminate exists (j: nat). 2 + 2 * (j + 1) <= n + 2 /\
         Seq.slice r (2 + 2 * j) (2 + 2 * (j + 1)) == cs
    returns exists (j: nat). 2 * (j + 1) <= Seq.length suites /\ Seq.slice suites (2 * j) (2 * (j + 1)) == cs
    with _. (
      Seq.slice_slice b (37 + sid) (37 + sid + n) (2 * j) (2 * (j + 1));
      Seq.slice_slice b (35 + sid) (Seq.length b) (2 + 2 * j) (2 + 2 * (j + 1));
      assert (Seq.slice suites (2 * j) (2 * (j + 1)) == cs))

/// What `parse_client_hello` establishes, given the spec's reading of the
/// fixed fields and the extension-list facts.
#push-options "--z3rlimit 40 --split_queries always"
let lemma_client_hello_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m b: t_Slice u8) (sid n: nat) (cr sidb sn gx: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length b >= 41 + sid + n /\
      (match read_hello m with
       | Core_models.Option.Option_Some h -> Spec.client_hello_fields b sid n h
       | _ -> False) /\
      v (Seq.index b 0) == 3 /\ v (Seq.index b 1) == 3 /\
      raw cr == Seq.slice b 2 34 /\ raw sidb == Seq.slice b 35 (35 + sid) /\
      (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
       | Core_models.Result.Result_Ok cs ->
         (let suites = Seq.slice b (37 + sid) (37 + sid + n) in
          exists (j: nat). 2 * (j + 1) <= Seq.length suites /\
            Seq.slice suites (2 * j) (2 * (j + 1)) == raw cs)
       | _ -> False) /\
      v (Seq.index b (38 + sid + n)) == 0 /\
      rfc (client_list_sound algs (Seq.slice b (41 + sid + n) (Seq.length b)) sn gx))
    (ensures rfc (client_hello_sound algs m cr sidb sn gx))
  = let list = Seq.slice b (41 + sid + n) (Seq.length b) in
    rfc_elim (client_list_sound algs list sn gx);
    lemma_uint16_value b;
    let h = Core_models.Option.Option_Some?._0 (read_hello m) in
    let hl = Spec.vec h.Spec.f_extensions in
    assert (hl == list);
    assert (h.Spec.f_version == legacy_version);
    assert (Seq.length (Spec.vec h.Spec.f_compression) == 1);
    lemma_index_at b (38 + sid + n);
    assert (v (Seq.index (Spec.vec h.Spec.f_compression) 0) == 0);
    assert (~(Spec.receiver_must_reject h));
    rfc_intro (client_hello_sound algs m cr sidb sn gx)
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
                Result::Ok((cr, sid, sn, gx, tkt, binder, trunc_len)) => (trunc_len <= client_hello.len()).to_prop().and(fstar!(
    "~(Bertie_tls.Tls13crypto.impl_5__psk_mode ciphersuite) ==>
       (rfc (client_hello_sound ciphersuite (Bertie_tls.Tls13formats.Handshake_data.hraw client_hello)
               cr sid sn gx) /\\
        Core_models.Option.Option_None? tkt /\\ Core_models.Option.Option_None? binder /\\
        v trunc_len == 0)")),
                _ => true.to_prop()})]
// P3a M3: hax's nested `match … { Err(_) => alert() }?` binds leave one
// unsplit continuation query after the cipher-suite check; with the value
// contracts of the callees it needs about 66 resource units (measured), so
// the default of 15 is raised; 200 leaves headroom for full-module variance.
#[hax_lib::fstar::options("--z3rlimit 200 --split_queries always")]
pub(super) fn parse_client_hello(
    ciphersuite: &Algorithms,
    client_hello: &HandshakeData,
) -> Result<
    (
        Random,
        Bytes,
        Bytes,
        Bytes,
        Option<Bytes>,
        Option<Bytes>,
        usize,
    ),
    TLSError,
> {
    let HandshakeData(ch) = client_hello.as_handshake_message(HandshakeType::ClientHello)?;
    let ver = bytes2(3, 3);
    let comp = bytes2(1, 0);
    let mut next = 0;
    check_eq_with_slice(ver.as_raw(), ch.as_raw(), next, next + 2)?;
    next += 2;
    check(ch.len() >= next + 32)?;
    let crand = ch.slice_range(next..next + 32);
    next += 32;
    let sidlen = length_u8_encoded(ch.raw_slice(next..ch.len()))?;
    check(sidlen <= 32)?;
    let sid = ch.slice_range(next + 1..next + 1 + sidlen);
    next = next + 1 + sidlen;
    let cslen = ciphersuite.check(ch.raw_slice(next..ch.len()))?;
    next += cslen;
    match check_eq_with_slice(comp.as_raw(), ch.as_raw(), next, next + 2) {
        Ok(_) => Ok(()),
        Err(_) => invalid_compression_list(),
    }?;
    next += 2;
    check(ch.len() >= next)?;
    check_length_encoding_u16(&ch.slice_range(next..ch.len()))?;
    next += 2;
    check(ch.len() >= next)?;
    let extensions = ch.slice_range(next..ch.len());
    let (sn, gx, tkt, binder, trunc_len) =
        check_client_hello_extensions(ciphersuite, &extensions, ch.len())?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "if not (Bertie_tls.Tls13crypto.impl_5__psk_mode ciphersuite) then begin
           let m = Bertie_tls.Tls13formats.Handshake_data.hraw client_hello in
           lemma_client_hello_read ciphersuite m (raw ch) (v sidlen) (v cslen - 2) sn gx;
           (match Bertie_tls.Tls13crypto.impl_5__ciphersuite ciphersuite with
            | Core_models.Result.Result_Ok cs ->
              lemma_suite_member (raw ch) (v sidlen) (v cslen - 2) (raw cs)
            | _ -> ());
           lemma_client_hello_sound ciphersuite m (raw ch) (v sidlen) (v cslen - 2) crand sid sn gx
         end"
    );
    Ok((crand, sid, sn, gx, tkt, binder, trunc_len))
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The non-degenerate case of `server_hello`: given by the construction's
/// condition or by a successful reparse.
#push-options "--z3rlimit 40 --split_queries always"
let lemma_sh_nondeg (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m body sid gy sr: t_Slice u8) (srb gyb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 2 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\ Seq.length body >= 35 /\
      v (Seq.index body 34) == Seq.length sid /\ gy == raw gyb /\
      ((Seq.length sid <= 32 /\ Seq.length gy > 0 /\
        ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \/
       rfc (server_hello_sound algs m srb gyb)))
    (ensures Seq.length sid <= 32 /\ Seq.length gy > 0)
  = assert (Spec.body m == body);
    reveal_read_hello m;
    Spec.lemma_read_session_bound m 2;
    rfc_or_elim (Seq.length sid <= 32 /\ Seq.length gy > 0 /\
                 ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM))
                (server_hello_sound algs m srb gyb)
#pop-options

/// The ServerHello bytes `server_hello` builds, read by the spec.
#push-options "--z3rlimit 120 --split_queries always"
let lemma_server_hello_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m body e ver sr sidenc sid cs comp ks sv ext encext gy: t_Slice u8)
    (srb sidb gyb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 2 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\
      Seq.length e == 0 /\
      body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append e ver) sr) sidenc)
                 cs) comp) encext /\
      Seq.length ver == 2 /\ Seq.index ver 0 == mk_u8 3 /\ Seq.index ver 1 == mk_u8 3 /\
      Seq.length sr == 32 /\ sr == raw srb /\
      Seq.length sid < 256 /\ sid == raw sidb /\
      sidenc == Seq.append (Seq.create 1 (mk_u8 (Seq.length sid % 256))) sid /\
      (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
       | Core_models.Result.Result_Ok c -> raw c == cs
       | _ -> False) /\
      Seq.length cs == 2 /\
      Seq.length comp == 1 /\ Seq.index comp 0 == mk_u8 0 /\
      is_enc16 encext ext /\ ext == Seq.append ks sv /\
      gy == raw gyb /\
      (Seq.length gy > 0 ==> rfc (Spec.single_extension false (mk_usize 51) ks /\
                                  Seq.slice ks 8 (Seq.length ks) == gy)) /\
      rfc (Spec.single_extension false (mk_usize 43) sv /\ Spec.offers_tls13 false sv) /\
      ((Seq.length sid <= 32 /\ Seq.length gy > 0 /\
        ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \/
       rfc (server_hello_sound algs m srb gyb)))
    (ensures server_hello_written algs m srb sidb gyb)
  = let sidl = Seq.length sid in
    lemma_concat6 e ver sr sidenc cs comp encext;
    assert (Seq.index body 0 == Seq.index ver 0 /\ Seq.index body 1 == Seq.index ver 1);
    assert (Seq.slice body 2 34 == sr);
    assert (Seq.index body 34 == Seq.index sidenc 0);
    FStar.Math.Lemmas.small_mod sidl 256;
    assert (Seq.index sidenc 0 == mk_u8 sidl);
    assert (v (Seq.index body 34) == sidl);
    assert (Spec.body m == body);
    lemma_sh_nondeg algs m body sid gy sr srb gyb;
    reveal_read_hello m;
    rfc_elim (Spec.single_extension false (mk_usize 43) sv /\ Spec.offers_tls13 false sv);
    rfc_or_elim (Seq.length sid <= 32 /\ Seq.length gy > 0 /\
                 ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM))
                (server_hello_sound algs m srb gyb);
    rfc_elim (Spec.single_extension false (mk_usize 51) ks /\ Seq.slice ks 8 (Seq.length ks) == gy);
    assert (Seq.slice body 35 (35 + sidl) == sid);
    assert (Seq.slice body (35 + sidl) (37 + sidl) == cs);
    assert (Seq.index body (37 + sidl) == mk_u8 0);
    assert (Seq.slice body (38 + sidl) (Seq.length body) == encext);
    lemma_uint16_value encext;
    assert (Spec.exact_vector16 (Seq.slice body (38 + sidl) (Seq.length body)));
    Seq.slice_slice body (38 + sidl) (Seq.length body) 2 (Seq.length encext);
    assert (Spec.server_hello_list body sidl == ext);
    Spec.lemma_single_envelope false (mk_usize 51) ks;
    Spec.lemma_single_envelope false (mk_usize 43) sv;
    Seq.append_empty_r sv;
    Spec.lemma_empty_list false (Seq.empty #u8);
    Spec.lemma_cons_extension false (mk_usize 43) sv (Seq.empty #u8);
    Spec.lemma_cons_extension false (mk_usize 51) ks sv;
    assert (Spec.extensions_valid false ext /\ Seq.length ext >= 6);
    reveal_read_hello m;
    Spec.lemma_read_server_hello m sidl;
    lemma_uint16_value body;
    let h = Core_models.Option.Option_Some?._0 (read_hello m) in
    assert (h.Spec.f_version == legacy_version);
    assert (Spec.offers_tls13 false ext);
    assert (Spec.vec h.Spec.f_random == sr);
    assert (~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM));
    assert (~(Spec.has_illegal_server_extension ext));
    assert (~(Spec.receiver_must_reject h));
    assert (Spec.in_domain h);
    assert (Spec.unique_extension_types ext);
    assert (Spec.vec h.Spec.f_compression == comp);
    assert (Spec.well_formed h);
    assert (Spec.vec h.Spec.f_session == sid);
    assert (Spec.vec h.Spec.f_suites == cs);
    assert (Spec.find ext ext_key_share == Core_models.Option.Option_Some (Seq.slice ks 4 (Seq.length ks)));
    Seq.slice_slice ks 4 (Seq.length ks) 4 (Seq.length ks - 4);
    assert (forall (k: usize). Core_models.Option.Option_Some? (Spec.find ext k) <==>
                               (k == ext_key_share \/ k == ext_supported_versions));
    assert (Spec.vec h.Spec.f_extensions == ext);
    let d = Core_models.Option.Option_Some?._0 (Spec.find ext ext_key_share) in
    assert (Seq.length d > 4 /\ Seq.slice d 4 (Seq.length d) == raw gyb);
    assert (Spec.vec h.Spec.f_random == raw srb /\ Spec.vec h.Spec.f_session == raw sidb);
    assert (Core_models.Option.Option_Some? (read_hello m));
    assert (h == Core_models.Option.Option_Some?._0 (read_hello m));
    let c = Bertie_tls.Tls13crypto.impl_5__ciphersuite algs in
    assert (Core_models.Result.Result_Ok? c);
    assert (Spec.vec h.Spec.f_suites == raw (Core_models.Result.Result_Ok?._0 c));
    assert (server_hello_written algs m srb sidb gyb)
#pop-options

/// `lemma_server_hello_written` as an implication, for `build_server_hello`.
#push-options "--z3rlimit 40"
let lemma_server_hello_built (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m body e ver sr sidenc sid cs comp ks sv ext encext gy: t_Slice u8)
    (srb sidb gyb: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 2 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      Seq.slice m 4 (Seq.length m) == body /\
      Seq.length e == 0 /\
      body == Seq.append (Seq.append (Seq.append (Seq.append (Seq.append (Seq.append e ver) sr) sidenc)
                 cs) comp) encext /\
      Seq.length ver == 2 /\ Seq.index ver 0 == mk_u8 3 /\ Seq.index ver 1 == mk_u8 3 /\
      Seq.length sr == 32 /\ sr == raw srb /\
      Seq.length sid < 256 /\ sid == raw sidb /\
      sidenc == Seq.append (Seq.create 1 (mk_u8 (Seq.length sid % 256))) sid /\
      (match Bertie_tls.Tls13crypto.impl_5__ciphersuite algs with
       | Core_models.Result.Result_Ok c -> raw c == cs
       | _ -> False) /\
      Seq.length cs == 2 /\
      Seq.length comp == 1 /\ Seq.index comp 0 == mk_u8 0 /\
      is_enc16 encext ext /\
      (~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==> ext == Seq.append ks sv) /\
      gy == raw gyb /\
      (Seq.length gy > 0 ==> rfc (Spec.single_extension false (mk_usize 51) ks /\
                                  Seq.slice ks 8 (Seq.length ks) == gy)) /\
      rfc (Spec.single_extension false (mk_usize 43) sv /\ Spec.offers_tls13 false sv))
    (ensures
      ~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==>
      ((Seq.length sid <= 32 /\ Seq.length gy > 0 /\
        ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \/
       rfc (server_hello_sound algs m srb gyb)) ==>
      rfc (server_hello_written algs m srb sidb gyb))
  = introduce ~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==>
      (((Seq.length sid <= 32 /\ Seq.length gy > 0 /\
         ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \/
        rfc (server_hello_sound algs m srb gyb)) ==>
       rfc (server_hello_written algs m srb sidb gyb))
    with _. introduce
      ((Seq.length sid <= 32 /\ Seq.length gy > 0 /\
        ~(sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \/
       rfc (server_hello_sound algs m srb gyb)) ==>
      rfc (server_hello_written algs m srb sidb gyb)
    with _. (lemma_server_hello_written algs m body e ver sr sidenc sid cs comp ks sv ext encext gy
               srb sidb gyb;
             rfc_intro (server_hello_written algs m srb sidb gyb))
#pop-options
"#
    )
)]
// P3a M3: the ServerHello construction, split out of `server_hello` so
// that its round-trip proof has a small context. `server_hello` adds the
// defensive reparse; together they behave exactly as before.
#[hax_lib::requires(server_random.len() == 32)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(sh) => fstar!(
    "~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==>
     ((Seq.length (raw session_id) <= 32 /\\ Seq.length (raw kem_ciphertext) > 0 /\\
       ~(raw server_random == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)) \\/
      rfc (server_hello_sound algs (Bertie_tls.Tls13formats.Handshake_data.hraw sh)
             server_random kem_ciphertext)) ==>
     rfc (server_hello_written algs (Bertie_tls.Tls13formats.Handshake_data.hraw sh)
            server_random session_id kem_ciphertext)"),
    _ => true.to_prop() })]
// The construction's length obligations needed rlimit 40 in `server_hello`
// before the split (run 4); the same option moves here with them.
#[hax_lib::fstar::options("--z3rlimit 100 --split_queries always")]
fn build_server_hello(
    algs: &Algorithms,
    server_random: Random,
    session_id: &Bytes,
    kem_ciphertext: &KemPk,
) -> Result<HandshakeData, TLSError> {
    let version = bytes2(3, 3);
    let legacy_session_id = encode_length_u8(session_id.as_raw())?;
    let ciphersuite = algs.ciphersuite()?;
    let compression_method = bytes1(0);
    let key_shares = server_key_shares(algs, kem_ciphertext.clone())?;
    let supported_version = server_supported_version(algs)?;
    let mut extensions = key_shares.concat(supported_version);
    if algs.psk_mode() {
        extensions = extensions.concat(server_pre_shared_key(algs)?);
    }
    let encoded_extensions = encode_length_u16(extensions)?;
    let body = bytes_concat!(
        version,
        server_random,
        legacy_session_id,
        ciphersuite,
        compression_method,
        encoded_extensions
    );
    let sh = HandshakeData::from_bytes(HandshakeType::ServerHello, &body)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_server_hello_built algs (Bertie_tls.Tls13formats.Handshake_data.hraw sh) (raw body)
           (Seq.empty #u8) (raw version) (raw server_random)
           (raw legacy_session_id) (raw session_id) (raw ciphersuite) (raw compression_method)
           (raw key_shares) (raw supported_version) (raw extensions) (raw encoded_extensions)
           (raw kem_ciphertext) server_random session_id kem_ciphertext"
    );
    Ok(sh)
}

/// Build the server hello message.
#[hax_lib::proverif::replace("")]
#[hax_lib::requires(server_random.len() == 32)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(sh) => {
        (match parse_server_hello(algs, &sh) {
            Result::Ok((sr,ct)) =>
                sr == server_random &&
                &ct == kem_ciphertext,
            _ => false
        }).to_prop().and(fstar!(
    "~(Bertie_tls.Tls13crypto.impl_5__psk_mode algs) ==>
       rfc (server_hello_written algs (Bertie_tls.Tls13formats.Handshake_data.hraw sh)
              server_random session_id kem_ciphertext)"))},
    _ => true.to_prop()})]
// The value contracts of encode_length_u16/bytes2 (P3a) enlarge this proof's
// queries; the defensive reparse needs more than the default resource limit.
#[hax_lib::fstar::options("--z3rlimit 40 --split_queries always")]
pub(crate) fn server_hello(
    algs: &Algorithms,
    server_random: Random,
    session_id: &Bytes,
    kem_ciphertext: &KemPk,
) -> Result<HandshakeData, TLSError> {
    // Copying values for defensive checking at end of function
    #[cfg(feature = "defensive")]
    let server_random_copy = server_random.clone();

    let sh = build_server_hello(algs, server_random, session_id, kem_ciphertext)?;

    // Defensively checking if the serialization is correct
    #[cfg(feature = "defensive")]
    {
        let (parsed_server_random, parsed_kem_ciphertext) = parse_server_hello(algs, &sh)?;
        check_eq(&parsed_server_random, &server_random_copy)?;
        check_eq(&parsed_kem_ciphertext, kem_ciphertext)?;
    }

    Ok(sh)
}

fn unsupported_cipher_alert() -> Result<(), TLSError> {
    Err(UNSUPPORTED_ALGORITHM)
}

fn invalid_compression_method_alert() -> Result<(), TLSError> {
    Err(DECODE_ERROR)
}

/// The ServerHello random that marks a HelloRetryRequest (RFC 8446 §4.1.3).
const HELLO_RETRY_REQUEST_RANDOM: [U8; 32] = [
    U8(0xcf),
    U8(0x21),
    U8(0xad),
    U8(0x74),
    U8(0xe5),
    U8(0x9a),
    U8(0x61),
    U8(0x11),
    U8(0xbe),
    U8(0x1d),
    U8(0x8c),
    U8(0x02),
    U8(0x1e),
    U8(0x65),
    U8(0xb8),
    U8(0x91),
    U8(0xc2),
    U8(0xa2),
    U8(0x11),
    U8(0x16),
    U8(0x7a),
    U8(0xbb),
    U8(0x8c),
    U8(0x5e),
    U8(0x07),
    U8(0x9e),
    U8(0x09),
    U8(0xe2),
    U8(0xc8),
    U8(0xa8),
    U8(0x33),
    U8(0x9c),
];

/// Bertie does not support HelloRetryRequest.
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// bertie's HelloRetryRequest Random is the spec's (RFC 8446:1753–1756).
let lemma_retry_random ()
  : Lemma ((v_HELLO_RETRY_REQUEST_RANDOM <: t_Slice u8) ==
           Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)
  = assert (Seq.equal (v_HELLO_RETRY_REQUEST_RANDOM <: t_Slice u8)
                      (Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM))
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("~(raw server_random == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM)"),
    _ => true.to_prop() })]
fn check_not_hello_retry_request(server_random: &Random) -> Result<(), TLSError> {
    #[cfg(hax)]
    hax_lib::fstar!("lemma_retry_random ()");
    if eq_slice(&HELLO_RETRY_REQUEST_RANDOM, server_random.as_raw()) {
        Err(UNSUPPORTED)
    } else {
        Ok(())
    }
}

#[cfg(bench)]
pub fn bench_parse_server_hello(
    algs: &Algorithms,
    server_hello: &HandshakeData,
) -> Result<(Random, KemPk), TLSError> {
    parse_server_hello(algs, server_hello)
}

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "(* marked as constructor *)
fun bertie_tls__tls13formats__server_hello(
      bertie_tls__tls13crypto__algorithm_types__t_Algorithms,
      bertie_tls__tls13utils__byte_types__t_Bytes,
      bertie_tls__tls13utils__byte_types__t_Bytes,
      bertie_tls__tls13utils__byte_types__t_Bytes
    )
    : bertie_tls__tls13formats__handshake_data__t_HandshakeData [data].




        reduc forall
   algs: $:{Algorithms},
   server_random: $:{Bytes},
   sid: $:{Bytes},
   gy: $:{Bytes};

   ${parse_server_hello}(
     algs,
     ${server_hello}(algs, server_random, sid, gy)
) = (server_random, gy)."
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
#push-options "--fuel 1 --z3rlimit 60 --split_queries always"
let lemma_server_hello_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m b: t_Slice u8) (sid: nat) (cs sr gy: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Seq.length m >= 4 /\ v (Seq.index m 0) == 2 /\
      65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4 /\
      b == Seq.slice m 4 (Seq.length m) /\
      Seq.length b >= 40 + sid /\
      v (Seq.index b 0) == 3 /\ v (Seq.index b 1) == 3 /\
      raw sr == Seq.slice b 2 34 /\
      ~(raw sr == Core_models.Array.impl_23__as_slice #u8 (mk_usize 32) Spec.v_RETRY_RANDOM) /\
      v (Seq.index b 34) == sid /\ sid <= 32 /\
      Bertie_tls.Tls13crypto.impl_5__ciphersuite algs == Core_models.Result.Result_Ok cs /\
      raw cs == Seq.slice b (35 + sid) (37 + sid) /\
      v (Seq.index b (37 + sid)) == 0 /\
      256 * v (Seq.index b (38 + sid)) + v (Seq.index b (39 + sid)) == Seq.length b - (40 + sid) /\
      (let list = Seq.slice b (40 + sid) (Seq.length b) in
       Spec.extensions_valid false list /\ ~(Spec.has_illegal_server_extension list) /\
       Spec.has list ext_supported_versions /\
       (match Spec.find list ext_supported_versions with
        | Core_models.Option.Option_Some d ->
          Seq.length d == 2 /\ v (Seq.index d 0) == 3 /\ v (Seq.index d 1) == 4
        | _ -> True) /\
       (match Spec.find list ext_key_share with
        | Core_models.Option.Option_Some d -> Seq.length d >= 4 /\ raw gy == Seq.slice d 4 (Seq.length d)
        | _ -> False)))
    (ensures rfc (server_hello_sound algs m sr gy))
  = let list = Seq.slice b (40 + sid) (Seq.length b) in
    let d43 = Spec.find list ext_supported_versions in
    assert (Core_models.Option.Option_Some? d43);
    let d = Core_models.Option.Option_Some?._0 d43 in
    assert (Seq.length d == 2);
    assert (v (Seq.index d 0) == 3);
    assert (v (Seq.index d 1) == 4);
    lemma_contains_tls13_pair d;
    let r = Seq.slice b (38 + sid) (Seq.length b) in
    assert (Seq.index r 0 == Seq.index b (38 + sid) /\ Seq.index r 1 == Seq.index b (39 + sid));
    lemma_uint16_value r;
    assert (Spec.exact_vector16 r);
    Seq.slice_slice b (38 + sid) (Seq.length b) 2 (Seq.length r);
    assert (Spec.body m == b);
    Spec.lemma_find_valid false list ext_supported_versions;
    Spec.lemma_find_valid false list ext_key_share;
    reveal_read_hello m;
    Spec.lemma_read_server_hello m sid;
    Spec.lemma_find_offers false list;
    lemma_retry_random ();
    let h = Core_models.Option.Option_Some?._0 (read_hello m) in
    assert (h.Spec.f_client == false);
    lemma_uint16_value b;
    assert (h.Spec.f_version == legacy_version);
    assert (Seq.length (Spec.vec h.Spec.f_compression) == 1);
    assert (v (Seq.index (Spec.vec h.Spec.f_compression) 0) == 0);
    assert (Spec.offers_tls13 false (Spec.vec h.Spec.f_extensions));
    assert (Spec.vec h.Spec.f_suites == raw cs);
    assert (raw sr == Spec.vec h.Spec.f_random);
    assert (~(Spec.has_illegal_server_extension (Spec.vec h.Spec.f_extensions)));
    assert (~(Spec.receiver_must_reject h));
    rfc_intro (server_hello_sound algs m sr gy)
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok((sr, gy)) => fstar!("rfc (server_hello_sound algs
                                      (Bertie_tls.Tls13formats.Handshake_data.hraw server_hello) sr gy)"),
    _ => true.to_prop() })]
// P3a M3: headroom after full-module measurement (peak above 40% of the limit).
#[hax_lib::fstar::options("--z3rlimit 40")]
pub(crate) fn parse_server_hello(
    algs: &Algorithms,
    server_hello: &HandshakeData,
) -> Result<(Random, KemPk), TLSError> {
    let HandshakeData(sh) = server_hello.as_handshake_message(HandshakeType::ServerHello)?;
    let ver = bytes2(3, 3);
    let cip = algs.ciphersuite()?;
    let comp = bytes1(0);
    let mut next = 0;
    (match check_eq_with_slice(ver.as_raw(), sh.as_raw(), next, next + 2) {
        Ok(_) => Ok(()),
        Err(_) => protocol_version_alert(),
    })?;
    next += 2;
    check(sh.len() >= next + 32)?;
    let srand = sh.slice_range(next..next + 32);
    check_not_hello_retry_request(&srand)?;
    next += 32;
    let sidlen = length_u8_encoded(sh.raw_slice(next..sh.len()))?;
    check(sidlen <= 32)?;
    next = next + 1 + sidlen;
    (match check_eq_with_slice(cip.as_raw(), sh.as_raw(), next, next + 2) {
        Ok(_) => Ok(()),
        Err(_) => unsupported_cipher_alert(),
    })?;
    next += 2;
    (match check_eq_with_slice(comp.as_raw(), sh.as_raw(), next, next + 1) {
        Ok(_) => Ok(()),
        Err(_) => invalid_compression_method_alert(),
    })?;
    next += 1;
    check(sh.len() >= next)?;
    check_length_encoding_u16(&sh.slice_range(next..sh.len()))?;
    next += 2;
    check(sh.len() >= next)?;
    let gy = check_server_extensions(algs, sh.raw_slice(next..sh.len()))?;
    // RFC 8446 §4.1.3: without supported_versions the server selects TLS 1.2,
    // which bertie never offers.
    (match check_extension_present(sh.raw_slice(next..sh.len()), 0x2b) {
        Ok(_) => Ok(()),
        Err(_) => protocol_version_alert(),
    })?;
    if let Some(gy) = gy {
        #[cfg(hax)]
        hax_lib::fstar!(
            "lemma_server_hello_sound algs (Bertie_tls.Tls13formats.Handshake_data.hraw server_hello)
               (raw sh) (v sidlen) cip srand gy"
        );
        Ok((srand, gy))
    } else {
        Err(MISSING_KEY_SHARE)
    }
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
// P3b M2: contracts relating the EncryptedExtensions, Certificate,
// CertificateVerify and Finished parsers and builders to the RFC 8446 spec
// readers in src/tls13formats/rfc8446_spec.rs.

/// What `parse_encrypted_extensions` establishes: the spec reads `m` as an
/// EncryptedExtensions that no receiver rule rejects.
[@@ "opaque_to_smt"]
let encrypted_extensions_sound (m: t_Slice u8) : prop =
  match Spec.read_encrypted_extensions m with
  | Core_models.Option.Option_Some e -> ~(Spec.encrypted_extensions_must_reject e)
  | _ -> False

/// What `encrypted_extensions` writes: a well-formed EncryptedExtensions with
/// no extensions.
[@@ "opaque_to_smt"]
let encrypted_extensions_written (m: t_Slice u8) : prop =
  match Spec.read_encrypted_extensions m with
  | Core_models.Option.Option_Some e ->
    Spec.encrypted_extensions_well_formed e /\ Seq.length (Spec.vec e.Spec.f_extensions) == 0
  | _ -> False

/// What `parse_server_certificate` establishes: the spec reads `m` as a
/// Certificate that no receiver rule rejects, and bertie returns the first
/// entry's cert_data (the end-entity certificate, RFC 8446:3615–3616).
[@@ "opaque_to_smt"]
let certificate_sound (m: t_Slice u8) (crt: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_certificate m with
  | Core_models.Option.Option_Some c ->
    ~(Spec.certificate_must_reject c) /\
    Spec.first_cert_data (Spec.vec c.Spec.f_entries) == Core_models.Option.Option_Some (raw crt)
  | _ -> False

/// What `server_certificate` writes: a well-formed Certificate holding one
/// entry, whose cert_data is `cert`, with no extensions (the 3-byte length,
/// the certificate and an empty 2-byte extension block fill the list).
[@@ "opaque_to_smt"]
let certificate_written (m: t_Slice u8) (cert: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_certificate m with
  | Core_models.Option.Option_Some c ->
    Spec.certificate_well_formed c /\
    Spec.first_cert_data (Spec.vec c.Spec.f_entries) == Core_models.Option.Option_Some (raw cert) /\
    Seq.length (Spec.vec c.Spec.f_entries) == Seq.length (raw cert) + 5
  | _ -> False

/// The CertificateVerify algorithm is bertie's configured SignatureScheme.
let cv_algorithm (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (a: usize) : prop =
  match Bertie_tls.Tls13crypto.impl_5__signature_algorithm algs with
  | Core_models.Result.Result_Ok sa -> Seq.length (raw sa) == 2 /\ a == Spec.uint16 (raw sa)
  | _ -> False

/// What `parse_certificate_verify` establishes: the spec reads `m` as a
/// CertificateVerify that no receiver rule rejects, with bertie's algorithm,
/// and bertie returns the spec's signature field (RSA-PSS; ML-DSA-65, whose
/// field is the 3309-byte signature, FIPS 204 Table 2), or what the DER
/// decoder reads from it (ECDSA, design 5; `decode_ecdsa_signature`'s
/// contracts say what that is).
[@@ "opaque_to_smt"]
let certificate_verify_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (sig: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_certificate_verify m with
  | Core_models.Option.Option_Some x ->
    let s = Spec.vec x.Spec.f_signature in
    ~(Spec.certificate_verify_must_reject x) /\ cv_algorithm algs x.Spec.f_algorithm /\
    (match algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature with
     | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_EcdsaSecp256r1Sha256 ->
       (match Bertie_tls.Der.decode_ecdsa_signature s with
        | Core_models.Result.Result_Ok d -> raw sig == Spec.vec d
        | _ -> False)
     | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_MlDsa65 ->
       raw sig == s /\ Seq.length s == 3309
     | _ -> raw sig == s)
  | _ -> False

/// What `certificate_verify` writes: a well-formed CertificateVerify with
/// bertie's algorithm whose signature field is the input (RSA-PSS; ML-DSA-65,
/// a 3309-byte signature) or its DER encoding (ECDSA, from a 64-byte r || s).
[@@ "opaque_to_smt"]
let certificate_verify_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (cv: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_certificate_verify m with
  | Core_models.Option.Option_Some x ->
    let s = Spec.vec x.Spec.f_signature in
    Spec.certificate_verify_well_formed x /\ cv_algorithm algs x.Spec.f_algorithm /\
    (match algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature with
     | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_EcdsaSecp256r1Sha256 ->
       Seq.length (raw cv) == 64 /\
       (match Bertie_tls.Der.encode_ecdsa_signature (raw cv) with
        | Core_models.Result.Result_Ok d -> s == Spec.vec d
        | _ -> False)
     | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_MlDsa65 ->
       Seq.length (raw cv) == 3309 /\ s == raw cv
     | _ -> s == raw cv)
  | _ -> False

/// What `parse_finished` establishes: the spec reads `m` as a Finished and
/// bertie returns its verify_data.
[@@ "opaque_to_smt"]
let finished_sound (m: t_Slice u8) (vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_finished m with
  | Core_models.Option.Option_Some f ->
    ~(Spec.finished_must_reject f) /\ raw vd == Spec.vec f.Spec.f_verify_data
  | _ -> False

/// What `finished` writes: a well-formed Finished whose verify_data is `vd`.
[@@ "opaque_to_smt"]
let finished_written (m: t_Slice u8) (vd: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match Spec.read_finished m with
  | Core_models.Option.Option_Some f ->
    Spec.finished_well_formed f /\ Spec.vec f.Spec.f_verify_data == raw vd
  | _ -> False
"#
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// A message with an EncryptedExtensions header and an empty extension list.
let lemma_encrypted_extensions_written (m: t_Slice u8)
  : Lemma (requires Spec.header m 8 /\ Seq.length m == 6 /\
                    v (Seq.index m 4) == 0 /\ v (Seq.index m 5) == 0)
          (ensures encrypted_extensions_written m)
  = reveal_opaque (`%encrypted_extensions_written) (encrypted_extensions_written m);
    let b = Spec.body m in
    assert (Seq.index b 0 == Seq.index m 4 /\ Seq.index b 1 == Seq.index m 5);
    Spec.lemma_empty_envelopes Spec.v_ENCRYPTED_EXTENSIONS (Seq.slice b 2 2);
    Spec.lemma_read_encrypted_extensions m
"#
    )
)]
#[cfg_attr(feature = "hax-pv", proverif::replace(""))]
#[hax_lib::ensures(|result| match result {
    Result::Ok(m) => fstar!("encrypted_extensions_written (Bertie_tls.Tls13formats.Handshake_data.hraw m)"),
    _ => true.to_prop() })]
pub(crate) fn encrypted_extensions(_algs: &Algorithms) -> Result<HandshakeData, TLSError> {
    // `from_bytes` writes the same bytes as the type byte concatenated with
    // the uint24-prefixed body, and its contract states the header.
    let enc_extensions_msg = HandshakeData::from_bytes(
        HandshakeType::EncryptedExtensions,
        &encode_length_u16(Bytes::new())?,
    )?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw enc_extensions_msg in
         lemma_encrypted_extensions_written m"
    );
    Ok(enc_extensions_msg)
}

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "
(* marked as constructor *)
fun ${encrypted_extensions}(bertie_tls__tls13crypto__algorithm_types__t_Algorithms
    )
    : bertie_tls__tls13formats__handshake_data__t_HandshakeData [data].


reduc forall algs: $:{Algorithms};

      ${parse_encrypted_extensions}(
        algs,
        ${encrypted_extensions}(algs)
      ) = ()."
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The facts `parse_encrypted_extensions` checks, as the spec reads them.
#push-options "--z3rlimit 40"
let lemma_encrypted_extensions_sound (m: t_Slice u8)
  : Lemma (requires Seq.length m >= 4 /\ v (Seq.index m 0) == 8 /\
            (let e = Seq.slice m 1 (Seq.length m) in
             65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) ==
               Seq.length e - 3 /\
             (let l = Seq.slice e 3 (Seq.length e) in
              Seq.length l >= 2 /\
              256 * v (Seq.index l 0) + v (Seq.index l 1) == Seq.length l - 2 /\
              Spec.envelopes_valid (Seq.slice l 2 (Seq.length l)) /\
              ~(Spec.has_illegal_extension Spec.v_ENCRYPTED_EXTENSIONS (Seq.slice l 2 (Seq.length l))))))
          (ensures encrypted_extensions_sound m)
  = reveal_opaque (`%encrypted_extensions_sound) (encrypted_extensions_sound m);
    let e = Seq.slice m 1 (Seq.length m) in
    let l = Seq.slice e 3 (Seq.length e) in
    Seq.slice_slice m 1 (Seq.length m) 3 (Seq.length e);
    assert (Spec.body m == l);
    assert (Seq.index e 0 == Seq.index m 1 /\ Seq.index e 1 == Seq.index m 2 /\
            Seq.index e 2 == Seq.index m 3);
    lemma_uint16_value l;
    Spec.lemma_read_encrypted_extensions m
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("encrypted_extensions_sound (Bertie_tls.Tls13formats.Handshake_data.hraw encrypted_extensions)"),
    _ => true.to_prop() })]
pub(crate) fn parse_encrypted_extensions(
    _algs: &Algorithms,
    encrypted_extensions: &HandshakeData,
) -> Result<(), TLSError> {
    let HandshakeData(encrypted_extension_bytes) = encrypted_extensions;
    let expected_handshake_type = bytes1(HandshakeType::EncryptedExtensions as u8);
    check_eq_with_slice(
        expected_handshake_type.as_raw(),
        encrypted_extension_bytes.as_raw(),
        0,
        1,
    )?;
    let extensions = encrypted_extension_bytes.raw_slice(1..encrypted_extension_bytes.len());
    check_length_encoding_u24(extensions)?;
    let list = &extensions[3..extensions.len()];
    check_length_encoding_u16_slice(list)?;
    check_encrypted_extensions(&list[2..list.len()])?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw encrypted_extensions in
         lemma_encrypted_extensions_sound m"
    );
    Ok(())
}

/// Check every extension in the EncryptedExtensions list `b` (RFC 8446 §4.3.1).
#[hax_lib::decreases(b.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.envelopes_valid b /\\
                             ~(Spec.has_illegal_extension Spec.v_ENCRYPTED_EXTENSIONS b)"),
    _ => true.to_prop() })]
fn check_encrypted_extensions(b: &[U8]) -> Result<(), TLSError> {
    if b.is_empty() {
        #[cfg(hax)]
        hax_lib::fstar!("Spec.lemma_empty_envelopes Spec.v_ENCRYPTED_EXTENSIONS b");
        Ok(())
    } else {
        let len = check_encrypted_extension(b)?;
        #[cfg(hax)]
        hax_lib::fstar!("Spec.lemma_envelopes_step Spec.v_ENCRYPTED_EXTENSIONS b");
        check_encrypted_extensions(&b[len..b.len()])
    }
}

/// Check the extension at the start of `b` and return its length. Of the
/// extensions bertie's ClientHello offers, RFC 8446 §4.2 allows only
/// server_name (empty, RFC 6066 §3) and supported_groups in EncryptedExtensions.
/// Every other type is forbidden there or was not offered.
#[hax_lib::ensures(|result| match result {
    Result::Ok(len) => (len >= 4 && len <= b.len()).to_prop().and(fstar!(
        "v len == 4 + 256 * v (Seq.index b 2) + v (Seq.index b 3) /\\
         ~(Spec.recognized_but_not_allowed Spec.v_ENCRYPTED_EXTENSIONS (Spec.uint16 b))")),
    _ => true.to_prop() })]
fn check_encrypted_extension(b: &[U8]) -> Result<usize, TLSError> {
    if b.len() < 4 {
        Err(parse_failed())
    } else {
        let len = length_u16_encoded(&b[2..b.len()])?;
        match (u8_value(b[0]) as u8, u8_value(b[1]) as u8) {
            (0, 0) => check(len == 0)?,
            (0, 0x0a) => check_named_group_list(&b[4..4 + len])?,
            _ => illegal_server_extension()?,
        }
        Ok(4 + len)
    }
}

/// Check that `b` is a NamedGroupList: `NamedGroup named_group_list<2..2^16-1>`.
#[allow(clippy::manual_is_multiple_of)]
fn check_named_group_list(b: &[U8]) -> Result<(), TLSError> {
    check_length_encoding_u16_slice(b)?;
    check(b.len() > 2 && b.len() % 2 == 0)
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The Certificate bytes `server_certificate` builds, read by the spec: an
/// empty request context, then a list holding `ec` (uint24 length and the
/// certificate) and `ext` (an empty extension block).
#push-options "--z3rlimit 80"
let lemma_certificate_written (m creq cwe ec ext: t_Slice u8)
    (cert: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Spec.header m 11 /\ Spec.body m == Seq.append creq cwe /\
      Seq.length creq == 1 /\ v (Seq.index creq 0) == 0 /\
      Seq.length cwe >= 3 /\
      65536 * v (Seq.index cwe 0) + 256 * v (Seq.index cwe 1) + v (Seq.index cwe 2) ==
        Seq.length cwe - 3 /\
      Seq.slice cwe 3 (Seq.length cwe) == Seq.append ec ext /\
      Seq.length ec >= 3 /\
      65536 * v (Seq.index ec 0) + 256 * v (Seq.index ec 1) + v (Seq.index ec 2) ==
        Seq.length ec - 3 /\
      Seq.slice ec 3 (Seq.length ec) == raw cert /\ Seq.length (raw cert) > 0 /\
      Seq.length ext == 2 /\ v (Seq.index ext 0) == 0 /\ v (Seq.index ext 1) == 0)
    (ensures certificate_written m cert)
  = reveal_opaque (`%certificate_written) (certificate_written m cert);
    let b = Spec.body m in
    let entries = Seq.append ec ext in
    let n = Seq.length (raw cert) in
    assert (Seq.index b 0 == Seq.index creq 0);
    assert (Seq.index b 1 == Seq.index cwe 0 /\ Seq.index b 2 == Seq.index cwe 1 /\
            Seq.index b 3 == Seq.index cwe 2);
    assert (Seq.equal (Seq.slice b 4 (Seq.length b)) entries);
    assert (Seq.equal (Seq.slice b 1 1) Seq.empty);
    assert (Seq.index entries 0 == Seq.index ec 0 /\ Seq.index entries 1 == Seq.index ec 1 /\
            Seq.index entries 2 == Seq.index ec 2);
    assert (Seq.index entries (3 + n) == Seq.index ext 0 /\
            Seq.index entries (4 + n) == Seq.index ext 1);
    let rest = Seq.slice entries (5 + n) (Seq.length entries) in
    assert (Seq.length rest == 0);
    Spec.lemma_every_entry_empty Spec.EntryRule_Envelopes rest;
    Spec.lemma_every_entry_empty Spec.EntryRule_Legal rest;
    Spec.lemma_every_entry_empty Spec.EntryRule_Unique rest;
    Spec.lemma_every_entry_step Spec.EntryRule_Envelopes entries;
    Spec.lemma_every_entry_step Spec.EntryRule_Legal entries;
    Spec.lemma_every_entry_step Spec.EntryRule_Unique entries;
    Spec.lemma_first_cert_data entries;
    assert (Seq.equal (Seq.slice entries 3 (3 + n)) (raw cert));
    Spec.lemma_read_certificate m 0
#pop-options
"#
    )
)]
#[hax_lib::proverif::replace("")]
#[hax_lib::ensures(|result| match result {
    Result::Ok(cert_msg) => (match parse_server_certificate(&cert_msg) {
            Result::Ok(ct) => &ct == cert,
            _ => false
        }).to_prop().and(fstar!("certificate_written (Bertie_tls.Tls13formats.Handshake_data.hraw cert_msg) cert")),
    _ => true.to_prop()})]
pub(crate) fn server_certificate(
    _algs: &Algorithms,
    cert: &Bytes,
) -> Result<HandshakeData, TLSError> {
    // RFC 8446 §4.4.2: opaque cert_data<1..2^24-1>.
    check(cert.len() > 0)?;
    let cert_request = encode_length_u8(&[])?;
    let encoded_cert = encode_length_u24(cert)?;
    let ext = encode_length_u16(Bytes::new())?;
    let cert_with_extension = encode_length_u24(&encoded_cert.concat(ext))?;
    let cert_msg = HandshakeData::from_bytes(
        HandshakeType::Certificate,
        &cert_request.concat(cert_with_extension),
    )?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw cert_msg in
         lemma_certificate_written m (raw cert_request) (raw cert_with_extension) (raw encoded_cert)
           (raw ext) cert"
    );

    // Defensively checking if the serialization is correct
    #[cfg(feature = "defensive")]
    {
        let parsed_cert = parse_server_certificate(&cert_msg)?;
        check_eq(&parsed_cert, cert)?;
    }

    Ok(cert_msg)
}

#[cfg(bench)]
pub fn bench_parse_server_certificate(certificate: &HandshakeData) -> Result<Bytes, TLSError> {
    parse_server_certificate(certificate)
}

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "
(* marked as constructor *)
fun bertie_tls__tls13formats__server_certificate(
      bertie_tls__tls13crypto__algorithm_types__t_Algorithms, bertie_tls__tls13utils__byte_types__t_Bytes
    )
    : bertie_tls__tls13formats__handshake_data__t_HandshakeData [data].


reduc forall
algs: $:{Algorithms},
cert: $:{Bytes};

  ${parse_server_certificate}(
     ${server_certificate}(algs, cert)
  ) = cert."
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The facts `parse_server_certificate` checks, as the spec reads them: a
/// `c`-byte request context, then a certificate_list of exactly its uint24
/// length whose entries all read without illegal extensions, and `crt` the
/// first entry's cert_data.
#push-options "--z3rlimit 60 --split_queries always"
let lemma_certificate_sound (m: t_Slice u8) (c: nat) (crt: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Spec.header m 11 /\
      (let b = Spec.body m in
       Seq.length b >= 1 + c /\ v (Seq.index b 0) == c /\
       (let list = Seq.slice b (1 + c) (Seq.length b) in
        Seq.length list >= 3 /\
        65536 * v (Seq.index list 0) + 256 * v (Seq.index list 1) + v (Seq.index list 2) ==
          Seq.length list - 3 /\
        (let e = Seq.slice b (4 + c) (Seq.length b) in
         Spec.every_entry Spec.EntryRule_Envelopes e /\ Spec.every_entry Spec.EntryRule_Legal e /\
         Seq.length e >= 3 /\
         (let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
          n <= Seq.length e - 3 /\ raw crt == Seq.slice b (7 + c) (7 + c + n))))))
    (ensures certificate_sound m crt)
  = reveal_opaque (`%certificate_sound) (certificate_sound m crt);
    let b = Spec.body m in
    let list = Seq.slice b (1 + c) (Seq.length b) in
    assert (Seq.index list 0 == Seq.index b (1 + c) /\ Seq.index list 1 == Seq.index b (2 + c) /\
            Seq.index list 2 == Seq.index b (3 + c));
    Spec.lemma_certificate_read_sound m c
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(crt) => fstar!("certificate_sound (Bertie_tls.Tls13formats.Handshake_data.hraw certificate) crt"),
    _ => true.to_prop() })]
pub(crate) fn parse_server_certificate(certificate: &HandshakeData) -> Result<Bytes, TLSError> {
    let HandshakeData(sc) = certificate.as_handshake_message(HandshakeType::Certificate)?;
    let mut next = 0;
    let creqlen = length_u8_encoded(sc.as_raw())?;
    next = next + 1 + creqlen;
    check_length_encoding_u24(sc.raw_slice(next..sc.len()))?;
    next += 3;
    check_certificate_entries(sc.raw_slice(next..sc.len()))?;
    let crtlen = length_u24_encoded(sc.raw_slice(next..sc.len()))?;
    next += 3;
    let crt = sc.slice_range(next..next + crtlen);
    #[cfg(hax)]
    hax_lib::fstar!(
        "assert (Spec.body (Bertie_tls.Tls13formats.Handshake_data.hraw certificate) == raw sc);
         lemma_certificate_sound (Bertie_tls.Tls13formats.Handshake_data.hraw certificate) (v creqlen) crt"
    );
    Ok(crt)
}

/// Check every CertificateEntry in the certificate_list `b` (RFC 8446 §4.4.2).
#[hax_lib::decreases(b.len().to_int())]
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => fstar!("Spec.every_entry Spec.EntryRule_Envelopes b /\\
                             Spec.every_entry Spec.EntryRule_Legal b"),
    _ => true.to_prop() })]
fn check_certificate_entries(b: &[U8]) -> Result<(), TLSError> {
    if b.is_empty() {
        #[cfg(hax)]
        hax_lib::fstar!(
            "Spec.lemma_every_entry_empty Spec.EntryRule_Envelopes b;
             Spec.lemma_every_entry_empty Spec.EntryRule_Legal b"
        );
        Ok(())
    } else {
        let len = check_certificate_entry(b)?;
        #[cfg(hax)]
        hax_lib::fstar!(
            "Spec.lemma_every_entry_step Spec.EntryRule_Envelopes b;
             Spec.lemma_every_entry_step Spec.EntryRule_Legal b"
        );
        check_certificate_entries(&b[len..b.len()])
    }
}

/// Check the CertificateEntry at the start of `b` and return its length:
/// `opaque cert_data<1..2^24-1>` and an extensions block.
#[hax_lib::ensures(|result| match result {
    Result::Ok(len) => (len >= 6 && len <= b.len()).to_prop().and(fstar!(
        "(let n = 65536 * v (Seq.index b 0) + 256 * v (Seq.index b 1) + v (Seq.index b 2) in
          n > 0 /\\ v len == 5 + n /\\
          v (Seq.index b (3 + n)) == 0 /\\ v (Seq.index b (4 + n)) == 0)")),
    _ => true.to_prop() })]
fn check_certificate_entry(b: &[U8]) -> Result<usize, TLSError> {
    let len = length_u24_encoded(b)?;
    if len == 0 {
        Err(parse_failed())
    } else {
        let extlen = length_u16_encoded(&b[3 + len..b.len()])?;
        check_certificate_entry_extensions(&b[5 + len..5 + len + extlen])?;
        Ok(5 + len + extlen)
    }
}

/// Check a CertificateEntry's extensions `b`. A server may only answer
/// status_request and signed_certificate_timestamp here (RFC 8446 §4.2), and
/// bertie's ClientHello offers neither, so the block must be empty. A first
/// envelope that does not fit is a grammar error; any other is rejected.
#[hax_lib::ensures(|result| match result {
    Result::Ok(_) => b.len() == 0,
    _ => true })]
fn check_certificate_entry_extensions(b: &[U8]) -> Result<(), TLSError> {
    if b.is_empty() {
        Ok(())
    } else if b.len() < 4 {
        Err(parse_failed())
    } else {
        length_u16_encoded(&b[2..b.len()])?;
        illegal_server_extension()
    }
}

/// ML-DSA-65 signature length in bytes (FIPS 204 Table 2). The
/// CertificateVerify signature field holds the signature raw
/// (draft-ietf-tls-mldsa-06 §3).
#[cfg(feature = "mldsa65")]
const MLDSA65_SIGNATURE_LEN: usize = 3309;

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The signature field `certificate_verify` writes for the input `cv`.
let cv_field_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (s: t_Slice u8) (cv: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature with
  | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_EcdsaSecp256r1Sha256 ->
    Seq.length (raw cv) == 64 /\
    (match Bertie_tls.Der.encode_ecdsa_signature (raw cv) with
     | Core_models.Result.Result_Ok d -> s == Spec.vec d
     | _ -> False)
  | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_MlDsa65 ->
    Seq.length (raw cv) == 3309 /\ s == raw cv
  | _ -> s == raw cv

/// The scheme code bytes `signature_algorithm` returns (its contract).
let scheme_code (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms) (r: t_Slice u8) : prop =
  Seq.length r == 2 /\
  (match algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature with
   | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_RsaPssRsaSha256 ->
     v (Seq.index r 0) == 8 /\ v (Seq.index r 1) == 4
   | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_EcdsaSecp256r1Sha256 ->
     v (Seq.index r 0) == 4 /\ v (Seq.index r 1) == 3
   | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_MlDsa65 ->
     v (Seq.index r 0) == 9 /\ v (Seq.index r 1) == 5
   | _ -> False)

/// The CertificateVerify bytes `certificate_verify` builds, read by the spec:
/// the scheme code `sa`, then the uint16-prefixed signature field.
#push-options "--z3rlimit 60"
let lemma_certificate_verify_written (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m enc: t_Slice u8) (sa sv cv: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Spec.header m 15 /\ Spec.body m == Seq.append (raw sa) enc /\
      Bertie_tls.Tls13crypto.impl_5__signature_algorithm algs == Core_models.Result.Result_Ok sa /\
      scheme_code algs (raw sa) /\ Seq.length enc >= 2 /\
      256 * v (Seq.index enc 0) + v (Seq.index enc 1) == Seq.length enc - 2 /\
      Seq.slice enc 2 (Seq.length enc) == raw sv /\ cv_field_written algs (raw sv) cv)
    (ensures certificate_verify_written algs m cv)
  = reveal_opaque (`%certificate_verify_written) (certificate_verify_written algs m cv);
    let b = Spec.body m in
    assert (Seq.length (raw sa) == 2);
    assert (Seq.index b 0 == Seq.index (raw sa) 0 /\ Seq.index b 1 == Seq.index (raw sa) 1);
    assert (Seq.index b 2 == Seq.index enc 0 /\ Seq.index b 3 == Seq.index enc 1);
    assert (Seq.equal (Seq.slice b 4 (Seq.length b)) (raw sv));
    lemma_uint16_value (raw sa);
    Spec.lemma_read_certificate_verify m
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(cert_verify_msg) => (match parse_certificate_verify(algs, &cert_verify_msg) {
            Result::Ok(sig) => &sig == cv,
            _ => false
        }).to_prop().and(fstar!("certificate_verify_written algs (Bertie_tls.Tls13formats.Handshake_data.hraw cert_verify_msg) cv")),
    Result::Err(e) => fstar!("algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature ==
                                Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_ED25519 ==>
                              e == Bertie_tls.Tls13utils.v_UNSUPPORTED_ALGORITHM")})]
// P3b M2: within this module F* gives the solver the body of
// `parse_certificate_verify` (extracted earlier), which the defensive reparse
// calls. With it, the postcondition fails at the module default rlimit; the
// same function with the parser abstract verifies at 15. As for P3a's
// `client_hello`: one query per obligation and a raised limit.
#[hax_lib::fstar::options("--z3rlimit 150 --split_queries always")]
#[hax_lib::proverif::replace("")]
pub(crate) fn certificate_verify(algs: &Algorithms, cv: &Bytes) -> Result<HandshakeData, TLSError> {
    let sv = (match algs.signature {
        SignatureScheme::RsaPssRsaSha256 => Ok(cv.clone()),
        SignatureScheme::EcdsaSecp256r1Sha256 => {
            let raw = cv.declassify();
            if raw.len() != der::RAW_SIGNATURE_LEN {
                Err(parse_failed())
            } else {
                match der::encode_ecdsa_signature(raw.as_slice()) {
                    // `from_slice` rather than `From`: F* callers do not see
                    // the postconditions of trait implementations.
                    Ok(der_sig) => Ok(Bytes::from_slice(der_sig.as_slice())),
                    Err(e) => Err(e),
                }
            }
        }
        #[cfg(feature = "mldsa65")]
        SignatureScheme::MlDsa65 => {
            if cv.len() == MLDSA65_SIGNATURE_LEN {
                Ok(cv.clone())
            } else {
                Err(INVALID_SIGNATURE)
            }
        }
        SignatureScheme::ED25519 => Err(UNSUPPORTED_ALGORITHM),
    })?;
    #[cfg(hax)]
    hax_lib::fstar!("assert (cv_field_written algs (raw sv) cv)");

    let sa = algs.signature_algorithm()?;
    let enc = encode_length_u16(sv)?;
    let sig = sa.concat(enc);
    let cert_verify_msg = HandshakeData::from_bytes(HandshakeType::CertificateVerify, &sig)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw cert_verify_msg in
         lemma_certificate_verify_written algs m (raw enc) sa sv cv"
    );

    // Defensively checking if the serialization is correct
    #[cfg(feature = "defensive")]
    {
        let parsed_cert_verify = parse_certificate_verify(algs, &cert_verify_msg)?;
        check_eq(&parsed_cert_verify, cv)?;
    }

    Ok(cert_verify_msg)
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The signature value `parse_certificate_verify` returns for the field `s`.
let cv_value_read (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (s: t_Slice u8) (sig: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : prop =
  match algs.Bertie_tls.Tls13crypto.Algorithm_types.f_signature with
  | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_EcdsaSecp256r1Sha256 ->
    (match Bertie_tls.Der.decode_ecdsa_signature s with
     | Core_models.Result.Result_Ok d -> raw sig == Spec.vec d
     | _ -> False)
  | Bertie_tls.Tls13crypto.Algorithm_types.SignatureScheme_MlDsa65 ->
    raw sig == s /\ Seq.length s == 3309
  | _ -> raw sig == s

/// The facts `parse_certificate_verify` checks, as the spec reads them.
#push-options "--z3rlimit 60"
let lemma_certificate_verify_sound (algs: Bertie_tls.Tls13crypto.Algorithm_types.t_Algorithms)
    (m: t_Slice u8) (sa sig: Bertie_tls.Tls13utils.Byte_types.t_Bytes)
  : Lemma
    (requires
      Spec.header m 15 /\
      (let b = Spec.body m in
       Seq.length b >= 4 /\
       Bertie_tls.Tls13crypto.impl_5__signature_algorithm algs == Core_models.Result.Result_Ok sa /\
       Seq.length (raw sa) == 2 /\ raw sa == Seq.slice b 0 2 /\
       (let r = Seq.slice b 2 (Seq.length b) in
        256 * v (Seq.index r 0) + v (Seq.index r 1) == Seq.length r - 2) /\
       cv_value_read algs (Seq.slice b 4 (Seq.length b)) sig))
    (ensures certificate_verify_sound algs m sig)
  = reveal_opaque (`%certificate_verify_sound) (certificate_verify_sound algs m sig);
    let b = Spec.body m in
    let r = Seq.slice b 2 (Seq.length b) in
    assert (Seq.index r 0 == Seq.index b 2 /\ Seq.index r 1 == Seq.index b 3);
    assert (Seq.index (raw sa) 0 == Seq.index b 0 /\ Seq.index (raw sa) 1 == Seq.index b 1);
    lemma_uint16_value (raw sa);
    Spec.lemma_read_certificate_verify m
#pop-options
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(sig) => fstar!("certificate_verify_sound algs (Bertie_tls.Tls13formats.Handshake_data.hraw certificate_verify) sig"),
    _ => true.to_prop() })]
#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "
(* marked as constructor *)
fun bertie_tls__tls13formats__certificate_verify(
      bertie_tls__tls13crypto__algorithm_types__t_Algorithms, bertie_tls__tls13utils__byte_types__t_Bytes
    )
    : bertie_tls__tls13formats__handshake_data__t_HandshakeData [data].


reduc forall
algs: $:{Algorithms},
cert: $:{Bytes};

      ${parse_certificate_verify}(
        algs,${certificate_verify}(algs, cert)
      ) = cert."
    )
)]
pub(crate) fn parse_certificate_verify(
    algs: &Algorithms,
    certificate_verify: &HandshakeData,
) -> Result<Bytes, TLSError> {
    let HandshakeData(cv) =
        certificate_verify.as_handshake_message(HandshakeType::CertificateVerify)?;
    let sa = algs.signature_algorithm()?;
    check_eq_with_slice(sa.as_raw(), cv.as_raw(), 0, 2)?;
    check_length_encoding_u16(&cv.slice_range(2..cv.len()))?;
    // The field, not `algs.signature()`: F* callers see only the contracts
    // of other modules' functions, and the getter has none.
    let result = match algs.signature {
        SignatureScheme::EcdsaSecp256r1Sha256 => {
            let der_sig = cv.slice_range(4..cv.len()).declassify();
            match der::decode_ecdsa_signature(der_sig.as_slice()) {
                // `from_slice` rather than `From`: F* callers do not see the
                // postconditions of trait implementations.
                Ok(raw) => Ok(Bytes::from_slice(raw.as_slice())),
                Err(e) => Err(e),
            }
        }
        SignatureScheme::RsaPssRsaSha256 => Ok(cv.slice_range(4..cv.len())),
        #[cfg(feature = "mldsa65")]
        SignatureScheme::MlDsa65 => {
            if cv.len() - 4 == MLDSA65_SIGNATURE_LEN {
                Ok(cv.slice_range(4..cv.len()))
            } else {
                Err(INVALID_SIGNATURE)
            }
        }
        SignatureScheme::ED25519 => {
            if cv.len() - 4 == 64 {
                Ok(cv.slice_range(4..cv.len()))
            } else {
                Err(INVALID_SIGNATURE)
            }
        }
    };
    #[cfg(hax)]
    hax_lib::fstar!(
        "match result with
         | Core_models.Result.Result_Ok sig ->
           assert (Spec.body (Bertie_tls.Tls13formats.Handshake_data.hraw certificate_verify) == raw cv);
           lemma_certificate_verify_sound algs
             (Bertie_tls.Tls13formats.Handshake_data.hraw certificate_verify) sa sig
         | _ -> ()"
    );
    result
}

#[hax_lib::proverif::replace("")]
#[hax_lib::ensures(|result| match result {
    Result::Ok(finished_msg) => (match parse_finished(&finished_msg) {
            Result::Ok(parsed_vd) => &parsed_vd == vd,
            _ => false
        }).to_prop().and(fstar!("finished_written (Bertie_tls.Tls13formats.Handshake_data.hraw finished_msg) vd")),
    _ => true.to_prop()})]
pub(crate) fn finished(vd: &Bytes) -> Result<HandshakeData, TLSError> {
    let finished_msg = HandshakeData::from_bytes(HandshakeType::Finished, vd)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw finished_msg in
         Spec.lemma_read_finished m;
         reveal_opaque (`%finished_written) (finished_written m vd)"
    );

    // Defensively checking if the serialization is correct
    #[cfg(feature = "defensive")]
    {
        let parsed_verify_data = parse_finished(&finished_msg)?;
        check_eq(&parsed_verify_data, vd)?;
    }

    Ok(finished_msg)
}

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "
(* marked as constructor *)
fun bertie_tls__tls13formats__finished(bertie_tls__tls13utils__byte_types__t_Bytes)
    : bertie_tls__tls13formats__handshake_data__t_HandshakeData [data].


reduc forall
  vd: $:{Bytes};

   ${parse_finished}(
     ${finished}(vd)
) = vd.
    "
    )
)]
#[hax_lib::ensures(|result| match result {
    Result::Ok(vd) => fstar!("finished_sound (Bertie_tls.Tls13formats.Handshake_data.hraw finished) vd"),
    _ => true.to_prop() })]
pub(crate) fn parse_finished(finished: &HandshakeData) -> Result<Bytes, TLSError> {
    let HandshakeData(fin) = finished.as_handshake_message(HandshakeType::Finished)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "let m = Bertie_tls.Tls13formats.Handshake_data.hraw finished in
         Spec.lemma_read_finished m;
         reveal_opaque (`%finished_sound) (finished_sound m fin)"
    );
    Ok(fin)
}

// XXX: Unused -> remove?

// fn session_ticket(_algs: &Algorithms, tkt: &Bytes) -> Result<HandshakeData, TLSError> {
//     let lifetime = U32::from(172800).as_be_bytes();
//     let age = U32::from(9999).as_be_bytes();
//     let nonce = encode_length_u8(&bytes1(1))?;
//     let stkt = encode_length_u16(tkt)?;
//     let grease_ext = bytes2(0x5a, 0x5a).concat(&encode_length_u16(&Bytes::new())?);
//     let ext = encode_length_u16(&grease_ext)?;
//     handshake_message(
//         HandshakeType::NewSessionTicket,
//         &lifetime
//             .concat(&age)
//             .concat(&nonce)
//             .concat(&stkt)
//             .concat(&ext),
//     )
// }

// fn parse_session_ticket(_algs: &Algorithms, tkt: &HandshakeData) -> Result<(U32, Bytes), TLSError> {
//     let HandshakeData(tkt) = as_handshake_message(HandshakeType::NewSessionTicket, tkt)?;
//     let lifetime = U32::from_be_bytes(&tkt.slice_range(0..4))?;
//     let age = U32::from_be_bytes(&tkt.slice_range(4..8))?;
//     let nonce_len = length_u8_encoded(&tkt.slice_range(8..tkt.len()))?;
//     let stkt_len = length_u16_encoded(&tkt.slice_range(9 + nonce_len..tkt.len()))?;
//     let stkt = tkt.slice_range(11 + nonce_len..11 + nonce_len + stkt_len);
//     check_length_encoding_u16(&tkt.slice_range(11 + nonce_len + stkt_len..tkt.len()))?;
//     Ok((lifetime + age, stkt))
// }

/* Record Layer Serialization and Parsing */

#[hax_lib::attributes]
impl ContentType {
    /// Get the [`ContentType`] from the `u8` representation.
    #[hax_lib::ensures(|result| match result {
        Result::Ok(ct) => fstar!("Bertie_tls.Tls13formats.Wire_types.t_ContentType_cast_to_repr ct == t"),
        _ => true.to_prop()
    })]
    pub fn try_from_u8(t: u8) -> Result<Self, TLSError> {
        match t {
            20 => Ok(ContentType::ChangeCipherSpec),
            21 => Ok(ContentType::Alert),
            22 => Ok(ContentType::Handshake),
            23 => Ok(ContentType::ApplicationData),
            _ => Err(parse_failed()),
        }
    }
}

#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
// P4: the plaintext record functions against the RFC 8446 §5.1 spec in
// src/tls13formats/rfc8446_record_spec.rs (extracted, test/hax only).
module RSpec = Bertie_tls.Tls13formats.Rfc8446_record_spec

/// `r` is exactly one well-formed handshake TLSPlaintext (RFC 8446:4384–4405)
/// carrying `fragment`. Opaque to the solver; `reveal_opaque` to use it.
[@@ "opaque_to_smt"]
let handshake_record_written (fragment r: t_Slice u8) : prop =
  match RSpec.read_plaintext r with
  | Core_models.Option.Option_Some (p, n) ->
    v n == Seq.length r /\ p.RSpec.f_content_type == RSpec.v_HANDSHAKE /\
    RSpec.vec p.RSpec.f_fragment == fragment /\ RSpec.plaintext_well_formed p == true
  | _ -> False

/// The spec reads a handshake TLSPlaintext at the start of `r` that no
/// receiver rule rejects (RFC 8446:4320–4322,4402–4405), with `fragment`,
/// consuming `n` bytes. Opaque to the solver; `reveal_opaque` to use it.
[@@ "opaque_to_smt"]
let handshake_record_read (r: t_Slice u8) (fragment: t_Slice u8) (n: usize) : prop =
  match RSpec.read_plaintext r with
  | Core_models.Option.Option_Some (p, m) ->
    m == n /\ RSpec.plaintext_must_reject p == false /\
    p.RSpec.f_content_type == RSpec.v_HANDSHAKE /\ RSpec.vec p.RSpec.f_fragment == fragment
  | _ -> False
"#
    )
)]
#[hax_lib::ensures(|result| match result {
                            Result::Ok(d) => (p.0.len() < 65536 && d.len() == 5 + p.0.len()).to_prop().and(fstar!(
                                "handshake_record_written (Bertie_tls.Tls13formats.Handshake_data.hraw p) (raw d)")),
                            _ => true.to_prop()})]
pub(crate) fn handshake_record(p: HandshakeData) -> Result<Bytes, TLSError> {
    // RFC 8446:4350–4351. bertie does not fragment handshake messages, so a
    // message over the record limit is an error.
    check(p.0.len() > 0)?;
    check_plaintext_length(p.0.len())?;
    let ty = bytes1(ContentType::Handshake as u8);
    let ver = bytes2(3, 3);
    let fragment = encode_length_u16(p.0)?;
    let record = ty.concat(ver).concat(fragment);
    #[cfg(hax)]
    hax_lib::fstar!(
        "let r = raw record in
         assert (Seq.index r 0 == Seq.index (raw ty) 0);
         assert (Seq.index r 1 == mk_u8 3 /\\ Seq.index r 2 == mk_u8 3);
         assert (Seq.index r 3 == Seq.index (raw fragment) 0);
         assert (Seq.index r 4 == Seq.index (raw fragment) 1);
         assert (Seq.equal (Seq.slice r 5 (Seq.length r))
                           (Seq.slice (raw fragment) 2 (Seq.length (raw fragment))));
         RSpec.lemma_read_plaintext r;
         reveal_opaque (`%handshake_record_written)
           (handshake_record_written (Bertie_tls.Tls13formats.Handshake_data.hraw p) r)"
    );
    Ok(record)
}

/// RFC 8446:4402–4405: TLSPlaintext.length must not exceed 2^14.
#[hax_lib::ensures(|result| match result {
    Result::Ok(()) => len <= 16384,
    _ => true
})]
fn check_plaintext_length(len: usize) -> Result<(), TLSError> {
    if len <= 16384 {
        Ok(())
    } else {
        Err(PAYLOAD_TOO_LONG)
    }
}

#[hax_lib::ensures(|result| result.is_err())]
fn protocol_version_alert() -> Result<(), TLSError> {
    Result::<(), TLSError>::Err(PROTOCOL_VERSION_ALERT)
}

#[hax_lib::ensures(|result| result.is_err())]
fn application_data_instead_of_handshake() -> Result<(), TLSError> {
    Result::<(), TLSError>::Err(APPLICATION_DATA_INSTEAD_OF_HANDSHAKE)
}

#[hax_lib::ensures(|result| match result {
    Result::Ok((hd, n)) => fstar!("handshake_record_read (raw p) (Bertie_tls.Tls13formats.Handshake_data.hraw hd) n"),
    _ => true.to_prop()
})]
pub(crate) fn check_handshake_record(p: &Bytes) -> Result<(HandshakeData, usize), TLSError> {
    if p.len() < 5 {
        Err(parse_failed())
    } else {
        let ty = bytes1(ContentType::Handshake as u8);
        let ver = bytes2(3, 3);
        match check_eq(&ty, &p.slice_range(0..1)) {
            Ok(_) => (),
            Err(_) => application_data_instead_of_handshake()?,
        };
        match check_eq(&ver, &p.slice_range(1..3)) {
            Ok(_) => (),
            Err(_) => protocol_version_alert()?,
        };
        let len = length_u16_encoded(&p[3..p.len()])?;
        check_plaintext_length(len)?;
        let consumed = 5 + len;
        let fragment = p.slice_range(5..consumed);
        #[cfg(hax)]
        hax_lib::fstar!(
            "RSpec.lemma_read_plaintext (raw p);
             reveal_opaque (`%handshake_record_read)
               (handshake_record_read (raw p) (raw fragment) consumed)"
        );
        Ok((HandshakeData(fragment), consumed))
    }
}

#[hax_lib::ensures(|result| match result {
    Result::Ok(hd) => fstar!("handshake_record_read (raw p) (Bertie_tls.Tls13formats.Handshake_data.hraw hd) (Bertie_tls.Tls13utils.impl_17__len p)"),
    _ => true.to_prop()
})]
pub(crate) fn get_handshake_record(p: &Bytes) -> Result<HandshakeData, TLSError> {
    let (hd, len) = check_handshake_record(p)?;
    if len == p.len() {
        Ok(hd)
    } else {
        Err(parse_failed())
    }
}

/// Incremental Transcript Construction
/// For simplicity, we store the full transcript, but an internal Digest state would suffice.
pub(crate) struct Transcript {
    hash_algorithm: HashAlgorithm,
    transcript: HandshakeData,
}

#[hax_lib::attributes]
impl Transcript {
    #[hax_lib::ensures(|result| fstar!("result.f_hash_algorithm == hash_algorithm /\\
        Seq.length (Bertie_tls.Tls13formats.Handshake_data.hraw result.f_transcript) == 0"))]
    pub(crate) fn new(hash_algorithm: HashAlgorithm) -> Self {
        Self {
            hash_algorithm,
            transcript: HandshakeData(Bytes::new()),
        }
    }

    /// Add the [`HandshakeData`] `msg` to this transcript.
    #[cfg_attr(
        feature = "hax-pv",
        proverif::replace_body(
            "let bertie_tls__tls13formats__Transcript(  (* XXX: hand-insert *)
            hash_algorithm: $:{HashAlgorithm},
            old_handshake_data: $:{HandshakeData}
        ) = self in
    bertie_tls__tls13formats__Transcript(  (* XXX: hand-insert *)
        hash_algorithm,
        ${HandshakeData}(
            ${handshake_data::to_bytes_inner}(
                ${HandshakeData::concat}(
                    ${self.transcript},
                    msg
                )
            )
        )
    )"
        )
    )]
    #[hax_lib::ensures(|result| match result {
        Result::Ok(t) => fstar!("t.f_hash_algorithm == self.f_hash_algorithm /\\
            Bertie_tls.Tls13formats.Handshake_data.hraw t.f_transcript ==
              Seq.append (Bertie_tls.Tls13formats.Handshake_data.hraw self.f_transcript)
                         (Bertie_tls.Tls13formats.Handshake_data.hraw msg)"),
        _ => true.to_prop() })]
    pub(crate) fn add(mut self, msg: &HandshakeData) -> Result<Self, TLSError> {
        self.transcript = self.transcript.concat(msg)?;
        Ok(self)
    }

    /// Get the hash of this transcript
    #[hax_lib::ensures(|result| match result {
        Result::Ok(th) => fstar!("Bertie_tls.Tls13crypto.hash self.f_hash_algorithm
            self.f_transcript._0 == Core_models.Result.Result_Ok th"),
        _ => true.to_prop() })]
    pub(crate) fn transcript_hash(&self) -> Result<Digest, TLSError> {
        let th = hash(&self.hash_algorithm, &self.transcript.0)?;
        Ok(th)
    }

    /// Get the hash of this transcript without the client hello
    #[hax_lib::pv_constructor]
    #[hax_lib::requires(trunc_len <= client_hello.len())]
    pub(crate) fn transcript_hash_without_client_hello(
        &self,
        client_hello: &HandshakeData,
        trunc_len: usize,
    ) -> Result<Digest, TLSError> {
        if trunc_len > usize::MAX - self.transcript.len() {
            return Err(PAYLOAD_TOO_LONG);
        }
        // let Transcript(ha, HandshakeData(tx)) = tx;
        let HandshakeData(ch) = client_hello;
        hash(
            &self.hash_algorithm,
            &self
                .transcript
                .0
                .clone()
                .concat(client_hello.0.slice_range(0..trunc_len)),
        )
    }
}

/// The transcript bytes, for the P5 handshake audit (tests only).
#[cfg(all(
    test,
    feature = "client",
    feature = "sha256",
    feature = "chacha20poly1305",
    feature = "x25519",
    feature = "ecdsa-p256",
    feature = "rsa"
))]
impl Transcript {
    pub(crate) fn bytes(&self) -> crate::std::vec::Vec<u8> {
        self.transcript.0.declassify()
    }
}

#[cfg(test)]
mod psk_tests {
    use super::*;
    use crate::tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;

    #[test]
    fn client_hello_refuses_psk() {
        let mut algorithms = SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;
        algorithms.psk_mode = true;
        let result = client_hello(
            &algorithms,
            [0; 32].into(),
            &[1; 32].into(),
            &b"example.com".into(),
            &Some(b"ticket".into()),
        );
        assert!(matches!(result, Err(UNSUPPORTED_ALGORITHM)));
    }
}

#[cfg(all(test, feature = "sha256"))]
mod bounds_tests {
    use super::*;
    use crate::tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;

    #[test]
    fn binder_update_checks_source_length() {
        let algs = SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519;
        let original = Bytes::from_slice(&[1; 40]);
        let binder = Bytes::from_slice(&[7; 32]);
        let updated = set_client_hello_binder(
            &algs,
            &Some(binder.clone()),
            HandshakeData(original.clone()),
            Some(8),
        )
        .unwrap();
        assert_eq!(updated.to_bytes(), original.update_slice(8, &binder, 0, 32));
        assert!(matches!(
            set_client_hello_binder(
                &algs,
                &Some(Bytes::zeroes(31)),
                HandshakeData(original.clone()),
                Some(8),
            ),
            Err(PARSE_FAILED)
        ));
        assert!(matches!(
            set_client_hello_binder(
                &algs,
                &Some(binder),
                HandshakeData(original.clone()),
                Some(9),
            ),
            Err(PARSE_FAILED)
        ));
        assert_eq!(
            set_client_hello_binder(&algs, &None, HandshakeData(original.clone()), None,)
                .unwrap()
                .to_bytes(),
            original
        );
    }

    #[test]
    fn truncated_transcript_preserves_valid_input() {
        let first = HandshakeData(Bytes::zeroes(8));
        let hello = HandshakeData(Bytes::zeroes(40));
        let tx = Transcript::new(HashAlgorithm::SHA256).add(&first).unwrap();
        for trunc_len in [0, 8, 40] {
            let expected = hash(
                &HashAlgorithm::SHA256,
                &first
                    .to_bytes()
                    .concat(hello.to_bytes().slice_range(0..trunc_len)),
            )
            .unwrap();
            assert_eq!(
                tx.transcript_hash_without_client_hello(&hello, trunc_len)
                    .unwrap(),
                expected
            );
        }
    }
}

#[cfg(test)]
mod rfc8446_builder_tests {
    use super::rfc8446_spec as spec;
    use super::*;
    use crate::tls13crypto::SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519 as ALGS;

    /// Each builder produces what its F* contract states (P3a M2), checked
    /// here at run time against the spec reader.
    #[test]
    fn builders_produce_single_spec_extensions() {
        let name = build_server_name(&Bytes::from_slice(b"server"))
            .unwrap()
            .declassify();
        assert!(spec::single_extension(true, 0, &name));
        assert_eq!(spec::host_name(&name[4..]), b"server");
        // RFC 6066 §3 HostName<1..>: the contract is conditional on a name.
        let empty = build_server_name(&Bytes::new()).unwrap().declassify();
        assert!(!spec::single_extension(true, 0, &empty));

        let versions = supported_versions().unwrap().declassify();
        assert!(spec::single_extension(true, 43, &versions));
        assert!(spec::offers_tls13(true, &versions));
        let version = server_supported_version(&ALGS).unwrap().declassify();
        assert!(spec::single_extension(false, 43, &version));
        assert!(spec::offers_tls13(false, &version));

        let groups = supported_groups(&ALGS).unwrap().declassify();
        assert!(spec::single_extension(true, 10, &groups));
        let schemes = signature_algorithms(&ALGS).unwrap().declassify();
        assert!(spec::single_extension(true, 13, &schemes));

        let gx = Bytes::from_slice(&[7; 32]);
        let shares = key_shares(&ALGS, gx.clone()).unwrap().declassify();
        assert!(spec::single_extension(true, 51, &shares));
        assert_eq!(
            spec::client_share(&shares[6..], 0x001d),
            Some(&[7u8; 32][..])
        );
        let share = server_key_shares(&ALGS, gx).unwrap().declassify();
        assert!(spec::single_extension(false, 51, &share));
        assert_eq!(&share[8..], &[7u8; 32][..]);
    }
}

#[cfg(all(test, feature = "mldsa65"))]
mod mldsa65_certificate_verify_tests {
    use super::rfc8446_spec as spec;
    use super::*;
    use crate::tls13crypto::{AeadAlgorithm, KemScheme};
    use std::{vec, vec::Vec};

    const MLDSA65: Algorithms = Algorithms {
        hash: HashAlgorithm::SHA256,
        aead: AeadAlgorithm::Chacha20Poly1305,
        signature: SignatureScheme::MlDsa65,
        kem: KemScheme::X25519,
        psk_mode: false,
        zero_rtt: false,
    };

    fn signature(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// A CertificateVerify for mldsa65 (0x0905) whose signature field is `sig`.
    fn wire(sig: &[u8]) -> Vec<u8> {
        let body_len = 4 + sig.len();
        let mut m = vec![15, 0, (body_len >> 8) as u8, body_len as u8, 0x09, 0x05];
        m.extend_from_slice(&[(sig.len() >> 8) as u8, sig.len() as u8]);
        m.extend_from_slice(sig);
        m
    }

    fn parse(m: &[u8]) -> Result<Bytes, TLSError> {
        parse_certificate_verify(&MLDSA65, &HandshakeData::from(Bytes::from_slice(m)))
    }

    #[test]
    fn round_trip_writes_the_signature_raw() {
        let sig = signature(MLDSA65_SIGNATURE_LEN);
        let msg = certificate_verify(&MLDSA65, &Bytes::from_slice(&sig)).unwrap();
        let bytes = msg.to_bytes().declassify();
        assert_eq!(bytes, wire(&sig));
        let m = spec::read_certificate_verify(&bytes).expect("spec reads the CV");
        assert!(spec::certificate_verify_well_formed(&m));
        assert!(!spec::certificate_verify_must_reject(&m));
        assert_eq!((m.algorithm, m.signature), (0x0905, sig.clone()));
        assert_eq!(parse(&bytes).unwrap().declassify(), sig);
    }

    #[test]
    fn signatures_of_the_wrong_length_are_rejected() {
        for len in [MLDSA65_SIGNATURE_LEN - 1, MLDSA65_SIGNATURE_LEN + 1] {
            let sig = signature(len);
            assert_eq!(
                certificate_verify(&MLDSA65, &Bytes::from_slice(&sig)).err(),
                Some(INVALID_SIGNATURE)
            );
            // The spec reads the message; only the ML-DSA-65 length check
            // rejects it.
            assert!(spec::read_certificate_verify(&wire(&sig)).is_some());
            assert_eq!(parse(&wire(&sig)).err(), Some(INVALID_SIGNATURE));
        }
    }

    #[test]
    fn another_scheme_code_is_rejected() {
        let mut m = wire(&signature(MLDSA65_SIGNATURE_LEN));
        m[4..6].copy_from_slice(&[0x04, 0x03]);
        assert!(parse(&m).is_err());
    }
}
