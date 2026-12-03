//! Full (EC)DHE TLS 1.3 only. PSK (41), early data (42), and cookie (44)
//! are outside the domain because PSK, 0-RTT and HRR are disabled.
//! miTLS citations refer to src/parsers/MiTLS.Parsers.rfc at 9a75fa8c.
//! LowParse.Spec.Base.fst:17,34,81 motivates exact consumption and uniqueness.
//! Every successful read partitions its input into fields; the raw extension
//! list is retained and validated, including unrecognized types and order.
//!
//! Three predicates, following the P3a sender/receiver split:
//! - `read` returning `None`: the bytes do not parse under the RFC 8446
//!   grammar. RFC 8446:4739–4743 obliges the receiver to reject these.
//! - `receiver_must_reject`: rules where the RFC text tells the receiver to
//!   abort, each cited by line.
//! - `well_formed`: the full sender grammar, used for serializer correctness.
//!
//! `in_domain` restricts claims to bertie's enabled mode (full (EC)DHE TLS 1.3
//! handshake; no PSK, 0-RTT or HRR).
//!
//! Every list is read by structural recursion, never by a loop: the pinned
//! hax F* library models loops with early exit as an uninterpreted
//! `while_loop_return`, which no contract could be proved against.

use crate::std::vec::Vec;
#[cfg(hax)]
use hax_lib::ToInt;

pub(crate) struct Hello {
    pub(crate) client: bool,
    pub(crate) version: usize,
    pub(crate) random: Vec<u8>,
    pub(crate) session: Vec<u8>,
    pub(crate) suites: Vec<u8>,
    pub(crate) compression: Vec<u8>,
    /// The `extensions` vector content, validated by `extensions_valid`.
    pub(crate) extensions: Vec<u8>,
}

/// Big-endian uint16 at the start of `b`.
#[hax_lib::requires(b.len() >= 2)]
pub(crate) fn uint16(b: &[u8]) -> usize {
    256 * b[0] as usize + b[1] as usize
}

/// Big-endian uint24 at the start of `b`.
#[hax_lib::requires(b.len() >= 3)]
pub(crate) fn uint24(b: &[u8]) -> usize {
    65536 * b[0] as usize + 256 * b[1] as usize + b[2] as usize
}

/// `b` is exactly a vector with a one-byte length (RFC 8446:785–797).
pub(crate) fn exact_vector8(b: &[u8]) -> bool {
    !b.is_empty() && b[0] as usize == b.len() - 1
}

/// `b` is exactly a vector with a two-byte length (RFC 8446:785–797).
pub(crate) fn exact_vector16(b: &[u8]) -> bool {
    b.len() >= 2 && uint16(b) == b.len() - 2
}

// RFC 8446:2672–2675 KeyShareEntry, client_shares<0..2^16-1> (2699).
// miTLS:454–519 corrected to one opaque vector key_exchange<1..2^16-1>.
// `entries` holds only KeyShareEntry values.
#[hax_lib::decreases(entries.len().to_int())]
pub(crate) fn client_shares_valid(entries: &[u8]) -> bool {
    if entries.is_empty() {
        true
    } else if entries.len() < 4 {
        false
    } else {
        let n = uint16(&entries[2..entries.len()]);
        if n == 0 || n > entries.len() - 4 {
            false
        } else {
            client_shares_valid(&entries[4 + n..entries.len()])
        }
    }
}

/// The key_exchange of the first entry for `group` in a valid client_shares
/// list (RFC 8446:2684–2706).
#[hax_lib::decreases(entries.len().to_int())]
pub(crate) fn client_share(entries: &[u8], group: usize) -> Option<&[u8]> {
    if entries.len() < 4 {
        None
    } else {
        let n = uint16(&entries[2..entries.len()]);
        if n > entries.len() - 4 {
            None
        } else if uint16(entries) == group {
            Some(&entries[4..4 + n])
        } else {
            client_share(&entries[4 + n..entries.len()], group)
        }
    }
}

/// A single KeyShareEntry filling `data` exactly (ServerHello key_share,
/// RFC 8446:2713–2718).
pub(crate) fn server_share_valid(data: &[u8]) -> bool {
    data.len() > 4 && exact_vector16(&data[2..data.len()])
}

/// RFC 6066 §3: ServerNameList holding exactly one host_name (NameType 0),
/// HostName<1..2^16-1>. The only defined NameType is host_name.
pub(crate) fn server_name_valid(data: &[u8]) -> bool {
    exact_vector16(data) && data.len() > 5 && data[2] == 0 && exact_vector16(&data[3..data.len()])
}

/// The host_name of a valid server_name extension body.
pub(crate) fn host_name(data: &[u8]) -> &[u8] {
    if data.len() > 5 {
        &data[5..data.len()]
    } else {
        &data[0..0]
    }
}

/// A list of two-byte values, read by `vector8` or `vector16`, with at least
/// one value (RFC 8446:2140, 2341, 2628).
#[allow(clippy::manual_is_multiple_of)]
pub(crate) fn non_empty_pairs(values: &[u8]) -> bool {
    !values.is_empty() && values.len() % 2 == 0
}

// RFC 8446:1916–1919,2137–2145,2341,2628,2699,2759,2878.
// miTLS:564–641 corrected to bound unknown data only once.
pub(crate) fn extension_body(client: bool, kind: usize, data: &[u8]) -> bool {
    match (client, kind) {
        (true, 0) => server_name_valid(data),
        // supported_groups, signature_algorithms: <2..2^16-1> of uint16.
        (true, 10) | (true, 13) => exact_vector16(data) && non_empty_pairs(&data[2..data.len()]),
        // supported_versions (CH): versions<2..254>.
        (true, 43) => exact_vector8(data) && non_empty_pairs(&data[1..data.len()]),
        // psk_key_exchange_modes: ke_modes<1..255>.
        (true, 45) => exact_vector8(data) && data.len() > 1,
        // supported_versions (SH): selected_version.
        (false, 43) => data.len() == 2,
        (true, 51) => exact_vector16(data) && client_shares_valid(&data[2..data.len()]),
        (false, 51) => server_share_valid(data),
        _ => true,
    }
}

/// `list` is a sequence of Extension values (RFC 8446:1914–1919), each with
/// exactly its declared extension_data<0..2^16-1> and a valid body.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn extensions_valid(client: bool, list: &[u8]) -> bool {
    if list.is_empty() {
        true
    } else if list.len() < 4 {
        false
    } else {
        let n = uint16(&list[2..list.len()]);
        n <= list.len() - 4
            && extension_body(client, uint16(list), &list[4..4 + n])
            && extensions_valid(client, &list[4 + n..list.len()])
    }
}

/// `b` is exactly one Extension (RFC 8446:1914–1919) of type `kind` with a
/// valid body: what a builder of that extension must produce.
pub(crate) fn single_extension(client: bool, kind: usize, b: &[u8]) -> bool {
    b.len() >= 4
        && uint16(b) == kind
        && exact_vector16(&b[2..b.len()])
        && extension_body(client, kind, &b[4..b.len()])
}

/// The body of the first extension of type `kind` in `list`.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn find(list: &[u8], kind: usize) -> Option<&[u8]> {
    if list.len() < 4 {
        None
    } else {
        let n = uint16(&list[2..list.len()]);
        if n > list.len() - 4 {
            None
        } else if uint16(list) == kind {
            Some(&list[4..4 + n])
        } else {
            find(&list[4 + n..list.len()], kind)
        }
    }
}

/// `list` holds an extension of type `kind`.
pub(crate) fn has(list: &[u8], kind: usize) -> bool {
    find(list, kind).is_some()
}

/// A versions list (two bytes each) contains TLS 1.3, 0x0304.
#[hax_lib::decreases(versions.len().to_int())]
pub(crate) fn contains_tls13(versions: &[u8]) -> bool {
    if versions.len() < 2 {
        false
    } else {
        (versions[0] == 3 && versions[1] == 4) || contains_tls13(&versions[2..versions.len()])
    }
}

// RFC 8446:5773–5776: some supported_versions extension offers (CH) or
// selects (SH) TLS 1.3.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn offers_tls13(client: bool, list: &[u8]) -> bool {
    if list.len() < 4 {
        false
    } else {
        let n = uint16(&list[2..list.len()]);
        if n > list.len() - 4 {
            false
        } else {
            let data = &list[4..4 + n];
            let versions = if client && !data.is_empty() {
                &data[1..data.len()]
            } else {
                data
            };
            (uint16(list) == 43 && contains_tls13(versions))
                || offers_tls13(client, &list[4 + n..list.len()])
        }
    }
}

// RFC 8446:1364–1384 (Handshake), 1545–1553 (ClientHello), 1694–1702
// (ServerHello), 1914–1919 (Extension). miTLS:1154–1173,1232–1273.
pub(crate) fn read(bytes: &[u8]) -> Option<Hello> {
    if bytes.len() < 4 || uint24(&bytes[1..bytes.len()]) != bytes.len() - 4 {
        return None;
    }
    let client = match bytes[0] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let body = &bytes[4..bytes.len()];
    // legacy_version, random[32], legacy_session_id length.
    if body.len() < 35 {
        return None;
    }
    let version = uint16(body);
    let random = &body[2..34];
    // RFC 8446:1549,1698: legacy_session_id<0..32>.
    let sid_len = body[34] as usize;
    if sid_len > 32 || sid_len > body.len() - 35 {
        return None;
    }
    let session = &body[35..35 + sid_len];
    let rest = &body[35 + sid_len..body.len()];
    let (suites, rest) = if client {
        // RFC 8446:1550: CipherSuite cipher_suites<2..2^16-2>.
        if rest.len() < 2 {
            return None;
        }
        let n = uint16(rest);
        if n > rest.len() - 2 || !non_empty_pairs(&rest[2..2 + n]) {
            return None;
        }
        (&rest[2..2 + n], &rest[2 + n..rest.len()])
    } else {
        if rest.len() < 2 {
            return None;
        }
        (&rest[0..2], &rest[2..rest.len()])
    };
    let (compression, rest) = if client {
        // RFC 8446:1551: legacy_compression_methods<1..2^8-1>.
        if rest.is_empty() {
            return None;
        }
        let n = rest[0] as usize;
        if n == 0 || n > rest.len() - 1 {
            return None;
        }
        (&rest[1..1 + n], &rest[1 + n..rest.len()])
    } else {
        if rest.is_empty() {
            return None;
        }
        (&rest[0..1], &rest[1..rest.len()])
    };
    // RFC 8446:1552,1701: extensions<8..2^16-1> (CH), <6..2^16-1> (SH).
    if !exact_vector16(rest) {
        return None;
    }
    let list = &rest[2..rest.len()];
    if list.len() < if client { 8 } else { 6 } || !extensions_valid(client, list) {
        return None;
    }
    Some(Hello {
        client,
        version,
        random: random.to_vec(),
        session: session.to_vec(),
        suites: suites.to_vec(),
        compression: compression.to_vec(),
        extensions: list.to_vec(),
    })
}

// RFC 8446:1753–1756, the HelloRetryRequest special Random.
pub(crate) const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

// The enabled full TLS 1.3 handshake. Version negotiation with earlier
// protocols and PSK/0-RTT are separate domains; HRR is handled by
// `receiver_must_reject` (RFC 8446:1760–1762 makes it a receiver rule).
pub(crate) fn in_domain(h: &Hello) -> bool {
    let list = h.extensions.as_slice();
    offers_tls13(h.client, list) && !has(list, 41) && !has(list, 42) && !has(list, 44)
}

// Extension types bertie recognizes: the arms of check_extension and
// check_server_extension in src/tls13formats.rs. RFC 8446:1997–2001 binds the
// receiver only for extensions it recognizes. Of these, the table at
// RFC 8446:2007–2052 allows only 41, 43 and 51 in a ServerHello; all are
// allowed in a ClientHello.
pub(crate) fn recognized_but_not_for_server_hello(kind: usize) -> bool {
    kind == 0 || kind == 10 || kind == 13 || kind == 45
}

/// `list` holds an extension that RFC 8446:1997–2001 forbids in a ServerHello.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn has_illegal_server_extension(list: &[u8]) -> bool {
    if list.len() < 4 {
        false
    } else {
        let n = uint16(&list[2..list.len()]);
        if n > list.len() - 4 {
            false
        } else {
            recognized_but_not_for_server_hello(uint16(list))
                || has_illegal_server_extension(&list[4 + n..list.len()])
        }
    }
}

// Rules where RFC 8446 tells the receiver of one hello to abort. Structural
// decoding failures (`read` returning None) come first, RFC 8446:4739–4743.
pub(crate) fn receiver_must_reject(h: &Hello) -> bool {
    let list = h.extensions.as_slice();
    // RFC 8446:7879–7883: abort on legacy_version 0x0300.
    if h.version == 0x0300 {
        return true;
    }
    if !h.client {
        // RFC 8446:1760–1762: a server_hello with the HRR Random is an HRR.
        return h.random.as_slice() == RETRY_RANDOM.as_slice()
            || has_illegal_server_extension(list);
    }
    if !offers_tls13(true, list) {
        return false;
    }
    // RFC 8446:1631–1636: a TLS 1.3 ClientHello with compression other than
    // the single null method MUST be aborted.
    // RFC 8446:5778–5790: without pre_shared_key, signature_algorithms and
    // supported_groups are required, and supported_groups iff key_share.
    !(h.compression.len() == 1 && h.compression[0] == 0)
        || (!has(list, 41) && !(has(list, 13) && has(list, 10)))
        || has(list, 10) != has(list, 51)
}

/// No extension type appears twice in `list` (RFC 8446:2083–2084).
#[hax_lib::decreases(list.len().to_int())]
fn unique_extension_types(list: &[u8]) -> bool {
    if list.len() < 4 {
        true
    } else {
        let n = uint16(&list[2..list.len()]);
        if n > list.len() - 4 {
            true
        } else {
            let rest = &list[4 + n..list.len()];
            !has(rest, uint16(list)) && unique_extension_types(rest)
        }
    }
}

// Sender grammar: RFC 8446:1547,1696 (legacy_version 0x0303), 1700,1733
// (SH legacy_compression_method 0), 1745–1748 (SH supported_versions and
// key_share), 2083–2084 (one extension per type).
#[cfg_attr(hax, hax_lib::fstar::after(r#"
// Proof lemmas about the reader (F* only; no executable code). They let the
// M3 contracts in src/tls13formats.rs use `read` without unfolding it.

/// The bytes of a `Vec<u8>` field of `Hello`.
let vec (x: Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global) : t_Slice u8 = x._0

let lemma_to_vec (s: t_Slice u8)
  : Lemma (vec (Alloc.Slice.impl__to_vec #u8 s) == s)
    [SMTPat (Alloc.Slice.impl__to_vec #u8 s)]
  = Seq.append_empty_l s

/// The Handshake header (RFC 8446:1364–1384): type `t`, uint24 body length.
let header (m: t_Slice u8) (t: nat) : prop =
  Seq.length m >= 4 /\ v (Seq.index m 0) == t /\
  65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4

let body (m: t_Slice u8{Seq.length m >= 4}) : t_Slice u8 = Seq.slice m 4 (Seq.length m)

/// A ServerHello body `b` (RFC 8446:1694–1702) whose session id has `sid`
/// bytes, up to the extension list.
let server_hello_shape (b: t_Slice u8) (sid: nat) : prop =
  Seq.length b >= 40 + sid /\ v (Seq.index b 34) == sid /\ sid <= 32 /\
  exact_vector16 (Seq.slice b (38 + sid) (Seq.length b))

let server_hello_list (b: t_Slice u8) (sid: nat{Seq.length b >= 40 + sid}) : t_Slice u8 =
  Seq.slice b (40 + sid) (Seq.length b)

let server_hello_fields (b: t_Slice u8) (sid: nat{Seq.length b >= 40 + sid}) (h: t_Hello) : prop =
  h.f_client == false /\ h.f_version == uint16 b /\
  vec h.f_random == Seq.slice b 2 34 /\
  vec h.f_session == Seq.slice b 35 (35 + sid) /\
  vec h.f_suites == Seq.slice b (35 + sid) (37 + sid) /\
  vec h.f_compression == Seq.slice b (37 + sid) (38 + sid) /\
  vec h.f_extensions == server_hello_list b sid

/// `read` on a ServerHello of this shape: it succeeds exactly when the
/// extension list is valid and has the minimum length.
#push-options "--z3rlimit 60"
let lemma_read_server_hello (m: t_Slice u8) (sid: nat)
  : Lemma (requires header m 2 /\ server_hello_shape (body m) sid)
          (ensures (let list = server_hello_list (body m) sid in
                    match read m with
                    | Core_models.Option.Option_Some h ->
                      server_hello_fields (body m) sid h /\
                      Seq.length list >= 6 /\ extensions_valid false list
                    | _ -> ~(Seq.length list >= 6 /\ extensions_valid false list)))
  = let b = body m in
    let rest = Seq.slice b (35 + sid) (Seq.length b) in
    let rest1 = Seq.slice rest 2 (Seq.length rest) in
    let rest2 = Seq.slice rest1 1 (Seq.length rest1) in
    Seq.slice_slice b (35 + sid) (Seq.length b) 0 2;
    Seq.slice_slice b (35 + sid) (Seq.length b) 2 (Seq.length rest);
    Seq.slice_slice b (37 + sid) (Seq.length b) 0 1;
    Seq.slice_slice b (37 + sid) (Seq.length b) 1 (Seq.length rest1);
    Seq.slice_slice b (38 + sid) (Seq.length b) 2 (Seq.length rest2);
    Seq.slice_slice m 4 (Seq.length m) 0 3;
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 0 == Seq.index m 1);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 1 == Seq.index m 2);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 2 == Seq.index m 3)
#pop-options

/// `read` rejects a session id longer than 32 bytes (RFC 8446:1549,1698).
#push-options "--z3rlimit 30"
let lemma_read_session_bound (m: t_Slice u8) (t: nat)
  : Lemma (requires header m t /\ Seq.length m >= 39)
          (ensures Core_models.Option.Option_Some? (read m) ==> v (Seq.index (body m) 34) <= 32)
  = Seq.slice_slice m 4 (Seq.length m) 0 3;
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 0 == Seq.index m 1);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 1 == Seq.index m 2);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 2 == Seq.index m 3)
#pop-options

/// A ClientHello body `b` (RFC 8446:1545–1553) with a `sid`-byte session
/// id, `n` bytes of cipher suites and one compression method, up to the
/// extension list.
let client_hello_shape (b: t_Slice u8) (sid n: nat) : prop =
  Seq.length b >= 41 + sid + n /\ v (Seq.index b 34) == sid /\ sid <= 32 /\
  256 * v (Seq.index b (35 + sid)) + v (Seq.index b (36 + sid)) == n /\
  non_empty_pairs (Seq.slice b (37 + sid) (37 + sid + n)) /\
  v (Seq.index b (37 + sid + n)) == 1 /\
  exact_vector16 (Seq.slice b (39 + sid + n) (Seq.length b))

let client_hello_list (b: t_Slice u8) (sid n: nat{Seq.length b >= 41 + sid + n}) : t_Slice u8 =
  Seq.slice b (41 + sid + n) (Seq.length b)

let client_hello_fields (b: t_Slice u8) (sid n: nat{Seq.length b >= 41 + sid + n}) (h: t_Hello) : prop =
  h.f_client == true /\ h.f_version == uint16 b /\
  vec h.f_random == Seq.slice b 2 34 /\
  vec h.f_session == Seq.slice b 35 (35 + sid) /\
  vec h.f_suites == Seq.slice b (37 + sid) (37 + sid + n) /\
  vec h.f_compression == Seq.slice b (38 + sid + n) (39 + sid + n) /\
  vec h.f_extensions == client_hello_list b sid n

/// `read` on a ClientHello of this shape: it succeeds exactly when the
/// extension list is valid and has the minimum length.
#push-options "--z3rlimit 80"
let lemma_read_client_hello (m: t_Slice u8) (sid n: nat)
  : Lemma (requires header m 1 /\ client_hello_shape (body m) sid n)
          (ensures (let list = client_hello_list (body m) sid n in
                    match read m with
                    | Core_models.Option.Option_Some h ->
                      client_hello_fields (body m) sid n h /\
                      Seq.length list >= 8 /\ extensions_valid true list
                    | _ -> ~(Seq.length list >= 8 /\ extensions_valid true list)))
  = let b = body m in
    let s = 35 + sid in
    let rest = Seq.slice b s (Seq.length b) in
    let rest1 = Seq.slice rest (2 + n) (Seq.length rest) in
    let rest2 = Seq.slice rest1 2 (Seq.length rest1) in
    Seq.slice_slice b s (Seq.length b) 2 (2 + n);
    Seq.slice_slice b s (Seq.length b) (2 + n) (Seq.length rest);
    Seq.slice_slice b (s + 2 + n) (Seq.length b) 1 2;
    Seq.slice_slice b (s + 2 + n) (Seq.length b) 2 (Seq.length rest1);
    Seq.slice_slice b (s + 4 + n) (Seq.length b) 2 (Seq.length rest2);
    assert (Seq.index rest 0 == Seq.index b s /\ Seq.index rest 1 == Seq.index b (s + 1));
    assert (Seq.index rest1 0 == Seq.index b (s + 2 + n));
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 0 == Seq.index m 1);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 1 == Seq.index m 2);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 2 == Seq.index m 3);
    // Each value `read` computes on this shape, in the extraction's own terms and
    // order. Without these steps the postcondition needed F*'s implicit query
    // splitting on x86_64 and failed with aarch64 builds of the same F*/Z3.
    let open Core_models.Ops.Range in
    let len_m = Core_models.Slice.impl__len #u8 m in
    let hdr = m.[ { f_start = mk_usize 1; f_end = len_m } <: t_Range usize ] in
    assert (v (uint24 hdr) == Seq.length m - 4);
    let b' = m.[ { f_start = mk_usize 4; f_end = len_m } <: t_Range usize ] in
    assert (b' == b);
    let sid_len:usize = cast (b'.[ mk_usize 34 ] <: u8) <: usize in
    assert (v sid_len == sid);
    let r = b'.[ { f_start = mk_usize 35 +! sid_len; f_end = Core_models.Slice.impl__len #u8 b' }
                 <: t_Range usize ] in
    assert (r == rest);
    let n' = uint16 r in
    assert (v n' == n);
    let suites = r.[ { f_start = mk_usize 2; f_end = mk_usize 2 +! n' } <: t_Range usize ] in
    assert (suites == Seq.slice b (37 + sid) (37 + sid + n));
    let r1 = r.[ { f_start = mk_usize 2 +! n'; f_end = Core_models.Slice.impl__len #u8 r }
                 <: t_Range usize ] in
    assert (r1 == rest1);
    let c:usize = cast (r1.[ mk_usize 0 ] <: u8) <: usize in
    assert (v c == 1);
    let compression = r1.[ { f_start = mk_usize 1; f_end = mk_usize 1 +! c } <: t_Range usize ] in
    assert (compression == Seq.slice b (38 + sid + n) (39 + sid + n));
    let r2 = r1.[ { f_start = mk_usize 1 +! c; f_end = Core_models.Slice.impl__len #u8 r1 }
                  <: t_Range usize ] in
    assert (r2 == rest2);
    let list = r2.[ { f_start = mk_usize 2; f_end = Core_models.Slice.impl__len #u8 r2 }
                    <: t_Range usize ] in
    assert (list == client_hello_list b sid n)
#pop-options

#push-options "--fuel 1 --z3rlimit 30"
/// The first extension of type `k` in a valid list has a valid body.
let rec lemma_find_valid (c: bool) (list: t_Slice u8) (k: usize)
  : Lemma (requires extensions_valid c list)
          (ensures (match find list k with
                    | Core_models.Option.Option_Some d ->
                      Seq.length list >= 4 + Seq.length d /\ extension_body c k d
                    | _ -> True))
          (decreases Seq.length list)
  = if Seq.length list < 4 then ()
    else begin
      let n = uint16 (Seq.slice list 2 (Seq.length list)) in
      if v n > Seq.length list - 4 then ()
      else if uint16 list = k then ()
      else lemma_find_valid c (Seq.slice list (4 + v n) (Seq.length list)) k
    end

/// A list holding extensions of two different types has at least 8 bytes.
let rec lemma_two_kinds (list: t_Slice u8) (k1 k2: usize)
  : Lemma (requires has list k1 /\ has list k2 /\ k1 <> k2)
          (ensures Seq.length list >= 8)
          (decreases Seq.length list)
  = let n = uint16 (Seq.slice list 2 (Seq.length list)) in
    let rest = Seq.slice list (4 + v n) (Seq.length list) in
    if uint16 list = k1 then assert (has rest k2)
    else if uint16 list = k2 then assert (has rest k1)
    else lemma_two_kinds rest k1 k2

/// The versions a supported_versions body `d` lists: CH vector or SH value.
let versions (c: bool) (d: t_Slice u8) : t_Slice u8 =
  if c && Seq.length d > 0 then Seq.slice d 1 (Seq.length d) else d

/// The first supported_versions extension listing TLS 1.3 makes the hello offer it.
let rec lemma_find_offers (c: bool) (list: t_Slice u8)
  : Lemma (requires (match find list (mk_usize 43) with
                     | Core_models.Option.Option_Some d -> contains_tls13 (versions c d)
                     | _ -> False))
          (ensures offers_tls13 c list)
          (decreases Seq.length list)
  = let n = uint16 (Seq.slice list 2 (Seq.length list)) in
    if uint16 list = mk_usize 43 then ()
    else lemma_find_offers c (Seq.slice list (4 + v n) (Seq.length list))

/// The key_exchange found for a group in a valid client_shares list is not
/// empty (KeyShareEntry key_exchange<1..2^16-1>, RFC 8446:2674).
let rec lemma_client_share_nonempty (entries: t_Slice u8) (g: usize)
  : Lemma (requires client_shares_valid entries)
          (ensures (match client_share entries g with
                    | Core_models.Option.Option_Some x -> Seq.length x > 0
                    | _ -> True))
          (decreases Seq.length entries)
  = if Seq.length entries < 4 then ()
    else begin
      let n = uint16 (Seq.slice entries 2 (Seq.length entries)) in
      if v n > Seq.length entries - 4 then ()
      else if uint16 entries = g then ()
      else lemma_client_share_nonempty (Seq.slice entries (4 + v n) (Seq.length entries)) g
    end

/// 0x0304 at an aligned position of a versions list.
let rec lemma_contains_tls13_at (vs: t_Slice u8) (j: nat)
  : Lemma (requires 2 * (j + 1) <= Seq.length vs /\
                    v (Seq.index vs (2 * j)) == 3 /\ v (Seq.index vs (2 * j + 1)) == 4)
          (ensures contains_tls13 vs)
          (decreases j)
  = if j = 0 then () else lemma_contains_tls13_at (Seq.slice vs 2 (Seq.length vs)) (j - 1)
#pop-options

/// `e` is one Extension envelope (RFC 8446:1914–1919) of type `k`: type,
/// then exactly its extension_data<0..2^16-1>. With a valid body this is
/// `single_extension`.
let envelope (k: usize) (e: t_Slice u8) : prop =
  Seq.length e >= 4 /\ uint16 e == k /\ exact_vector16 (Seq.slice e 2 (Seq.length e))

let lemma_single_envelope (c: bool) (k: usize) (e: t_Slice u8)
  : Lemma (single_extension c k e <==>
           (envelope k e /\ extension_body c k (Seq.slice e 4 (Seq.length e))))
  = ()

#push-options "--fuel 1 --z3rlimit 40"
/// One extension envelope `e` of type `k` in front of `rest`.
let lemma_cons_extension (c: bool) (k: usize) (e rest: t_Slice u8)
  : Lemma (requires envelope k e /\ Seq.length e + Seq.length rest <= max_usize)
          (ensures (let l = Seq.append e rest in
                    let d = Seq.slice e 4 (Seq.length e) in
                    (extensions_valid c l <==> (extension_body c k d /\ extensions_valid c rest)) /\
                    (forall (j: usize). find l j ==
                       (if j = k then Core_models.Option.Option_Some d else find rest j)) /\
                    (offers_tls13 c l <==>
                       ((k = mk_usize 43 /\ contains_tls13 (versions c d)) \/ offers_tls13 c rest)) /\
                    (has_illegal_server_extension l <==>
                       (recognized_but_not_for_server_hello k \/ has_illegal_server_extension rest)) /\
                    (unique_extension_types l <==> (~(has rest k) /\ unique_extension_types rest))))
  = let l = Seq.append e rest in
    let n = Seq.length e - 4 in
    assert (Seq.index l 0 == Seq.index e 0 /\ Seq.index l 1 == Seq.index e 1);
    assert (Seq.index l 2 == Seq.index e 2 /\ Seq.index l 3 == Seq.index e 3);
    assert (Seq.equal (Seq.slice l 4 (4 + n)) (Seq.slice e 4 (Seq.length e)));
    assert (Seq.equal (Seq.slice l (4 + n) (Seq.length l)) rest);
    assert (v (uint16 (Seq.slice l 2 (Seq.length l))) == n);
    assert (uint16 l == k)
#pop-options

#push-options "--fuel 1"
let lemma_empty_list (c: bool) (l: t_Slice u8)
  : Lemma (requires Seq.length l == 0)
          (ensures extensions_valid c l /\ unique_extension_types l /\
                   ~(offers_tls13 c l) /\ ~(has_illegal_server_extension l) /\
                   (forall (j: usize). find l j == Core_models.Option.Option_None))
  = ()
#pop-options
"#))]
pub(crate) fn well_formed(h: &Hello) -> bool {
    let list = h.extensions.as_slice();
    in_domain(h)
        && !receiver_must_reject(h)
        && h.version == 0x0303
        && (h.client || (h.compression.len() == 1 && h.compression[0] == 0 && has(list, 51)))
        && unique_extension_types(list)
}

// ---- P3b: EncryptedExtensions, Certificate, CertificateVerify, Finished ----
//
// The server authenticates with an X.509 certificate (the default type,
// RFC 8446:3612–3614,3707–3708); no client authentication, PSK or 0-RTT.
// Out of scope: CertificateRequest and the client's Certificate and
// CertificateVerify (no client auth), NewSessionTicket, KeyUpdate,
// EndOfEarlyData, RawPublicKey certificates (RFC 7250), and the contents of
// OCSP/SCT CertificateEntry extensions (read as opaque Extension envelopes).
//
// State-dependent, not checked here: EncryptedExtensions and Certificate
// extensions answer ones the client offered (RFC 8446:1988–1992,3604–3605);
// the CertificateVerify algorithm was offered in signature_algorithms
// (3901–3904) and matches the certificate key (3911–3912); the signature
// verifies (3931–3937); verify_data has Hash.length bytes and the right value
// (3951–3953,3993); certificate chain validation (3783–3785).

/// Handshake message types of the messages read below (RFC 8446:1351–1364).
pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const CERTIFICATE: u8 = 11;
pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const FINISHED: u8 = 20;

/// The body of a handshake message of type `msg_type` whose uint24 length is
/// exactly the body length (RFC 8446:1364–1384).
pub(crate) fn handshake_body(bytes: &[u8], msg_type: u8) -> Option<&[u8]> {
    if bytes.len() < 4 || bytes[0] != msg_type || uint24(&bytes[1..bytes.len()]) != bytes.len() - 4
    {
        None
    } else {
        Some(&bytes[4..bytes.len()])
    }
}

/// `list` is a sequence of Extension envelopes (RFC 8446:1914–1919): a type,
/// then exactly its extension_data<0..2^16-1>, read as opaque bytes.
/// miTLS:644–663,696–706 corrected to bound unknown data only once.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn envelopes_valid(list: &[u8]) -> bool {
    if list.is_empty() {
        true
    } else if list.len() < 4 {
        false
    } else {
        let n = uint16(&list[2..list.len()]);
        n <= list.len() - 4 && envelopes_valid(&list[4 + n..list.len()])
    }
}

// Extension types bertie recognizes, as for the ServerHello above
// (RFC 8446:1997–2001 binds the receiver only for these): 0, 10, 13, 41, 43,
// 45, 51. The table at RFC 8446:2007–2052 allows server_name (0) and
// supported_groups (10) in EncryptedExtensions; a CertificateEntry allows only
// status_request (5) and signed_certificate_timestamp (18), so none of them.
pub(crate) fn recognized_but_not_allowed(msg_type: u8, kind: usize) -> bool {
    let recognized = kind == 0
        || kind == 10
        || kind == 13
        || kind == 41
        || kind == 43
        || kind == 45
        || kind == 51;
    let allowed = msg_type == ENCRYPTED_EXTENSIONS && (kind == 0 || kind == 10);
    recognized && !allowed
}

/// `list` holds an extension RFC 8446:1997–2001 forbids in a `msg_type` block.
#[hax_lib::decreases(list.len().to_int())]
pub(crate) fn has_illegal_extension(msg_type: u8, list: &[u8]) -> bool {
    if list.len() < 4 {
        false
    } else {
        let n = uint16(&list[2..list.len()]);
        if n > list.len() - 4 {
            false
        } else {
            recognized_but_not_allowed(msg_type, uint16(list))
                || has_illegal_extension(msg_type, &list[4 + n..list.len()])
        }
    }
}

/// RFC 8446:3326–3328, miTLS:1177.
pub(crate) struct EncryptedExtensions {
    /// The `extensions` vector content, validated by `envelopes_valid`.
    pub(crate) extensions: Vec<u8>,
}

/// EncryptedExtensions: extensions<0..2^16-1> filling the body exactly.
pub(crate) fn read_encrypted_extensions(bytes: &[u8]) -> Option<EncryptedExtensions> {
    match handshake_body(bytes, ENCRYPTED_EXTENSIONS) {
        None => None,
        Some(body) => {
            if exact_vector16(body) && envelopes_valid(&body[2..body.len()]) {
                Some(EncryptedExtensions {
                    extensions: body[2..body.len()].to_vec(),
                })
            } else {
                None
            }
        }
    }
}

/// RFC 8446:3321–3324 (the client checks EncryptedExtensions for forbidden
/// extensions) with 1997–2001 (recognized types not allowed in EE).
pub(crate) fn encrypted_extensions_must_reject(ee: &EncryptedExtensions) -> bool {
    has_illegal_extension(ENCRYPTED_EXTENSIONS, ee.extensions.as_slice())
}

/// Sender grammar: one extension per type (RFC 8446:2083–2084).
pub(crate) fn encrypted_extensions_well_formed(ee: &EncryptedExtensions) -> bool {
    !encrypted_extensions_must_reject(ee) && unique_extension_types(ee.extensions.as_slice())
}

/// RFC 8446:3571–3575, miTLS:1189–1192 (X.509 entries only).
pub(crate) struct Certificate {
    pub(crate) request_context: Vec<u8>,
    /// The `certificate_list` content, validated by `every_entry`.
    pub(crate) entries: Vec<u8>,
}

/// What `every_entry` checks of each CertificateEntry's extension block.
#[derive(Clone, Copy)]
pub(crate) enum EntryRule {
    /// A sequence of Extension envelopes (the grammar).
    Envelopes,
    /// No recognized extension that a Certificate may not carry.
    Legal,
    /// One extension per type.
    Unique,
}

fn entry_extensions_satisfy(rule: EntryRule, block: &[u8]) -> bool {
    match rule {
        EntryRule::Envelopes => envelopes_valid(block),
        EntryRule::Legal => !has_illegal_extension(CERTIFICATE, block),
        EntryRule::Unique => unique_extension_types(block),
    }
}

/// `entries` is a sequence of CertificateEntry (RFC 8446:3565–3570,
/// miTLS:1184–1187): cert_data<1..2^24-1>, then extensions<0..2^16-1>, and
/// every extension block satisfies `rule`.
#[hax_lib::decreases(entries.len().to_int())]
pub(crate) fn every_entry(rule: EntryRule, entries: &[u8]) -> bool {
    if entries.is_empty() {
        true
    } else if entries.len() < 3 {
        false
    } else {
        let n = uint24(entries);
        if n == 0 || n > entries.len() - 3 {
            false
        } else {
            let rest = &entries[3 + n..entries.len()];
            if rest.len() < 2 {
                false
            } else {
                let m = uint16(rest);
                m <= rest.len() - 2
                    && entry_extensions_satisfy(rule, &rest[2..2 + m])
                    && every_entry(rule, &rest[2 + m..rest.len()])
            }
        }
    }
}

/// The cert_data of the first CertificateEntry: the sender's (end-entity)
/// certificate (RFC 8446:3615–3616,3631–3632).
pub(crate) fn first_cert_data(entries: &[u8]) -> Option<&[u8]> {
    if entries.len() < 3 {
        None
    } else {
        let n = uint24(entries);
        if n > entries.len() - 3 {
            None
        } else {
            Some(&entries[3..3 + n])
        }
    }
}

/// Certificate: certificate_request_context<0..2^8-1>, then
/// certificate_list<0..2^24-1>, filling the body exactly.
pub(crate) fn read_certificate(bytes: &[u8]) -> Option<Certificate> {
    match handshake_body(bytes, CERTIFICATE) {
        None => None,
        Some(body) => {
            if body.is_empty() || body[0] as usize > body.len() - 1 {
                return None;
            }
            let context_len = body[0] as usize;
            let list = &body[1 + context_len..body.len()];
            if list.len() < 3 || uint24(list) != list.len() - 3 {
                return None;
            }
            let entries = &list[3..list.len()];
            if every_entry(EntryRule::Envelopes, entries) {
                Some(Certificate {
                    request_context: body[1..1 + context_len].to_vec(),
                    entries: entries.to_vec(),
                })
            } else {
                None
            }
        }
    }
}

/// RFC 8446:3787–3788: an empty server Certificate is a decode_error.
/// RFC 8446:1997–2001: a recognized extension a CertificateEntry may not carry.
pub(crate) fn certificate_must_reject(c: &Certificate) -> bool {
    c.entries.is_empty() || !every_entry(EntryRule::Legal, c.entries.as_slice())
}

/// Sender grammar: the server's certificate_request_context is empty
/// (RFC 8446:3592–3594), the list is non-empty (3649), and each extension
/// block has one extension per type (2083–2084).
#[cfg_attr(hax, hax_lib::fstar::after(r#"
// P3b proof lemmas about the readers (F* only; no executable code). The M2
// contracts in src/tls13formats.rs use them instead of unfolding the readers.

let lemma_uint24_header (m: t_Slice u8)
  : Lemma (requires Seq.length m >= 4)
          (ensures v (uint24 (Seq.slice m 1 (Seq.length m))) ==
                   65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3))
  = assert (Seq.index (Seq.slice m 1 (Seq.length m)) 0 == Seq.index m 1);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 1 == Seq.index m 2);
    assert (Seq.index (Seq.slice m 1 (Seq.length m)) 2 == Seq.index m 3)

/// The body of a message whose header has type `t` (RFC 8446:1364–1384).
let lemma_handshake_body (m: t_Slice u8) (t: u8)
  : Lemma (requires header m (v t))
          (ensures handshake_body m t == Core_models.Option.Option_Some (body m))
  = lemma_uint24_header m

/// `read_encrypted_extensions` on a header and an exact extensions vector of
/// envelopes.
let lemma_read_encrypted_extensions (m: t_Slice u8)
  : Lemma (requires header m 8 /\ exact_vector16 (body m) /\
                    envelopes_valid (Seq.slice (body m) 2 (Seq.length (body m))))
          (ensures (match read_encrypted_extensions m with
                    | Core_models.Option.Option_Some e ->
                      vec e.f_extensions == Seq.slice (body m) 2 (Seq.length (body m))
                    | _ -> False))
  = lemma_handshake_body m v_ENCRYPTED_EXTENSIONS

/// The first entry's cert_data, for a list whose first uint24 fits.
let lemma_first_cert_data (e: t_Slice u8)
  : Lemma (requires Seq.length e >= 3 /\
                    65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) <=
                      Seq.length e - 3)
          (ensures first_cert_data e ==
                   Core_models.Option.Option_Some
                     (Seq.slice e 3 (3 + 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) +
                                       v (Seq.index e 2))))
  = ()

/// `read_certificate` on a header, a `c`-byte request context and a
/// certificate_list of exactly its uint24 length whose entries read.
#push-options "--z3rlimit 40"
let lemma_read_certificate (m: t_Slice u8) (c: nat)
  : Lemma (requires header m 11 /\
                    (let b = body m in
                     Seq.length b >= 4 + c /\ v (Seq.index b 0) == c /\
                     65536 * v (Seq.index b (1 + c)) + 256 * v (Seq.index b (2 + c)) +
                       v (Seq.index b (3 + c)) == Seq.length b - 4 - c /\
                     every_entry EntryRule_Envelopes (Seq.slice b (4 + c) (Seq.length b))))
          (ensures (let b = body m in
                    match read_certificate m with
                    | Core_models.Option.Option_Some x ->
                      vec x.f_request_context == Seq.slice b 1 (1 + c) /\
                      vec x.f_entries == Seq.slice b (4 + c) (Seq.length b)
                    | _ -> False))
  = lemma_handshake_body m v_CERTIFICATE;
    let b = body m in
    let list = Seq.slice b (1 + c) (Seq.length b) in
    assert (Seq.index list 0 == Seq.index b (1 + c));
    assert (Seq.index list 1 == Seq.index b (2 + c));
    assert (Seq.index list 2 == Seq.index b (3 + c));
    Seq.slice_slice b (1 + c) (Seq.length b) 3 (Seq.length list);
    // Each value `read_certificate` computes on this shape, in the extraction's
    // own terms and order, as in `lemma_read_client_hello`.
    let open Core_models.Ops.Range in
    let context_len:usize = cast (b.[ mk_usize 0 ] <: u8) <: usize in
    assert (v context_len == c);
    let l:t_Slice u8 =
      b.[ { f_start = mk_usize 1 +! context_len; f_end = Core_models.Slice.impl__len #u8 b }
          <: t_Range usize ] in
    assert (l == list);
    assert (v (uint24 l) == Seq.length l - 3);
    let entries:t_Slice u8 = l.[ { f_start = mk_usize 3; f_end = Core_models.Slice.impl__len #u8 l }
                      <: t_Range usize ] in
    assert (entries == Seq.slice b (4 + c) (Seq.length b));
    let context:t_Slice u8 =
      b.[ { f_start = mk_usize 1; f_end = mk_usize 1 +! context_len } <: t_Range usize ] in
    assert (context == Seq.slice b 1 (1 + c))
#pop-options

/// A Certificate whose entries read and carry no illegal extension, with a
/// first entry of `n` bytes of cert_data: no receiver rule rejects it, and
/// the first cert_data is at offset `7 + c` of the body.
#push-options "--z3rlimit 60"
let lemma_certificate_read_sound (m: t_Slice u8) (c: nat)
  : Lemma
    (requires
      header m 11 /\
      (let b = body m in
       Seq.length b >= 4 + c /\ v (Seq.index b 0) == c /\
       65536 * v (Seq.index b (1 + c)) + 256 * v (Seq.index b (2 + c)) + v (Seq.index b (3 + c)) ==
         Seq.length b - 4 - c /\
       (let e = Seq.slice b (4 + c) (Seq.length b) in
        every_entry EntryRule_Envelopes e /\ every_entry EntryRule_Legal e /\
        Seq.length e >= 3 /\
        65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) <= Seq.length e - 3)))
    (ensures
      (let b = body m in
       let e = Seq.slice b (4 + c) (Seq.length b) in
       let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
       match read_certificate m with
       | Core_models.Option.Option_Some x ->
         ~(certificate_must_reject x) /\
         first_cert_data (vec x.f_entries) ==
           Core_models.Option.Option_Some (Seq.slice b (7 + c) (7 + c + n))
       | _ -> False))
  = let b = body m in
    let e = Seq.slice b (4 + c) (Seq.length b) in
    let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
    Seq.slice_slice b (4 + c) (Seq.length b) 3 (3 + n);
    lemma_first_cert_data e;
    lemma_read_certificate m c
#pop-options

/// `read_certificate_verify` on a header and a body of an algorithm and an
/// exact signature vector.
let lemma_read_certificate_verify (m: t_Slice u8)
  : Lemma (requires header m 15 /\
                    (let b = body m in
                     Seq.length b >= 4 /\
                     256 * v (Seq.index b 2) + v (Seq.index b 3) == Seq.length b - 4))
          (ensures (let b = body m in
                    match read_certificate_verify m with
                    | Core_models.Option.Option_Some x ->
                      x.f_algorithm == uint16 b /\
                      v x.f_algorithm == 256 * v (Seq.index b 0) + v (Seq.index b 1) /\
                      vec x.f_signature == Seq.slice b 4 (Seq.length b)
                    | _ -> False))
  = lemma_handshake_body m v_CERTIFICATE_VERIFY;
    let b = body m in
    let s = Seq.slice b 2 (Seq.length b) in
    assert (Seq.index s 0 == Seq.index b 2 /\ Seq.index s 1 == Seq.index b 3)

/// `read_finished` on any message with a Finished header.
let lemma_read_finished (m: t_Slice u8)
  : Lemma (requires header m 20)
          (ensures (match read_finished m with
                    | Core_models.Option.Option_Some x -> vec x.f_verify_data == body m
                    | _ -> False))
  = lemma_handshake_body m v_FINISHED

#push-options "--fuel 1"
/// One Extension envelope at the start of `l`, then `rest`.
let lemma_envelopes_step (t: u8) (l: t_Slice u8)
  : Lemma (requires Seq.length l >= 4 /\
                    256 * v (Seq.index l 2) + v (Seq.index l 3) <= Seq.length l - 4)
          (ensures (let n = 256 * v (Seq.index l 2) + v (Seq.index l 3) in
                    let rest = Seq.slice l (4 + n) (Seq.length l) in
                    (envelopes_valid l <==> envelopes_valid rest) /\
                    (has_illegal_extension t l <==>
                       (recognized_but_not_allowed t (uint16 l) \/ has_illegal_extension t rest))))
  = let s = Seq.slice l 2 (Seq.length l) in
    assert (Seq.index s 0 == Seq.index l 2 /\ Seq.index s 1 == Seq.index l 3)

/// An empty extension block reads, has no illegal and no repeated type.
let lemma_empty_envelopes (t: u8) (l: t_Slice u8)
  : Lemma (requires Seq.length l == 0)
          (ensures envelopes_valid l /\ ~(has_illegal_extension t l) /\ unique_extension_types l)
  = ()

/// One CertificateEntry with `n` > 0 bytes of cert_data and an empty
/// extension block at the start of `e`, then the rest of the list.
#push-options "--z3rlimit 40"
let lemma_every_entry_step (r: t_EntryRule) (e: t_Slice u8)
  : Lemma (requires Seq.length e >= 5 /\
                    (let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
                     n > 0 /\ 5 + n <= Seq.length e /\
                     v (Seq.index e (3 + n)) == 0 /\ v (Seq.index e (4 + n)) == 0))
          (ensures (let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
                    every_entry r e <==> every_entry r (Seq.slice e (5 + n) (Seq.length e))))
  = let n = 65536 * v (Seq.index e 0) + 256 * v (Seq.index e 1) + v (Seq.index e 2) in
    let rest = Seq.slice e (3 + n) (Seq.length e) in
    assert (Seq.index rest 0 == Seq.index e (3 + n) /\ Seq.index rest 1 == Seq.index e (4 + n));
    Seq.slice_slice e (3 + n) (Seq.length e) 2 (Seq.length rest);
    let blk = Seq.slice rest 2 (2 + v (uint16 rest)) in
    assert (Seq.length blk == 0);
    lemma_empty_envelopes v_CERTIFICATE blk
#pop-options

/// The empty certificate_list: every entry satisfies any rule.
let lemma_every_entry_empty (r: t_EntryRule) (e: t_Slice u8)
  : Lemma (requires Seq.length e == 0) (ensures every_entry r e)
  = ()
#pop-options

"#))]
pub(crate) fn certificate_well_formed(c: &Certificate) -> bool {
    !certificate_must_reject(c)
        && c.request_context.is_empty()
        && every_entry(EntryRule::Unique, c.entries.as_slice())
}

/// RFC 8446:3837–3840, miTLS:1194–1197.
pub(crate) struct CertificateVerify {
    pub(crate) algorithm: usize,
    pub(crate) signature: Vec<u8>,
}

/// CertificateVerify: SignatureScheme algorithm (uint16), then
/// signature<0..2^16-1>, filling the body exactly.
pub(crate) fn read_certificate_verify(bytes: &[u8]) -> Option<CertificateVerify> {
    match handshake_body(bytes, CERTIFICATE_VERIFY) {
        None => None,
        Some(body) => {
            if body.len() >= 4 && exact_vector16(&body[2..body.len()]) {
                Some(CertificateVerify {
                    algorithm: uint16(body),
                    signature: body[4..body.len()].to_vec(),
                })
            } else {
                None
            }
        }
    }
}

/// No RFC 8446 text tells the receiver to reject a CertificateVerify from that
/// message alone: the algorithm and signature checks need earlier messages.
pub(crate) fn certificate_verify_must_reject(_cv: &CertificateVerify) -> bool {
    false
}

/// Sender rules (RFC 8446:3913–3916): RSA signatures use RSASSA-PSS, and no
/// SHA-1 scheme is used. Excluded: rsa_pkcs1_sha1 (0x0201), ecdsa_sha1
/// (0x0203), rsa_pkcs1_sha256/384/512 (0x0401, 0x0501, 0x0601) (2307–2310,2331–2333,2415–2422).
pub(crate) fn certificate_verify_well_formed(cv: &CertificateVerify) -> bool {
    let a = cv.algorithm;
    a != 0x0201 && a != 0x0203 && a != 0x0401 && a != 0x0501 && a != 0x0601
}

/// RFC 8446:3992–3994, miTLS:1203–1214.
pub(crate) struct Finished {
    pub(crate) verify_data: Vec<u8>,
}

/// Finished: verify_data is the whole body. Its length, Hash.length, depends
/// on the negotiated cipher suite, so it is not checked here. A plain `match`
/// (not `Option::map` with a closure) keeps the extracted F* first order.
#[allow(clippy::manual_map)]
pub(crate) fn read_finished(bytes: &[u8]) -> Option<Finished> {
    match handshake_body(bytes, FINISHED) {
        None => None,
        Some(body) => Some(Finished {
            verify_data: body.to_vec(),
        }),
    }
}

/// The receiver checks verify_data against the key schedule (RFC 8446:
/// 3951–3953): state-dependent, so nothing is rejected from the message alone.
pub(crate) fn finished_must_reject(_f: &Finished) -> bool {
    false
}

/// The only sender rule, verify_data of Hash.length bytes (3993), needs the
/// cipher suite; every Finished that reads is well formed as far as one
/// message shows.
pub(crate) fn finished_well_formed(_f: &Finished) -> bool {
    true
}

/// The extensions of a valid list as (type, body) pairs, for tests.
#[cfg(test)]
pub(crate) fn entries(list: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = list;
    while rest.len() >= 4 {
        let n = uint16(&rest[2..]);
        out.push((uint16(rest), rest[4..4 + n].to_vec()));
        rest = &rest[4 + n..];
    }
    out
}
