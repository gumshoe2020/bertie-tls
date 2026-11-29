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
fn uint24(b: &[u8]) -> usize {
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
const RETRY_RANDOM: [u8; 32] = [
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
pub(crate) fn well_formed(h: &Hello) -> bool {
    let list = h.extensions.as_slice();
    in_domain(h)
        && !receiver_must_reject(h)
        && h.version == 0x0303
        && (h.client || (h.compression.len() == 1 && h.compression[0] == 0 && has(list, 51)))
        && unique_extension_types(list)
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
