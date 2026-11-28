//! Full (EC)DHE TLS 1.3 only. PSK (41), early data (42), and cookie (44)
//! are outside the domain because PSK, 0-RTT and HRR are disabled.
//! miTLS citations refer to src/parsers/MiTLS.Parsers.rfc at 9a75fa8c.
//! LowParse.Spec.Base.fst:17,34,81 motivates exact consumption and uniqueness.
//! Every successful read partitions its input into fields; the raw extension
//! bodies and their order are retained, including for unrecognized types.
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

use crate::std::vec::Vec;

pub(crate) struct Extension {
    pub(crate) kind: usize,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct Hello {
    pub(crate) client: bool,
    pub(crate) version: usize,
    pub(crate) random: Vec<u8>,
    pub(crate) session: Vec<u8>,
    pub(crate) suites: Vec<u8>,
    pub(crate) compression: Vec<u8>,
    pub(crate) extensions: Vec<Extension>,
}

// The caller's offset advances only after the bounds check succeeds.
fn take<'a>(bytes: &'a [u8], pos: &mut usize, size: usize) -> Option<&'a [u8]> {
    if *pos > bytes.len() || size > bytes.len() - *pos {
        return None;
    }
    let start = *pos;
    *pos += size;
    Some(&bytes[start..*pos])
}

fn number(bytes: &[u8], pos: &mut usize, width: usize) -> Option<usize> {
    let field = take(bytes, pos, width)?;
    match width {
        1 => Some(field[0] as usize),
        2 => Some(256 * field[0] as usize + field[1] as usize),
        3 => Some(65536 * field[0] as usize + 256 * field[1] as usize + field[2] as usize),
        _ => None,
    }
}

fn vector<'a>(bytes: &'a [u8], pos: &mut usize, width: usize) -> Option<&'a [u8]> {
    let size = number(bytes, pos, width)?;
    take(bytes, pos, size)
}

// RFC 8446:2672–2675. miTLS:454–519 corrected to one opaque vector.
fn share(bytes: &[u8], pos: &mut usize) -> Option<()> {
    number(bytes, pos, 2)?;
    if vector(bytes, pos, 2)?.is_empty() {
        return None;
    }
    Some(())
}

// RFC 8446:1916–1919,2137–2145,2341,2628,2699,2759,2878.
// miTLS:564–641 corrected to bound unknown data only once.
fn extension_body(client: bool, kind: usize, data: &[u8]) -> Option<()> {
    let mut pos = 0;
    match (client, kind) {
        (true, 0) => {
            // RFC 6066 §3. The only defined NameType is host_name.
            let names = vector(data, &mut pos, 2)?;
            let mut at = 0;
            if number(names, &mut at, 1)? != 0
                || vector(names, &mut at, 2)?.is_empty()
                || at != names.len()
            {
                return None;
            }
        }
        (true, 10 | 13 | 43 | 45) => {
            let width = if kind == 10 || kind == 13 { 2 } else { 1 };
            let values = vector(data, &mut pos, width)?;
            if values.is_empty() || (kind != 45 && values.len() % 2 != 0) {
                return None;
            }
        }
        (false, 43) => {
            number(data, &mut pos, 2)?;
        }
        (true, 51) => {
            let entries = vector(data, &mut pos, 2)?;
            let mut at = 0;
            while at < entries.len() {
                share(entries, &mut at)?;
            }
        }
        (false, 51) => share(data, &mut pos)?,
        _ => return Some(()),
    }
    if pos == data.len() {
        Some(())
    } else {
        None
    }
}

// RFC 8446:1364–1384 (Handshake), 1545–1553 (ClientHello), 1694–1702
// (ServerHello), 1914–1919 (Extension). miTLS:1154–1173,1232–1273.
pub(crate) fn read(bytes: &[u8]) -> Option<Hello> {
    let mut pos = 0;
    let client = match number(bytes, &mut pos, 1)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let body = vector(bytes, &mut pos, 3)?;
    if pos != bytes.len() {
        return None;
    }
    let mut at = 0;
    let version = number(body, &mut at, 2)?;
    let random = take(body, &mut at, 32)?.to_vec();
    // RFC 8446:1549,1698: legacy_session_id<0..32>.
    let session = vector(body, &mut at, 1)?.to_vec();
    if session.len() > 32 {
        return None;
    }
    let suites = if client {
        // RFC 8446:1550: CipherSuite cipher_suites<2..2^16-2>.
        let suites = vector(body, &mut at, 2)?;
        if suites.is_empty() || suites.len() % 2 != 0 {
            return None;
        }
        suites
    } else {
        take(body, &mut at, 2)?
    };
    let compression = if client {
        // RFC 8446:1551: legacy_compression_methods<1..2^8-1>.
        let methods = vector(body, &mut at, 1)?;
        if methods.is_empty() {
            return None;
        }
        methods
    } else {
        take(body, &mut at, 1)?
    };
    // RFC 8446:1552,1701: extensions<8..2^16-1> (CH), <6..2^16-1> (SH).
    let list = vector(body, &mut at, 2)?;
    if at != body.len() || list.len() < if client { 8 } else { 6 } {
        return None;
    }
    let mut extensions = Vec::new();
    let mut offset = 0;
    while offset < list.len() {
        let kind = number(list, &mut offset, 2)?;
        let data = vector(list, &mut offset, 2)?;
        extension_body(client, kind, data)?;
        // Each extension occupies at least four bytes of a uint16-sized list.
        if extensions.len() >= 65535 / 4 {
            return None;
        }
        extensions.push(Extension {
            kind,
            data: data.to_vec(),
        });
    }
    Some(Hello {
        client,
        version,
        random,
        session,
        suites: suites.to_vec(),
        compression: compression.to_vec(),
        extensions,
    })
}

// RFC 8446:1753–1756, the HelloRetryRequest special Random.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn contains_version(data: &[u8], client: bool) -> bool {
    let mut at = if client { 1 } else { 0 };
    while at < data.len() {
        match number(data, &mut at, 2) {
            Some(0x0304) => return true,
            None => return false,
            _ => (),
        }
    }
    false
}

fn has(h: &Hello, kind: usize) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < h.extensions.len() {
        hax_lib::loop_invariant!(i <= h.extensions.len());
        hax_lib::loop_decreases!(h.extensions.len() - i);
        let ext = &h.extensions[i];
        if ext.kind == kind {
            found = true;
        }
        i += 1;
    }
    found
}

// RFC 8446:5773–5776: the hello offers (CH) or selects (SH) TLS 1.3.
fn tls13(h: &Hello) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < h.extensions.len() {
        hax_lib::loop_invariant!(i <= h.extensions.len());
        hax_lib::loop_decreases!(h.extensions.len() - i);
        let ext = &h.extensions[i];
        if ext.kind == 43 && contains_version(&ext.data, h.client) {
            found = true;
        }
        i += 1;
    }
    found
}

// The enabled full TLS 1.3 handshake. Version negotiation with earlier
// protocols and PSK/0-RTT are separate domains; HRR is handled by
// `receiver_must_reject` (RFC 8446:1760–1762 makes it a receiver rule).
pub(crate) fn in_domain(h: &Hello) -> bool {
    tls13(h) && !has(h, 41) && !has(h, 42) && !has(h, 44)
}

// Extension types bertie recognizes: the arms of check_extension and
// check_server_extension in src/tls13formats.rs. RFC 8446:1997–2001 binds the
// receiver only for extensions it recognizes. Of these, the table at
// RFC 8446:2007–2052 allows only 41, 43 and 51 in a ServerHello; all are
// allowed in a ClientHello.
fn recognized_but_not_for_server_hello(kind: usize) -> bool {
    matches!(kind, 0 | 10 | 13 | 45)
}

// Rules where RFC 8446 tells the receiver of one hello to abort. Structural
// decoding failures (`read` returning None) come first, RFC 8446:4739–4743.
pub(crate) fn receiver_must_reject(h: &Hello) -> bool {
    // RFC 8446:7879–7883: abort on legacy_version 0x0300.
    if h.version == 0x0300 {
        return true;
    }
    if !h.client {
        // RFC 8446:1760–1762: a server_hello with the HRR Random is an HRR.
        let mut reject = h.random.as_slice() == RETRY_RANDOM.as_slice();
        let mut i = 0;
        while i < h.extensions.len() {
            hax_lib::loop_invariant!(i <= h.extensions.len());
            hax_lib::loop_decreases!(h.extensions.len() - i);
            let ext = &h.extensions[i];
            if recognized_but_not_for_server_hello(ext.kind) {
                reject = true;
            }
            i += 1;
        }
        return reject;
    }
    if !tls13(h) {
        return false;
    }
    // RFC 8446:1631–1636: a TLS 1.3 ClientHello with compression other than
    // the single null method MUST be aborted.
    // RFC 8446:5778–5790: without pre_shared_key, signature_algorithms and
    // supported_groups are required, and supported_groups iff key_share.
    h.compression.as_slice() != [0]
        || (!has(h, 41) && !(has(h, 13) && has(h, 10)))
        || has(h, 10) != has(h, 51)
}

fn unique_extension_types(h: &Hello) -> bool {
    let mut unique = true;
    for i in 0..h.extensions.len() {
        for j in 0..i {
            if h.extensions[i].kind == h.extensions[j].kind {
                unique = false;
            }
        }
    }
    unique
}

// Sender grammar: RFC 8446:1547,1696 (legacy_version 0x0303), 1700,1733
// (SH legacy_compression_method 0), 1745–1748 (SH supported_versions and
// key_share), 2083–2084 (one extension per type).
pub(crate) fn well_formed(h: &Hello) -> bool {
    in_domain(h)
        && !receiver_must_reject(h)
        && h.version == 0x0303
        && (h.client || (h.compression.as_slice() == [0] && has(h, 51)))
        && unique_extension_types(h)
}
