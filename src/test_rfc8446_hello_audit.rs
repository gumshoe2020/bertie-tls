//! P3a deviation audit: bertie's ClientHello/ServerHello parsers against the
//! RFC 8446 spec reader in `tls13formats::rfc8446_spec`.
//!
//! Every message here is the RFC 8448 §3 hello with one minimal change. Each
//! `rejects!` case is a message the spec rejects (a grammar violation under
//! RFC 8446:4739–4743, or a `receiver_must_reject` rule). The test asserts the
//! spec verdict and then that bertie rejects too; a failing test is a
//! deviation recorded in NOTES.md, not something to weaken.

use std::{format, vec, vec::Vec};

use crate::tls13crypto::{AeadAlgorithm, Algorithms, HashAlgorithm, KemScheme, SignatureScheme};
use crate::tls13formats::{
    client_hello, handshake_data::HandshakeData, parse_client_hello, parse_server_hello,
    rfc8446_spec, server_hello,
};
use crate::tls13utils::Bytes;

const ALGORITHMS: Algorithms = Algorithms {
    hash: HashAlgorithm::SHA256,
    aead: AeadAlgorithm::Aes128Gcm,
    signature: SignatureScheme::RsaPssRsaSha256,
    kem: KemScheme::X25519,
    psk_mode: false,
    zero_rtt: false,
};

const CLIENT_RANDOM: &str = "cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7";
const SERVER_RANDOM: &str = "a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928";
const CLIENT_SHARE: &str = "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c";
const SERVER_SHARE: &str = "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f";

/// The RFC 8448 §3 ClientHello and ServerHello, byte for byte.
const RFC8448_CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
const RFC8448_SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = vec![(body.len() >> 8) as u8, body.len() as u8];
    out.extend_from_slice(body);
    out
}

fn u8_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = vec![body.len() as u8];
    out.extend_from_slice(body);
    out
}

/// A hello split into its fields, re-encoded with consistent lengths.
#[derive(Clone)]
struct Parts {
    client: bool,
    version: [u8; 2],
    random: Vec<u8>,
    session: Vec<u8>,
    suites: Vec<u8>,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Parts {
    fn encode(&self) -> Vec<u8> {
        let mut body = self.version.to_vec();
        body.extend_from_slice(&self.random);
        body.extend(u8_prefixed(&self.session));
        if self.client {
            body.extend(u16_prefixed(&self.suites));
            body.extend(u8_prefixed(&self.compression));
        } else {
            body.extend_from_slice(&self.suites);
            body.extend_from_slice(&self.compression);
        }
        let mut list = Vec::new();
        for (kind, data) in &self.extensions {
            list.extend_from_slice(&kind.to_be_bytes());
            list.extend(u16_prefixed(data));
        }
        body.extend(u16_prefixed(&list));
        let mut out = vec![if self.client { 1 } else { 2 }];
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend(body);
        out
    }

    fn without(mut self, kind: u16) -> Self {
        self.extensions.retain(|(k, _)| *k != kind);
        self
    }

    fn with(mut self, kind: u16, data: &str) -> Self {
        self.extensions.push((kind, hex(data)));
        self
    }

    fn replace(mut self, kind: u16, data: &str) -> Self {
        for ext in self.extensions.iter_mut().filter(|(k, _)| *k == kind) {
            ext.1 = hex(data);
        }
        self
    }
}

fn client() -> Parts {
    Parts {
        client: true,
        version: [3, 3],
        random: hex(CLIENT_RANDOM),
        session: Vec::new(),
        suites: hex("130113031302"),
        compression: vec![0],
        extensions: vec![
            (0, hex("0009000006736572766572")),
            (0xff01, hex("00")),
            (10, hex("0012001d00170018001901000101010201030104")),
            (35, Vec::new()),
            (51, hex(&format!("0024001d0020{CLIENT_SHARE}"))),
            (43, hex("020304")),
            (
                13,
                hex("001e040305030603020308040805080604010501060102010402050206020202"),
            ),
            (45, hex("0101")),
            (28, hex("4001")),
        ],
    }
}

fn server() -> Parts {
    Parts {
        client: false,
        version: [3, 3],
        random: hex(SERVER_RANDOM),
        session: Vec::new(),
        suites: hex("1301"),
        compression: vec![0],
        extensions: vec![
            (51, hex(&format!("001d0020{SERVER_SHARE}"))),
            (43, hex("0304")),
        ],
    }
}

/// Flip the byte at `index` of an otherwise well-formed message.
fn patched(mut wire: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
    wire[index] = value;
    wire
}

// Offsets of the extension-list length in the RFC 8448 encodings.
const CH_EXTENSIONS_LENGTH: usize = 4 + 2 + 32 + 1 + 8 + 2;
const SH_EXTENSIONS_LENGTH: usize = 4 + 2 + 32 + 1 + 2 + 1;

/// Spec verdict: `None` from the reader is a grammar rejection; otherwise the
/// message must be inside the spec domain and hit a receiver rule.
fn spec_rejects(wire: &[u8]) -> bool {
    match rfc8446_spec::read(wire) {
        None => true,
        Some(h) => {
            assert!(
                rfc8446_spec::in_domain(&h),
                "audit case is outside the spec domain"
            );
            rfc8446_spec::receiver_must_reject(&h)
        }
    }
}

fn bertie_accepts(client: bool, wire: &[u8]) -> bool {
    let message = HandshakeData::from(Bytes::from_slice(wire));
    if client {
        parse_client_hello(&ALGORITHMS, &message).is_ok()
    } else {
        parse_server_hello(&ALGORITHMS, &message).is_ok()
    }
}

macro_rules! rejects {
    ($name:ident, $client:expr, $wire:expr) => {
        #[test]
        fn $name() {
            let wire: Vec<u8> = $wire;
            assert!(spec_rejects(&wire), "spec accepts the audit message");
            assert!(
                !bertie_accepts($client, &wire),
                "deviation: bertie accepts a message RFC 8446 tells the receiver to reject"
            );
        }
    };
}

#[test]
fn builder_reproduces_rfc8448_hellos() {
    assert_eq!(client().encode(), hex(RFC8448_CLIENT_HELLO));
    assert_eq!(server().encode(), hex(RFC8448_SERVER_HELLO));
    let ch = hex(RFC8448_CLIENT_HELLO);
    let sh = hex(RFC8448_SERVER_HELLO);
    assert_eq!(ch[CH_EXTENSIONS_LENGTH], 0x00);
    assert_eq!(ch[CH_EXTENSIONS_LENGTH + 1], 0x91);
    assert_eq!(ch[ch.len() - 3], 0x02); // ext 28 length low byte
    assert_eq!(sh[SH_EXTENSIONS_LENGTH + 1], 0x2e);
    assert_eq!(sh[sh.len() - 3], 0x02); // ext 43 length low byte
}

// ---- Handshake header, RFC 8446:1364–1384 ----
rejects!(
    ch_handshake_length_short,
    true,
    patched(client().encode(), 3, 0xbf)
);
rejects!(
    ch_handshake_length_long,
    true,
    patched(client().encode(), 3, 0xc1)
);
rejects!(ch_trailing_byte, true, {
    let mut w = client().encode();
    w.push(0);
    w
});
rejects!(
    sh_handshake_length_short,
    false,
    patched(server().encode(), 3, 0x55)
);
rejects!(
    sh_handshake_length_long,
    false,
    patched(server().encode(), 3, 0x57)
);
rejects!(sh_trailing_byte, false, {
    let mut w = server().encode();
    w.push(0);
    w
});

// ---- Fixed fields and vector bounds, RFC 8446:1545–1553, 1694–1702 ----
rejects!(ch_legacy_version_0300, true, {
    let mut p = client();
    p.version = [3, 0];
    p.encode()
});
rejects!(sh_legacy_version_0300, false, {
    let mut p = server();
    p.version = [3, 0];
    p.encode()
});
rejects!(
    ch_session_id_length_overruns_body,
    true,
    patched(client().encode(), 38, 0xff)
);
rejects!(ch_cipher_suites_odd_length, true, {
    let mut p = client();
    p.suites = hex("130113");
    p.encode()
});
rejects!(ch_cipher_suites_empty, true, {
    let mut p = client();
    p.suites = Vec::new();
    p.encode()
});
rejects!(ch_compression_methods_empty, true, {
    let mut p = client();
    p.compression = Vec::new();
    p.encode()
});
// RFC 8446:1631–1636.
rejects!(ch_compression_not_null, true, {
    let mut p = client();
    p.compression = vec![1];
    p.encode()
});
rejects!(ch_compression_null_plus_other, true, {
    let mut p = client();
    p.compression = vec![0, 1];
    p.encode()
});

// ---- Extension list and envelope, RFC 8446:1914–1919 ----
rejects!(
    ch_extensions_length_short,
    true,
    patched(client().encode(), CH_EXTENSIONS_LENGTH + 1, 0x90)
);
rejects!(
    ch_extensions_length_long,
    true,
    patched(client().encode(), CH_EXTENSIONS_LENGTH + 1, 0x92)
);
rejects!(
    sh_extensions_length_short,
    false,
    patched(server().encode(), SH_EXTENSIONS_LENGTH + 1, 0x2d)
);
rejects!(
    sh_extensions_length_long,
    false,
    patched(server().encode(), SH_EXTENSIONS_LENGTH + 1, 0x2f)
);
rejects!(ch_extension_data_longer_than_length, true, {
    let w = client().encode();
    let at = w.len() - 3;
    patched(w, at, 0x01)
});
rejects!(ch_extension_data_shorter_than_length, true, {
    let w = client().encode();
    let at = w.len() - 3;
    patched(w, at, 0x03)
});
rejects!(sh_extension_data_longer_than_length, false, {
    let w = server().encode();
    let at = w.len() - 3;
    patched(w, at, 0x01)
});
rejects!(sh_extension_data_shorter_than_length, false, {
    let w = server().encode();
    let at = w.len() - 3;
    patched(w, at, 0x03)
});

// ---- ClientHello extension bodies ----
// RFC 6066 §3: ServerNameList holding one host_name.
rejects!(
    ch_server_name_list_trailing_byte,
    true,
    client().replace(0, "000a00000673657276657200").encode()
);
// RFC 8446:2628: named_group_list<2..2^16-1>.
rejects!(
    ch_supported_groups_empty,
    true,
    client().replace(10, "0000").encode()
);
rejects!(
    ch_supported_groups_misaligned,
    true,
    client().replace(10, "0003001d00").encode()
);
// RFC 8446:2341: supported_signature_algorithms<2..2^16-2>.
rejects!(
    ch_signature_algorithms_empty,
    true,
    client().replace(13, "0000").encode()
);
rejects!(
    ch_signature_algorithms_misaligned,
    true,
    client().replace(13, "0003080400").encode()
);
// RFC 8446:2140: versions<2..254>.
rejects!(
    ch_supported_versions_misaligned,
    true,
    client().replace(43, "03030403").encode()
);
// RFC 8446:2878: ke_modes<1..255>.
rejects!(
    ch_psk_modes_empty,
    true,
    client().replace(45, "00").encode()
);
// RFC 8446:2672–2675, 2699: KeyShareEntry, client_shares<0..2^16-1>.
rejects!(
    ch_key_share_entry_overruns_list,
    true,
    client().replace(51, "0004001d0021").encode()
);

// ---- ClientHello mandatory extensions, RFC 8446:5773–5790 ----
rejects!(ch_missing_key_share, true, client().without(51).encode());

// ---- ServerHello extension bodies, RFC 8446:2672–2675, 2140–2145 ----
rejects!(
    sh_key_share_trailing_byte,
    false,
    server()
        .replace(51, &format!("001d0020{SERVER_SHARE}00"))
        .encode()
);
rejects!(
    sh_supported_versions_trailing_byte,
    false,
    server().replace(43, "030400").encode()
);

/// Messages that break only a sender rule: the spec reads them, no receiver
/// rule applies, and `well_formed` is false. Not deviations whatever bertie
/// does; bertie's result is recorded in NOTES.md.
#[test]
fn sender_only_rules_are_not_receiver_checks() {
    let cases: [(bool, Vec<u8>); 6] = [
        (true, client().with(43, "020304").encode()),
        (true, client().with(0xff01, "00").encode()),
        (false, server().with(43, "0304").encode()),
        (false, {
            let mut p = server();
            p.compression = vec![1];
            p.encode()
        }),
        (false, {
            let mut p = server();
            p.version = [3, 1];
            p.encode()
        }),
        (true, {
            let mut p = client();
            p.version = [3, 1];
            p.encode()
        }),
    ];
    for (client, wire) in cases {
        let h = rfc8446_spec::read(&wire).unwrap();
        assert_eq!(h.client, client);
        assert!(!rfc8446_spec::receiver_must_reject(&h));
        assert!(!rfc8446_spec::well_formed(&h));
    }
}

/// Messages outside the spec domain (no TLS 1.3 offer or selection). The
/// audit makes no claim about them.
#[test]
fn messages_without_tls13_version_are_outside_the_domain() {
    for wire in [
        client().without(43).encode(),
        client().replace(43, "020303").encode(),
        server().without(43).encode(),
    ] {
        let h = rfc8446_spec::read(&wire).unwrap();
        assert!(!rfc8446_spec::in_domain(&h));
    }
}

fn spec_key_share(h: &rfc8446_spec::Hello, group: usize) -> Vec<u8> {
    let data = rfc8446_spec::find(&h.extensions, 51).unwrap();
    if h.client {
        rfc8446_spec::client_share(&data[2..], group)
            .unwrap()
            .to_vec()
    } else {
        data[4..].to_vec()
    }
}

fn spec_host_name(h: &rfc8446_spec::Hello) -> Vec<u8> {
    match rfc8446_spec::find(&h.extensions, 0) {
        Some(data) => rfc8446_spec::host_name(data).to_vec(),
        None => Vec::new(),
    }
}

/// On valid variants both parsers accept, bertie returns the spec's fields.
#[test]
fn accepted_variants_return_spec_fields() {
    let mut long_session = client();
    long_session.session = vec![0x5a; 32];
    let mut reordered = client();
    reordered.extensions.reverse();
    let clients = [
        long_session,
        reordered,
        client().without(0),
        client().replace(51, &format!("002c00170004aabbccdd001d0020{CLIENT_SHARE}")),
        client().with(0x7a7a, "0102"),
    ];
    for parts in clients {
        let wire = parts.encode();
        let h = rfc8446_spec::read(&wire).unwrap();
        assert!(rfc8446_spec::well_formed(&h));
        let message = HandshakeData::from(Bytes::from_slice(&wire));
        let (random, sid, name, share, ticket, binder, trunc) =
            parse_client_hello(&ALGORITHMS, &message).unwrap();
        assert_eq!(random.declassify(), h.random);
        assert_eq!(sid.declassify(), h.session);
        assert_eq!(name.declassify(), spec_host_name(&h));
        assert_eq!(share.declassify(), spec_key_share(&h, 0x001d));
        assert!(ticket.is_none() && binder.is_none() && trunc == 0);
    }
    let mut long_session = server();
    long_session.session = vec![0x5a; 32];
    let mut reordered = server();
    reordered.extensions.reverse();
    for parts in [long_session, reordered, server().with(0x7a7a, "")] {
        let wire = parts.encode();
        let h = rfc8446_spec::read(&wire).unwrap();
        assert!(rfc8446_spec::well_formed(&h));
        let message = HandshakeData::from(Bytes::from_slice(&wire));
        let (random, share) = parse_server_hello(&ALGORITHMS, &message).unwrap();
        assert_eq!(random.declassify(), h.random);
        assert_eq!(share.declassify(), spec_key_share(&h, 0x001d));
    }
}

/// P3a M3 round trip, run on concrete inputs: the hellos bertie writes are
/// `well_formed` and the spec reads the inputs back (the F* contracts
/// `client_hello_written` / `server_hello_written` state this for all inputs).
#[test]
fn serializers_write_well_formed_hellos() {
    let random = Bytes::from_slice(&hex(CLIENT_RANDOM));
    let share = Bytes::from_slice(&hex(CLIENT_SHARE));
    let name = Bytes::from_slice(b"server");
    let (ch, trunc) = client_hello(&ALGORITHMS, random.clone(), &share, &name, &None).unwrap();
    assert_eq!(trunc, 0);
    let h = rfc8446_spec::read(&ch.to_bytes().declassify()).unwrap();
    assert!(h.client && rfc8446_spec::well_formed(&h));
    assert_eq!(h.random, random.declassify());
    assert_eq!(h.session, vec![0; 32]);
    assert_eq!(h.suites, vec![0x13, 0x01]);
    assert_eq!(spec_host_name(&h), b"server".to_vec());
    assert_eq!(spec_key_share(&h, 0x001d), share.declassify());
    let kinds: Vec<usize> = rfc8446_spec::entries(&h.extensions)
        .iter()
        .map(|(kind, _)| *kind)
        .collect();
    assert_eq!(kinds, vec![0, 43, 10, 13, 51]);

    let random = Bytes::from_slice(&hex(SERVER_RANDOM));
    let share = Bytes::from_slice(&hex(SERVER_SHARE));
    for session in [Vec::new(), vec![0x5a; 32]] {
        let sid = Bytes::from_slice(&session);
        let sh = server_hello(&ALGORITHMS, random.clone(), &sid, &share).unwrap();
        let h = rfc8446_spec::read(&sh.to_bytes().declassify()).unwrap();
        assert!(!h.client && rfc8446_spec::well_formed(&h));
        assert_eq!(h.random, random.declassify());
        assert_eq!(h.session, session);
        assert_eq!(h.suites, vec![0x13, 0x01]);
        assert_eq!(spec_key_share(&h, 0x001d), share.declassify());
        let kinds: Vec<usize> = rfc8446_spec::entries(&h.extensions)
            .iter()
            .map(|(kind, _)| *kind)
            .collect();
        assert_eq!(kinds, vec![51, 43]);
    }
}

/// The inputs the construction alone cannot make well-formed; the
/// `defensive` reparse rejects them (the M3 proofs rely on it for these).
#[cfg(feature = "defensive")]
#[test]
fn serializers_reject_degenerate_inputs() {
    let random = Bytes::from_slice(&hex(CLIENT_RANDOM));
    let share = Bytes::from_slice(&hex(CLIENT_SHARE));
    let name = Bytes::from_slice(b"server");
    let empty = Bytes::new();
    assert!(client_hello(&ALGORITHMS, random.clone(), &share, &empty, &None).is_err());
    assert!(client_hello(&ALGORITHMS, random.clone(), &empty, &name, &None).is_err());
    let long_session = Bytes::from_slice(&[0x5a; 33]);
    assert!(server_hello(&ALGORITHMS, random.clone(), &long_session, &share).is_err());
    assert!(server_hello(&ALGORITHMS, random, &empty, &empty).is_err());
    let retry = Bytes::from_slice(&hex(
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
    ));
    assert!(server_hello(&ALGORITHMS, retry, &empty, &share).is_err());
}

// ---- Former deviations: bertie accepted what RFC 8446 tells the receiver to reject ----
// Each case below failed at run 3 of P3a. Andrew decided to fix bertie; the
// fixes are PR #101 (cases 1-14) and PR #102. The tests now pass.

// RFC 8446:1549 legacy_session_id<0..32>; 4739–4743 decode_error.
rejects!(ch_session_id_33_bytes, true, {
    let mut p = client();
    p.session = vec![0x11; 33];
    p.encode()
});

// RFC 8446:1698 legacy_session_id_echo<0..32>; 4739–4743 decode_error.
rejects!(sh_session_id_33_bytes, false, {
    let mut p = server();
    p.session = vec![0x11; 33];
    p.encode()
});

// RFC 6066 §3 HostName<1..2^16-1>; RFC 8446:4739–4743 decode_error.
rejects!(
    ch_server_name_empty_host_name,
    true,
    client().replace(0, "0003000000").encode()
);

// RFC 8446:2674 key_exchange<1..2^16-1>; 4739–4743 decode_error.
rejects!(
    ch_key_share_empty_key_exchange,
    true,
    client().replace(51, "0004001d0000").encode()
);

// RFC 8446:2699 client_shares is a list of KeyShareEntry; 4739–4743 decode_error.
rejects!(
    ch_key_share_trailing_byte_after_entries,
    true,
    client()
        .replace(51, &format!("0025001d0020{CLIENT_SHARE}00"))
        .encode()
);

// RFC 8446:2674 key_exchange<1..2^16-1>; 4739–4743 decode_error.
rejects!(
    ch_key_share_empty_key_before_selected_entry,
    true,
    client()
        .replace(
            51,
            &format!("00280017 0000 001d0020{CLIENT_SHARE}").replace(' ', "")
        )
        .encode()
);

// RFC 8446:5778–5790 missing_extension.
rejects!(
    ch_missing_signature_algorithms,
    true,
    client().without(13).encode()
);

// RFC 8446:5778–5790 missing_extension.
rejects!(
    ch_missing_supported_groups,
    true,
    client().without(10).encode()
);

// RFC 8446:1760–1762 process it as HelloRetryRequest.
rejects!(sh_hello_retry_request_random, false, {
    let mut p = server();
    p.random = hex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");
    p.encode()
});

// RFC 8446:1997–2001 and table 2007–2052 illegal_parameter.
rejects!(
    sh_contains_server_name,
    false,
    server().with(0, "").encode()
);

// RFC 8446:1997–2001 and table 2007–2052 illegal_parameter.
rejects!(
    sh_contains_supported_groups,
    false,
    server().with(10, "0002001d").encode()
);

// RFC 8446:1997–2001 and table 2007–2052 illegal_parameter.
rejects!(
    sh_contains_signature_algorithms,
    false,
    server().with(13, "00020804").encode()
);

// RFC 8446:1997–2001 and table 2007–2052 illegal_parameter.
rejects!(
    sh_contains_psk_key_exchange_modes,
    false,
    server().with(45, "0101").encode()
);

// RFC 8446:2674 key_exchange<1..2^16-1>; 4739–4743 decode_error.
rejects!(
    sh_key_share_empty_key_exchange,
    false,
    server().replace(51, "001d0000").encode()
);
