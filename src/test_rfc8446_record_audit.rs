//! P4 audit: bertie's record layer (`src/tls13record.rs` and the plaintext
//! record functions of `src/tls13formats.rs`) against the RFC 8446 §5 spec in
//! `tls13formats::rfc8446_record_spec`.
//!
//! RFC 8448 §3 is the vector source. Its records are protected with
//! TLS_AES_128_GCM_SHA256; bertie implements only ChaCha20-Poly1305 and the
//! repository has no AES-GCM. So the printed protected records are checked by
//! the spec (header, lengths, inner plaintext of the printed payload), and
//! bertie encrypts each printed payload under the printed IV and sequence
//! number with a ChaCha20-Poly1305 test key: its header must equal the printed
//! one and its body must be the AEAD of the spec's nonce, inner plaintext and
//! header. The AEAD is trusted (TRUSTED.md); nothing here tests it.
//!
//! Every audit record is a valid one with one minimal change, built with the
//! test key so that the AEAD verifies whenever the change is not in the
//! authenticated bytes. A failing test is a deviation to record in NOTES.md,
//! not something to weaken. The `deviation_*` tests are the run-1 deviations,
//! closed by #114; they now check that spec and bertie agree.

use std::{vec, vec::Vec};

use super::*;
use crate::test_hello_rejects::{RFC8448_CLIENT_HELLO, RFC8448_SERVER_HELLO};
use crate::test_rfc8446_auth_audit::{
    RFC8448_CERTIFICATE, RFC8448_CERTIFICATE_VERIFY, RFC8448_CLIENT_FINISHED,
    RFC8448_ENCRYPTED_EXTENSIONS, RFC8448_SERVER_FINISHED,
};
use crate::tls13formats::{handshake_data::HandshakeData, rfc8446_record_spec as spec};

// Traffic IVs printed in RFC 8448 §3: server handshake (line 372), client
// handshake (611, "read traffic keys" of the server), server application
// (597), client application (718).
const SERVER_HANDSHAKE_IV: &str = "5d313eb2671276ee13000b30";
const CLIENT_HANDSHAKE_IV: &str = "5bd3c71b836e0b76bb73265f";
const SERVER_APPLICATION_IV: &str = "cf782b88dd83549aadf1e984";
const CLIENT_APPLICATION_IV: &str = "5b78923dee08579033e523d9";

// RFC 8448 line 490 (679 octets).
const SERVER_FLIGHT_RECORD: &str = concat!(
    "17030302a2d1ff334a56f5bff6594a07cc87b580233f500f45e489e7f33af35e",
    "df7869fcf40aa40aa2b8ea73f848a7ca07612ef9f945cb960b4068905123ea78",
    "b111b429ba9191cd05d2a389280f526134aadc7fc78c4b729df828b5ecf7b13b",
    "d9aefb0e57f271585b8ea9bb355c7c79020716cfb9b1183ef3ab20e37d57a6b9",
    "d7477609aee6e122a4cf51427325250c7d0e509289444c9b3a648f1d71035d2e",
    "d65b0e3cdd0cbae8bf2d0b227812cbb360987255cc744110c453baa4fcd61092",
    "8d809810e4b7ed1a8fd991f06aa6248204797e36a6a73b70a2559c09ead68694",
    "5ba246ab66e5edd8044b4c6de3fcf2a89441ac66272fd8fb330ef8190579b368",
    "4596c960bd596eea520a56a8d650f563aad27409960dca63d3e688611ea5e22f",
    "4415cf9538d51a200c27034272968a264ed6540c84838d89f72c24461aad6d26",
    "f59ecaba9acbbb317b66d902f4f292a36ac1b639c637ce343117b65962224531",
    "7b49eeda0c6258f100d7d961ffb138647e92ea330faeea6dfa31c7a84dc3bd7e",
    "1b7a6c7178af36879018e3f252107f243d243dc7339d5684c8b0378bf30244da",
    "8c87c843f5e56eb4c5e8280a2b48052cf93b16499a66db7cca71e4599426f7d4",
    "61e66f99882bd89fc50800becca62d6c74116dbd2972fda1fa80f85df881edbe",
    "5a37668936b335583b599186dc5c6918a396fa48a181d6b6fa4f9d62d513afbb",
    "992f2b992f67f8afe67f76913fa388cb5630c8ca01e0c65d11c66a1e2ac4c859",
    "77b7c7a6999bbf10dc35ae69f5515614636c0b9b68c19ed2e31c0b3b66763038",
    "ebba42f3b38edc0399f3a9f23faa63978c317fc9fa66a73f60f0504de93b5b84",
    "5e275592c12335ee340bbc4fddd502784016e4b3be7ef04dda49f4b440a30cb5",
    "d2af939828fd4ae3794e44f94df5a631ede42c1719bfdabf0253fe5175be898e",
    "750edc53370d2b",
);

// RFC 8448 line 701 (58 octets).
const CLIENT_FINISHED_RECORD: &str = concat!(
    "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc",
    "44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
);

// RFC 8448 line 778 (205 octets).
const NEW_SESSION_TICKET: &str = concat!(
    "040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec9000000",
    "00262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785a",
    "bc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827",
    "db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529",
    "513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea61764",
    "6fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934a",
    "e4d3570008002a000400000400",
);

// RFC 8448 line 798 (227 octets).
const NEW_SESSION_TICKET_RECORD: &str = concat!(
    "17030300de3a6b8f90414a97d6959c3487680de5134a2b240e6cffac116e95d4",
    "1d6af8f6b580dcf3d11d63c758db289a015940252f55713e061dc13e078891a3",
    "8efbcf5753ad8ef170ad3c7353d16d9da773b9ca7f2b9fa1b6c0d4a3d03f75e0",
    "9c30ba1e62972ac46f75f7b981be63439b2999ce13064615139891d5e4c5b406",
    "f16e3fc181a77ca475840025db2f0a77f81b5ab05b94c01346755f69232c8651",
    "9d86cbeeac87aac347d143f9605d64f650db4d023e70e952ca49fe5137121c74",
    "bc2697687e248746d6df353005f3bce18696129c8153556b3b6c6779b37bf159",
    "85684f",
);

// RFC 8448 line 820 (72 octets).
const CLIENT_APPLICATION_DATA_RECORD: &str = concat!(
    "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f",
    "2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae6",
    "3aeebb21694915e4",
);

// RFC 8448 line 831 (72 octets).
const SERVER_APPLICATION_DATA_RECORD: &str = concat!(
    "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36",
    "e30efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf33254",
    "0dd032e167c2955d",
);

// RFC 8448 line 847 (24 octets).
const CLIENT_ALERT_RECORD: &str = "1703030013c9872760655666b74d7ff1153efd6db6d0b0e3";

// RFC 8448 line 854 (24 octets).
const SERVER_ALERT_RECORD: &str = "1703030013b58fd67166ebf599d24720cfbe7efa7a8864a9";

// RFC 8448 line 816 (50 octets).
const APPLICATION_DATA: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f3031",
);

const SH: u8 = spec::HANDSHAKE;
const SA: u8 = spec::ALERT;
const SD: u8 = spec::APPLICATION_DATA;
const SC: u8 = spec::CHANGE_CIPHER_SPEC;

fn hex(s: &str) -> Vec<u8> {
    Bytes::from_hex(s).declassify()
}

/// Runs `f` on a thread with a large stack. The spec's backward scan
/// recurses once per padding byte, and some audit records carry 2^14 of them.
fn big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(1 << 28)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

fn bytes_of(v: &[u8]) -> Bytes {
    Bytes::from(v.to_vec())
}

/// RFC 8448 uses AES-128-GCM; bertie needs a 32-byte ChaCha20-Poly1305 key.
fn key_iv(iv: &[u8]) -> AeadKeyIV {
    let key = AeadKey::new(
        Bytes::from(vec![0x42u8; 32]),
        AeadAlgorithm::Chacha20Poly1305,
    );
    AeadKeyIV::new(key, bytes_of(iv))
}

fn test_key_iv() -> AeadKeyIV {
    key_iv(&hex(SERVER_APPLICATION_IV))
}

/// A printed protected record: who sent it under which IV and sequence
/// number, its inner type and content, and the complete record.
struct Protected {
    name: &'static str,
    iv: &'static str,
    seq: u64,
    content_type: ContentType,
    content: Vec<u8>,
    record: Vec<u8>,
}

fn rfc8448_protected_records() -> Vec<Protected> {
    let flight = [
        RFC8448_ENCRYPTED_EXTENSIONS,
        RFC8448_CERTIFICATE,
        RFC8448_CERTIFICATE_VERIFY,
        RFC8448_SERVER_FINISHED,
    ]
    .concat();
    let close_notify = vec![1u8, 0];
    let record = |name, iv, seq, content_type, content: &str, record: &str| Protected {
        name,
        iv,
        seq,
        content_type,
        content: hex(content),
        record: hex(record),
    };
    let mut records = vec![
        record(
            "server handshake flight",
            SERVER_HANDSHAKE_IV,
            0,
            ContentType::Handshake,
            &flight,
            SERVER_FLIGHT_RECORD,
        ),
        record(
            "client Finished",
            CLIENT_HANDSHAKE_IV,
            0,
            ContentType::Handshake,
            RFC8448_CLIENT_FINISHED,
            CLIENT_FINISHED_RECORD,
        ),
        record(
            "NewSessionTicket",
            SERVER_APPLICATION_IV,
            0,
            ContentType::Handshake,
            NEW_SESSION_TICKET,
            NEW_SESSION_TICKET_RECORD,
        ),
        record(
            "client application data",
            CLIENT_APPLICATION_IV,
            0,
            ContentType::ApplicationData,
            APPLICATION_DATA,
            CLIENT_APPLICATION_DATA_RECORD,
        ),
        record(
            "server application data",
            SERVER_APPLICATION_IV,
            1,
            ContentType::ApplicationData,
            APPLICATION_DATA,
            SERVER_APPLICATION_DATA_RECORD,
        ),
    ];
    for (name, iv, seq, rec) in [
        (
            "client close_notify",
            CLIENT_APPLICATION_IV,
            1,
            CLIENT_ALERT_RECORD,
        ),
        (
            "server close_notify",
            SERVER_APPLICATION_IV,
            2,
            SERVER_ALERT_RECORD,
        ),
    ] {
        records.push(Protected {
            name,
            iv,
            seq,
            content_type: ContentType::Alert,
            content: close_notify.clone(),
            record: hex(rec),
        });
    }
    records
}

/// content ‖ type ‖ zeros(pad) (RFC 8446:4450–4454).
fn inner(content: &[u8], content_type: u8, pad: usize) -> Vec<u8> {
    [content, &[content_type], &vec![0u8; pad]].concat()
}

/// The TLSCiphertext header for `length` bytes of encrypted_record.
fn header(length: usize) -> [u8; 5] {
    [23, 3, 3, (length >> 8) as u8, length as u8]
}

/// `hdr` followed by the AEAD of `plain` under the spec nonce for `seq`,
/// with `hdr` as additional data: a record the AEAD accepts with that header.
fn seal(kiv: &AeadKeyIV, seq: u64, hdr: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce = bytes_of(&spec::spec_nonce(&kiv.iv.declassify(), seq));
    let body = aead_encrypt(&kiv.key, &nonce, &bytes_of(plain), &bytes_of(hdr)).unwrap();
    [hdr, &body.declassify()].concat()
}

/// A correctly framed protected record holding `plain`.
fn protect(kiv: &AeadKeyIV, seq: u64, plain: &[u8]) -> Vec<u8> {
    seal(kiv, seq, &header(plain.len() + 16), plain)
}

/// The spec's receiver (RFC 8446 §5.2, §5.4): `Some((type, content))` exactly
/// when the record reads, decrypts with the spec nonce and its own header as
/// additional data, and no receiver rule rejects it.
fn spec_receive(kiv: &AeadKeyIV, seq: u64, rec: &[u8]) -> Option<(u8, Vec<u8>)> {
    let c = spec::read_ciphertext(rec)?;
    if spec::ciphertext_must_reject(&c) {
        return None;
    }
    let nonce = bytes_of(&spec::spec_nonce(&kiv.iv.declassify(), seq));
    let ad = bytes_of(&rec[0..5]);
    let plain = aead_decrypt(&kiv.key, &nonce, &bytes_of(&c.encrypted_record), &ad).ok()?;
    let p = spec::read_inner_plaintext(&plain.declassify())?;
    if spec::inner_plaintext_must_reject(&p) {
        return None;
    }
    Some((p.content_type, p.content))
}

fn bertie_receive(kiv: &AeadKeyIV, seq: u64, rec: &[u8]) -> Option<(u8, Vec<u8>)> {
    decrypt_record_payload(kiv, seq, &bytes_of(rec))
        .ok()
        .map(|(ct, content)| (ct as u8, content.declassify()))
}

/// The spec's sender (RFC 8446 §5.2–5.4): `rec` is a well-formed
/// TLSCiphertext whose encrypted_record is the AEAD, under the spec nonce for
/// `seq` and with the header as additional data, of a well-formed
/// TLSInnerPlaintext reading as (`content`, `content_type`, `pad`).
fn spec_written(
    kiv: &AeadKeyIV,
    seq: u64,
    rec: &[u8],
    content: &[u8],
    content_type: u8,
    pad: usize,
) -> bool {
    let plain = inner(content, content_type, pad);
    let read = spec::read_inner_plaintext(&plain);
    let inner_ok = read.as_ref().is_some_and(|p| {
        spec::inner_plaintext_well_formed(p)
            && p.content == content
            && p.content_type == content_type
            && p.padding == pad
    });
    let outer_ok = spec::read_ciphertext(rec).is_some_and(|c| spec::ciphertext_well_formed(&c));
    inner_ok && outer_ok && rec == seal(kiv, seq, &rec[0..5], &plain).as_slice()
}

fn bertie_encrypt(ct: ContentType, content: &[u8], pad: usize) -> Option<Vec<u8>> {
    encrypt_record_payload(&test_key_iv(), 7, ct, bytes_of(content), pad)
        .ok()
        .map(|r| r.declassify())
}

/// A TLSPlaintext record (RFC 8446:4384–4389).
fn plaintext(content_type: u8, version: u16, fragment: &[u8]) -> Vec<u8> {
    let n = fragment.len();
    let v = version.to_be_bytes();
    [
        &[content_type, v[0], v[1], (n >> 8) as u8, n as u8],
        fragment,
    ]
    .concat()
}

/// The spec's receiver on the TLSPlaintext at the start of `rec`.
fn spec_plaintext(rec: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    let (p, consumed) = spec::read_plaintext(rec)?;
    if spec::plaintext_must_reject(&p) {
        return None;
    }
    Some((p.content_type, p.fragment, consumed))
}

fn bertie_check(rec: &[u8]) -> Result<(Vec<u8>, usize), TLSError> {
    check_handshake_record(&bytes_of(rec)).map(|(hd, n)| (hd.to_bytes().declassify(), n))
}

fn bertie_get(rec: &[u8]) -> Result<Vec<u8>, TLSError> {
    get_handshake_record(&bytes_of(rec)).map(|hd| hd.to_bytes().declassify())
}

/// `handshake_record(fragment)`, and whether the spec reads it as exactly one
/// well-formed handshake record carrying `fragment`.
fn bertie_handshake_record(fragment: &[u8]) -> (Option<Vec<u8>>, bool) {
    let out = handshake_record(HandshakeData::from(bytes_of(fragment)))
        .ok()
        .map(|r| r.declassify());
    let ok = out.as_ref().is_some_and(|r| {
        spec::read_plaintext(r).is_some_and(|(p, consumed)| {
            consumed == r.len()
                && p.content_type == SH
                && p.fragment == fragment
                && spec::plaintext_well_formed(&p)
        })
    });
    (out, ok)
}

// ---- Vectors ----

/// RFC 8446:4605–4614 on the printed IVs and the sequence numbers the §3
/// records use, plus two values that exercise every counter byte. The
/// expected nonces are worked out by hand from the RFC's formula.
#[test]
fn rfc8448_nonces() {
    let cases = [
        (SERVER_HANDSHAKE_IV, 0, "5d313eb2671276ee13000b30"),
        (CLIENT_HANDSHAKE_IV, 0, "5bd3c71b836e0b76bb73265f"),
        (SERVER_APPLICATION_IV, 0, "cf782b88dd83549aadf1e984"),
        (SERVER_APPLICATION_IV, 1, "cf782b88dd83549aadf1e985"),
        (SERVER_APPLICATION_IV, 2, "cf782b88dd83549aadf1e986"),
        (CLIENT_APPLICATION_IV, 0, "5b78923dee08579033e523d9"),
        (CLIENT_APPLICATION_IV, 1, "5b78923dee08579033e523d8"),
        (
            SERVER_HANDSHAKE_IV,
            0x0102030405060708,
            "5d313eb2661075ea16060c38",
        ),
        (SERVER_HANDSHAKE_IV, u64::MAX, "5d313eb298ed8911ecfff4cf"),
        // iv_length 8 (the minimum, RFC 8446:4601–4604): no zero padding.
        ("671276ee13000b30", u64::MAX, "98ed8911ecfff4cf"),
    ];
    for (iv, seq, expected) in cases {
        let iv = hex(iv);
        assert_eq!(spec::spec_nonce(&iv, seq), hex(expected), "spec, {seq}");
        let bertie = derive_iv_ctr(&bytes_of(&iv), seq).declassify();
        assert_eq!(bertie, hex(expected), "bertie, {seq}");
    }
}

/// Every protected record of RFC 8448 §3 read by the spec: outer type 23,
/// version 0x0303, length = payload + type + 16-byte tag (no padding), no
/// receiver rule rejects it, and it is well formed. The printed payload plus
/// its type is a well-formed TLSInnerPlaintext without padding.
#[test]
fn rfc8448_protected_records_spec() {
    for r in rfc8448_protected_records() {
        let c = spec::read_ciphertext(&r.record).expect(r.name);
        assert_eq!((c.opaque_type, c.version), (23, 0x0303), "{}", r.name);
        assert_eq!(
            c.encrypted_record.len(),
            r.content.len() + 1 + 16,
            "{}",
            r.name
        );
        assert!(!spec::ciphertext_must_reject(&c), "{}", r.name);
        assert!(spec::ciphertext_well_formed(&c), "{}", r.name);
        let p =
            spec::read_inner_plaintext(&inner(&r.content, r.content_type as u8, 0)).expect(r.name);
        assert_eq!(
            (p.content_type, p.padding),
            (r.content_type as u8, 0),
            "{}",
            r.name
        );
        assert_eq!(p.content, r.content, "{}", r.name);
        assert!(!spec::inner_plaintext_must_reject(&p), "{}", r.name);
        assert!(spec::inner_plaintext_well_formed(&p), "{}", r.name);
    }
}

/// bertie encrypts each printed payload under the printed IV and sequence
/// number (test key): the header is the printed one, the body is the AEAD of
/// the spec's nonce, inner plaintext and header, and bertie and the spec both
/// read the record back as the printed type and content.
#[test]
fn rfc8448_protected_records_bertie() {
    for r in rfc8448_protected_records() {
        let kiv = key_iv(&hex(r.iv));
        let ty = r.content_type as u8;
        let rec = encrypt_record_payload(&kiv, r.seq, r.content_type, bytes_of(&r.content), 0)
            .expect(r.name)
            .declassify();
        assert_eq!(rec[0..5], r.record[0..5], "{}", r.name);
        assert_eq!(rec.len(), r.record.len(), "{}", r.name);
        assert!(
            spec_written(&kiv, r.seq, &rec, &r.content, ty, 0),
            "{}",
            r.name
        );
        let expected = Some((ty, r.content.clone()));
        assert_eq!(
            spec_receive(&kiv, r.seq, &rec),
            expected,
            "spec, {}",
            r.name
        );
        assert_eq!(
            bertie_receive(&kiv, r.seq, &rec),
            expected,
            "bertie, {}",
            r.name
        );
        // Another sequence number gives another nonce: both reject.
        assert_eq!(spec_receive(&kiv, r.seq + 1, &rec), None, "{}", r.name);
        assert_eq!(bertie_receive(&kiv, r.seq + 1, &rec), None, "{}", r.name);
    }
}

/// The ServerHello record of RFC 8448 §3 (line 354): the spec reads type 22,
/// version 0x0303 and the ServerHello, consuming all 95 bytes; bertie returns
/// the same fragment and length, and writes the same record.
#[test]
fn rfc8448_server_hello_record() {
    let sh = hex(RFC8448_SERVER_HELLO);
    let rec = plaintext(SH, 0x0303, &sh);
    let (p, consumed) = spec::read_plaintext(&rec).unwrap();
    assert_eq!((p.content_type, p.version, consumed), (SH, 0x0303, 95));
    assert_eq!(p.fragment, sh);
    assert!(!spec::plaintext_must_reject(&p) && spec::plaintext_well_formed(&p));
    assert_eq!(bertie_check(&rec), Ok((sh.clone(), 95)));
    assert_eq!(bertie_get(&rec), Ok(sh.clone()));
    assert_eq!(bertie_handshake_record(&sh), (Some(rec), true));
}

/// legacy_record_version (stricter; interop). The ClientHello record of RFC
/// 8448 §3 (line 201) carries 0x0301, which RFC 8446:4394–4398 allows on an
/// initial ClientHello and tells the receiver to ignore. The spec accepts it
/// (well formed); bertie rejects it with PROTOCOL_VERSION_ALERT. This test
/// documents that behaviour; it is not changed here. With 0x0303 bertie
/// returns the fragment, and it writes 0x0303 itself.
#[test]
fn rfc8448_client_hello_record_legacy_version() {
    let ch = hex(RFC8448_CLIENT_HELLO);
    let rec = plaintext(SH, 0x0301, &ch);
    let (p, consumed) = spec::read_plaintext(&rec).unwrap();
    assert_eq!((p.content_type, p.version, consumed), (SH, 0x0301, 201));
    assert_eq!(p.fragment, ch);
    assert!(!spec::plaintext_must_reject(&p) && spec::plaintext_well_formed(&p));
    assert_eq!(bertie_check(&rec), Err(PROTOCOL_VERSION_ALERT));
    assert_eq!(bertie_get(&rec), Err(PROTOCOL_VERSION_ALERT));
    let rec = plaintext(SH, 0x0303, &ch);
    assert_eq!(bertie_check(&rec), Ok((ch.clone(), 201)));
    assert_eq!(bertie_handshake_record(&ch), (Some(rec), true));
}

/// The callers step only their own direction's counter by one, use the
/// state's counter for the record, and refuse u64::MAX (RFC 8446:4572–4581).
#[test]
fn callers_step_their_own_counter() {
    let (a, b) = (hex(CLIENT_HANDSHAKE_IV), hex(SERVER_HANDSHAKE_IV));
    let fin_bytes = hex(RFC8448_CLIENT_FINISHED);
    let fin = || HandshakeData::from(Bytes::from(fin_bytes.clone()));

    let st = DuplexCipherStateH::new(key_iv(&a), 5, key_iv(&b), 9);
    let (rec, st) = encrypt_handshake(fin(), 0, st).unwrap();
    assert_eq!((st.sender_counter, st.receiver_counter), (6, 9));
    assert!(spec_written(
        &key_iv(&a),
        5,
        &rec.declassify(),
        &fin_bytes,
        SH,
        0
    ));
    let peer = DuplexCipherStateH::new(key_iv(&b), 3, key_iv(&a), 5);
    let (hd, peer) = decrypt_handshake(&rec, peer).unwrap();
    assert_eq!(hd.to_bytes().declassify(), fin_bytes);
    assert_eq!((peer.sender_counter, peer.receiver_counter), (3, 6));

    let max = DuplexCipherStateH::new(key_iv(&a), u64::MAX, key_iv(&b), 0);
    assert!(encrypt_handshake(fin(), 0, max).is_err());
    let rec = encrypt_record_payload(
        &key_iv(&a),
        u64::MAX,
        ContentType::Handshake,
        Bytes::from(fin_bytes.clone()),
        0,
    )
    .unwrap();
    let max = DuplexCipherStateH::new(key_iv(&b), 0, key_iv(&a), u64::MAX);
    assert!(decrypt_handshake(&rec, max).is_err());

    let data = hex(APPLICATION_DATA);
    let state1 = |n1, n2| {
        let k = TagKey {
            alg: HashAlgorithm::SHA256,
            tag: crate::tls13keyscheduler::key_names::TLSnames::EAM,
            val: Bytes::new(),
        };
        duplex_cipher_state1(
            AeadAlgorithm::Chacha20Poly1305,
            key_iv(&a),
            n1,
            key_iv(&b),
            n2,
            k,
        )
    };
    let (rec, st) = encrypt_data(AppData::new(Bytes::from(data.clone())), 0, state1(5, 9)).unwrap();
    assert_eq!((st.2, st.4), (6, 9));
    assert!(spec_written(
        &key_iv(&a),
        5,
        &rec.declassify(),
        &data,
        SD,
        0
    ));
    let peer = duplex_cipher_state1(
        AeadAlgorithm::Chacha20Poly1305,
        key_iv(&b),
        1,
        key_iv(&a),
        5,
        st.5,
    );
    let (ad, peer) = decrypt_data(&rec, peer).unwrap();
    assert_eq!(ad.into_raw().declassify(), data);
    assert_eq!((peer.2, peer.4), (1, 6));
    let peer = duplex_cipher_state1(
        AeadAlgorithm::Chacha20Poly1305,
        key_iv(&b),
        1,
        key_iv(&a),
        5,
        peer.5,
    );
    let (ct, content, peer) = decrypt_data_or_hs(&rec, peer).unwrap();
    assert!(ct == ContentType::ApplicationData && content.declassify() == data);
    assert_eq!((peer.2, peer.4), (1, 6));

    let rec = encrypt_close_notify(state1(8, 0)).unwrap().declassify();
    assert!(spec_written(&key_iv(&a), 8, &rec, &[1, 0], SA, 0));

    assert!(encrypt_data(
        AppData::new(Bytes::from(data.clone())),
        0,
        state1(u64::MAX, 0)
    )
    .is_err());
    let rec = encrypt_record_payload(
        &key_iv(&b),
        u64::MAX,
        ContentType::ApplicationData,
        Bytes::from(data.clone()),
        0,
    )
    .unwrap();
    assert!(decrypt_data(&rec, state1(0, u64::MAX)).is_err());
    assert!(decrypt_data_or_hs(&rec, state1(0, u64::MAX)).is_err());
}

// ---- Deviation audit: receiver (decrypt) ----

/// A protected record the spec rejects; bertie must reject it too.
macro_rules! receiver_rejects {
    ($name:ident, $rec:expr) => {
        #[test]
        fn $name() {
            let kiv = test_key_iv();
            let rec: Vec<u8> = $rec(&kiv);
            assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
            assert_eq!(
                bertie_receive(&kiv, 7, &rec),
                None,
                "bertie accepts what the spec rejects"
            );
        }
    };
}

fn valid(kiv: &AeadKeyIV) -> Vec<u8> {
    protect(kiv, 7, &inner(&hex(APPLICATION_DATA), SD, 3))
}

receiver_rejects!(ciphertext_length_one_more, |kiv: &AeadKeyIV| {
    let mut r = valid(kiv);
    r[4] += 1;
    r
});
receiver_rejects!(ciphertext_length_one_less, |kiv: &AeadKeyIV| {
    let mut r = valid(kiv);
    r[4] -= 1;
    r
});
receiver_rejects!(
    ciphertext_length_one_more_authenticated,
    |kiv: &AeadKeyIV| {
        let plain = inner(&hex(APPLICATION_DATA), SD, 3);
        seal(kiv, 7, &header(plain.len() + 17), &plain)
    }
);
receiver_rejects!(
    ciphertext_length_one_less_authenticated,
    |kiv: &AeadKeyIV| {
        let plain = inner(&hex(APPLICATION_DATA), SD, 3);
        seal(kiv, 7, &header(plain.len() + 15), &plain)
    }
);
receiver_rejects!(ciphertext_truncated_header, |kiv: &AeadKeyIV| valid(kiv)
    [0..4]
    .to_vec());
receiver_rejects!(ciphertext_undefined_outer_type, |kiv: &AeadKeyIV| {
    let plain = inner(&hex(APPLICATION_DATA), SD, 3);
    let mut h = header(plain.len() + 16);
    h[0] = 99;
    seal(kiv, 7, &h, &plain)
});
receiver_rejects!(ciphertext_wrong_sequence_number, |kiv: &AeadKeyIV| {
    protect(kiv, 8, &inner(&hex(APPLICATION_DATA), SD, 3))
});
receiver_rejects!(ciphertext_tag_altered, |kiv: &AeadKeyIV| {
    let mut r = valid(kiv);
    let last = r.len() - 1;
    r[last] ^= 1;
    r
});
receiver_rejects!(inner_all_zeros, |kiv: &AeadKeyIV| protect(
    kiv, 7, &[0u8; 10]
));
receiver_rejects!(inner_empty, |kiv: &AeadKeyIV| protect(kiv, 7, &[]));
receiver_rejects!(inner_undefined_type, |kiv: &AeadKeyIV| {
    protect(kiv, 7, &inner(&hex(APPLICATION_DATA), 24, 0))
});
receiver_rejects!(inner_undefined_type_before_padding, |kiv: &AeadKeyIV| {
    protect(kiv, 7, &inner(&[23, 23], 99, 5))
});

/// Records at the limits that both accept, returning the spec's content.
#[test]
fn receiver_accepts_at_the_limits() {
    big_stack(|| {
        let kiv = test_key_iv();
        let big = vec![0xabu8; spec::MAX_PLAINTEXT];
        let cases = [
            // TLSInnerPlaintext exactly 2^14 + 1 (RFC 8446:4671–4673). With a
            // 16-byte tag this is the largest record either accepts; a
            // TLSCiphertext.length of 2^14 + 256 carries an inner plaintext
            // over the limit (`receiver_inner_plaintext_over_the_limit`).
            (inner(&big, SD, 0), SD, big.clone()),
            // Zero-length application data, padded (4631–4633).
            (inner(&[], SD, 40), SD, vec![]),
            (inner(&[1, 0], SA, 0), SA, vec![1, 0]),
            (inner(&[7], SH, 2), SH, vec![7]),
        ];
        assert_eq!(cases[0].0.len(), spec::MAX_INNER_PLAINTEXT);
        for (plain, ty, content) in cases {
            let rec = protect(&kiv, 7, &plain);
            assert_eq!(spec_receive(&kiv, 7, &rec), Some((ty, content.clone())));
            assert_eq!(bertie_receive(&kiv, 7, &rec), Some((ty, content)));
        }
    });
}

/// Stricter than RFC 8446 (not deviations): the spec's receiver accepts these
/// (the outer type and legacy_record_version of a TLSCiphertext are sender
/// rules, 4457–4458,4487–4499; 4398 says to ignore the version), bertie
/// rejects them.
#[test]
fn receiver_stricter_than_rfc() {
    let kiv = test_key_iv();
    let plain = inner(&hex(APPLICATION_DATA), SD, 3);
    let content = Some((SD, hex(APPLICATION_DATA)));
    for (ty, version) in [(22u8, [3u8, 3u8]), (21, [3, 3]), (23, [3, 1]), (23, [3, 4])] {
        let mut h = header(plain.len() + 16);
        h[0] = ty;
        h[1..3].copy_from_slice(&version);
        let rec = seal(&kiv, 7, &h, &plain);
        assert_eq!(spec_receive(&kiv, 7, &rec), content, "{ty} {version:?}");
        let c = spec::read_ciphertext(&rec).unwrap();
        assert!(!spec::ciphertext_well_formed(&c));
        assert_eq!(bertie_receive(&kiv, 7, &rec), None, "{ty} {version:?}");
    }
}

/// RFC 8446:4671–4673 with 4402–4405: an encoded TLSInnerPlaintext over
/// 2^14 + 1 bytes is a record_overflow on receipt (the wider reading, Andrew
/// 2026-11-30; it was sender-only in P4 run 1). Each record authenticates
/// and stays within the TLSCiphertext limit; both reject. The last case is a
/// record of exactly TLSCiphertext.length 2^14 + 256 (inner 2^14 + 240).
#[test]
fn receiver_inner_plaintext_over_the_limit() {
    big_stack(|| {
        let kiv = test_key_iv();
        let big = vec![0xabu8; spec::MAX_PLAINTEXT];
        let over = vec![0xabu8; spec::MAX_PLAINTEXT + 1];
        let at_ciphertext_limit = inner(&big, SD, spec::MAX_CIPHERTEXT - 17 - big.len());
        assert_eq!(
            protect(&kiv, 7, &at_ciphertext_limit).len(),
            5 + spec::MAX_CIPHERTEXT
        );
        for plain in [inner(&big, SD, 1), inner(&over, SD, 0), at_ciphertext_limit] {
            assert!(plain.len() > spec::MAX_INNER_PLAINTEXT);
            let rec = protect(&kiv, 7, &plain);
            let p = spec::read_inner_plaintext(&plain).unwrap();
            assert!(spec::inner_plaintext_must_reject(&p));
            assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
            assert_eq!(bertie_receive(&kiv, 7, &rec), None, "bertie accepts");
        }
    });
}

// ---- Deviation audit: sender (encrypt) ----

/// bertie's encrypt writes well-formed records at and inside the limits.
#[test]
fn encrypt_within_the_limits() {
    big_stack(|| {
        let kiv = test_key_iv();
        let cases: [(ContentType, usize, usize); 6] = [
            (ContentType::ApplicationData, spec::MAX_PLAINTEXT, 0),
            (ContentType::ApplicationData, 0, spec::MAX_PLAINTEXT),
            (ContentType::ApplicationData, 0, 0),
            (ContentType::ApplicationData, 100, 1000),
            (ContentType::Handshake, 1, spec::MAX_PLAINTEXT - 1),
            (ContentType::Alert, 2, 3),
        ];
        for (ct, n, pad) in cases {
            let content = vec![0x5au8; n];
            let rec = bertie_encrypt(ct, &content, pad).unwrap();
            assert!(
                spec_written(&kiv, 7, &rec, &content, ct as u8, pad),
                "{n} {pad}"
            );
        }
    });
}

/// bertie refuses a payload or a padding over 2^14 on its own.
#[test]
fn encrypt_refuses_each_over_the_limit() {
    let content = vec![0x5au8; spec::MAX_PLAINTEXT + 1];
    assert!(bertie_encrypt(ContentType::ApplicationData, &content, 0).is_none());
    assert!(bertie_encrypt(ContentType::ApplicationData, &[], spec::MAX_PLAINTEXT + 1).is_none());
}

// ---- Deviation audit: plaintext records ----

macro_rules! plaintext_rejects {
    ($name:ident, $rec:expr) => {
        #[test]
        fn $name() {
            let rec: Vec<u8> = $rec;
            let whole = spec_plaintext(&rec).is_some_and(|(_, _, consumed)| consumed == rec.len());
            assert!(spec_plaintext(&rec).is_none() || !whole, "spec accepts");
            assert!(
                bertie_get(&rec).is_err(),
                "bertie accepts what the spec rejects"
            );
        }
    };
}

fn sh_record() -> Vec<u8> {
    plaintext(SH, 0x0303, &hex(RFC8448_SERVER_HELLO))
}

plaintext_rejects!(plaintext_length_one_more, {
    let mut r = sh_record();
    r[4] += 1;
    r
});
plaintext_rejects!(plaintext_truncated_header, sh_record()[0..4].to_vec());
plaintext_rejects!(plaintext_undefined_type, {
    let mut r = sh_record();
    r[0] = 99;
    r
});
plaintext_rejects!(plaintext_trailing_byte, [sh_record(), vec![0]].concat());

/// check_handshake_record reads one record at the start and reports what it
/// consumed, as the spec does; get_handshake_record requires the whole input.
#[test]
fn plaintext_consumed_length() {
    let sh = hex(RFC8448_SERVER_HELLO);
    let two = [sh_record(), sh_record()].concat();
    assert_eq!(spec_plaintext(&two), Some((SH, sh.clone(), 95)));
    assert_eq!(bertie_check(&two), Ok((sh.clone(), 95)));
    assert!(bertie_get(&two).is_err());
    let mut short = sh_record();
    short[4] -= 1;
    assert_eq!(spec_plaintext(&short), Some((SH, sh[0..89].to_vec(), 94)));
    assert_eq!(bertie_check(&short), Ok((sh[0..89].to_vec(), 94)));
    // Exactly 2^14 bytes of fragment (RFC 8446:4402–4403).
    let big = vec![0x5au8; spec::MAX_PLAINTEXT];
    let rec = plaintext(SH, 0x0303, &big);
    assert_eq!(spec_plaintext(&rec), Some((SH, big.clone(), rec.len())));
    assert_eq!(bertie_get(&rec), Ok(big.clone()));
    assert_eq!(bertie_handshake_record(&big), (Some(rec), true));
}

/// Stricter than RFC 8446 (not deviations): the spec's receiver accepts
/// these defined record types and versions (state-dependent, 4320–4322;
/// 4398), bertie's handshake record reader rejects them.
#[test]
fn plaintext_stricter_than_rfc() {
    let sh = hex(RFC8448_SERVER_HELLO);
    for (ty, version, err) in [
        (SD, 0x0303, APPLICATION_DATA_INSTEAD_OF_HANDSHAKE),
        (SA, 0x0303, APPLICATION_DATA_INSTEAD_OF_HANDSHAKE),
        (SC, 0x0303, APPLICATION_DATA_INSTEAD_OF_HANDSHAKE),
        (SH, 0x0301, PROTOCOL_VERSION_ALERT),
        (SH, 0x0304, PROTOCOL_VERSION_ALERT),
    ] {
        let rec = plaintext(ty, version, &sh);
        assert_eq!(
            spec_plaintext(&rec),
            Some((ty, sh.clone(), rec.len())),
            "{ty} {version}"
        );
        assert_eq!(bertie_get(&rec), Err(err), "{ty} {version}");
    }
}

/// Sender-only (RFC 8446:4350–4351): a zero-length handshake fragment. No
/// text tells the receiver to reject it; both accept.
#[test]
fn plaintext_sender_only_empty_handshake() {
    let rec = plaintext(SH, 0x0303, &[]);
    let (p, _) = spec::read_plaintext(&rec).unwrap();
    assert!(!spec::plaintext_well_formed(&p));
    assert_eq!(spec_plaintext(&rec), Some((SH, vec![], 5)));
    assert_eq!(bertie_get(&rec), Ok(vec![]));
}

// ---- Run-1 deviations, closed by #114 (a85902a) ----
//
// P4 run 1 recorded each case below as a deviation (NOTES.md, P4 audit
// table): the spec rejected or called the record not well formed, bertie
// accepted or wrote it. #114 fixed bertie; each test now checks that the spec
// and bertie agree. The names are kept so the run-1 table still points here.
// `src/test_record_rejects.rs` tests several of the same inputs for #114's
// exact error codes; this file compares against the spec.

/// RFC 8446:4504–4507,4563–4566: a TLSCiphertext.length over 2^14 + 256 is a
/// record_overflow. The record authenticates (2^14 content, 240 padding).
#[test]
fn deviation_receiver_ciphertext_over_the_limit() {
    big_stack(|| {
        let kiv = test_key_iv();
        let big = vec![0xabu8; spec::MAX_PLAINTEXT];
        let rec = protect(
            &kiv,
            7,
            &inner(&big, SD, spec::MAX_CIPHERTEXT - 16 - big.len()),
        );
        assert_eq!(rec.len(), 5 + spec::MAX_CIPHERTEXT + 1);
        assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
        assert_eq!(bertie_receive(&kiv, 7, &rec), None, "bertie accepts");
    });
}

/// RFC 8446:4304–4306: a protected change_cipher_spec record is an
/// unexpected_message.
#[test]
fn deviation_receiver_protected_change_cipher_spec() {
    let kiv = test_key_iv();
    let rec = protect(&kiv, 7, &inner(&[1], SC, 0));
    assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
    assert_eq!(bertie_receive(&kiv, 7, &rec), None, "bertie accepts");
}

/// RFC 8446:4634–4638: a handshake record with zero-length content is an
/// unexpected_message (here the type is followed by padding only).
#[test]
fn deviation_receiver_empty_handshake_content() {
    let kiv = test_key_iv();
    let rec = protect(&kiv, 7, &inner(&[], SH, 3));
    assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
    assert_eq!(bertie_receive(&kiv, 7, &rec), None, "bertie accepts");
}

/// RFC 8446:4634–4638: an alert record with zero-length content is an
/// unexpected_message.
#[test]
fn deviation_receiver_empty_alert_content() {
    let kiv = test_key_iv();
    let rec = protect(&kiv, 7, &inner(&[], SA, 0));
    assert_eq!(spec_receive(&kiv, 7, &rec), None, "spec accepts");
    assert_eq!(bertie_receive(&kiv, 7, &rec), None, "bertie accepts");
}

/// RFC 8446:4402–4405: a TLSPlaintext.length over 2^14 is a record_overflow.
#[test]
fn deviation_receiver_plaintext_over_the_limit() {
    let rec = plaintext(SH, 0x0303, &vec![0x5au8; spec::MAX_PLAINTEXT + 1]);
    assert_eq!(spec_plaintext(&rec), None, "spec accepts");
    assert!(bertie_check(&rec).is_err(), "bertie accepts");
}

/// RFC 8446:4671–4673: bertie's own TLSInnerPlaintext must not exceed
/// 2^14 + 1 bytes. It checks the payload and the padding separately.
#[test]
fn deviation_sender_inner_plaintext_over_the_limit() {
    big_stack(|| {
        let kiv = test_key_iv();
        for (n, pad) in [(spec::MAX_PLAINTEXT, 1), (1, spec::MAX_PLAINTEXT)] {
            let content = vec![0x5au8; n];
            if let Some(rec) = bertie_encrypt(ContentType::ApplicationData, &content, pad) {
                let written = spec_written(&kiv, 7, &rec, &content, SD, pad);
                assert!(
                    written,
                    "bertie writes {} bytes of inner plaintext",
                    n + 1 + pad
                );
            }
        }
    });
}

/// RFC 8446:4504–4505: bertie's own TLSCiphertext.length must not exceed
/// 2^14 + 256.
#[test]
fn deviation_sender_ciphertext_over_the_limit() {
    big_stack(|| {
        let kiv = test_key_iv();
        let content = vec![0x5au8; spec::MAX_PLAINTEXT];
        if let Some(rec) =
            bertie_encrypt(ContentType::ApplicationData, &content, spec::MAX_PLAINTEXT)
        {
            let c = spec::read_ciphertext(&rec).unwrap();
            assert!(
                spec::ciphertext_well_formed(&c),
                "TLSCiphertext.length {}",
                rec.len() - 5
            );
        }
    });
}

/// RFC 8446:4634–4636: bertie must not send handshake or alert records with
/// zero-length content.
#[test]
fn deviation_sender_empty_handshake_or_alert_content() {
    let kiv = test_key_iv();
    for ct in [ContentType::Handshake, ContentType::Alert] {
        if let Some(rec) = bertie_encrypt(ct, &[], 0) {
            assert!(
                spec_written(&kiv, 7, &rec, &[], ct as u8, 0),
                "type {}",
                ct as u8
            );
        }
    }
}

/// RFC 8446:4304–4306: the receiver aborts on a protected change_cipher_spec,
/// and well_formed includes every receiver rule (the P3 pattern); the
/// change_cipher_spec record of D.4 is the unencrypted one (7823–7825,4296).
#[test]
fn deviation_sender_protected_change_cipher_spec() {
    let kiv = test_key_iv();
    if let Some(rec) = bertie_encrypt(ContentType::ChangeCipherSpec, &[1], 0) {
        assert!(spec_written(&kiv, 7, &rec, &[1], SC, 0));
    }
}

/// RFC 8446:4353–4356,4800–4803: an alert record holds exactly one two-byte
/// alert.
#[test]
fn deviation_sender_alert_not_one_message() {
    let kiv = test_key_iv();
    for content in [vec![1u8], vec![1, 0, 1, 0]] {
        if let Some(rec) = bertie_encrypt(ContentType::Alert, &content, 0) {
            assert!(
                spec_written(&kiv, 7, &rec, &content, SA, 0),
                "{} bytes",
                content.len()
            );
        }
    }
}

/// RFC 8446:4402–4403: bertie's own TLSPlaintext.length must not exceed 2^14.
#[test]
fn deviation_sender_handshake_record_over_the_limit() {
    let fragment = vec![0x5au8; spec::MAX_PLAINTEXT + 1];
    let (out, well_formed) = bertie_handshake_record(&fragment);
    assert!(
        out.is_none() || well_formed,
        "bertie writes a {}-byte fragment",
        fragment.len()
    );
}

/// RFC 8446:4350–4351: bertie must not send a zero-length handshake fragment.
#[test]
fn deviation_sender_handshake_record_empty() {
    let (out, well_formed) = bertie_handshake_record(&[]);
    assert!(
        out.is_none() || well_formed,
        "bertie writes an empty handshake fragment"
    );
}
