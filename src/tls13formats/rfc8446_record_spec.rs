//! RFC 8446 §5 record layer, for bertie's enabled configuration.
//!
//! Out of scope: 0-RTT (`encrypt_zerortt` / `decrypt_zerortt` are dead code),
//! KeyUpdate and key changes (§4.6.3), record_size_limit (RFC 8449; bertie
//! rejects the extension), ChangeCipherSpec compatibility handling and
//! handshake-message fragmentation, coalescing and interleaving across records
//! (RFC 8446:4296–4310,4335–4348; state-dependent, P5), alert sending, and the
//! socket I/O in `src/stream`.
//!
//! The AEAD is trusted at the libcrux boundary (TRUSTED.md). Nothing here
//! models it: contracts state equality with `aead_encrypt` / `aead_decrypt`
//! on the arguments this spec computes (nonce, additional data, plaintext).
//!
//! The P3 predicates, per record structure:
//! - a reader returning `None`: the bytes do not parse;
//! - `*_must_reject`: rules where the RFC text tells the receiver to terminate
//!   the connection, each cited by line;
//! - `*_well_formed`: the sender rules, used for bertie's own output.
//!
//! State-dependent, not checked here: whether a record type is expected in the
//! current state (RFC 8446:4320–4322 beyond undefined types; unprotected
//! change_cipher_spec, 4296–4310); handshake messages not spanning key changes
//! (4342–4348); sequence numbers (4572–4581), which the callers' contracts
//! cover.
//!
//! miTLS citations refer to src/tls at 9a75fa8c, reference only (the files
//! admit SMT queries, RFC8446-P0-SURVEY.md §3); no miTLS code is ported.

use super::rfc8446_spec::uint16;
use crate::std::vec::Vec;
#[cfg(hax)]
use hax_lib::ToInt;

/// ContentType values (RFC 8446:4375–4382).
pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;

/// TLSPlaintext.length limit, 2^14 (RFC 8446:4402–4405).
pub(crate) const MAX_PLAINTEXT: usize = 16384;
/// Encoded TLSInnerPlaintext limit, 2^14 + 1 (RFC 8446:4671–4673).
pub(crate) const MAX_INNER_PLAINTEXT: usize = 16385;
/// TLSCiphertext.length limit, 2^14 + 256 (RFC 8446:4504–4507,4563–4568).
pub(crate) const MAX_CIPHERTEXT: usize = 16640;

/// A ContentType this document defines (RFC 8446:4290–4293,4375–4382).
pub(crate) fn defined_type(t: u8) -> bool {
    t == CHANGE_CIPHER_SPEC || t == ALERT || t == HANDSHAKE || t == APPLICATION_DATA
}

/// Byte `i` of the per-record nonce (RFC 8446:4605–4614): the 64-bit
/// sequence number in network byte order, left-padded with zeros to
/// iv_length, XORed with the static IV. iv_length is at least 8
/// (4601–4604). MiTLS.StreamAE.fst:220–221 builds the same value.
#[hax_lib::requires(iv.len() >= 8 && i < iv.len())]
pub(crate) fn nonce_byte(iv: &[u8], seq: u64, i: usize) -> u8 {
    if i < iv.len() - 8 {
        iv[i]
    } else {
        iv[i] ^ ((seq >> (8 * (iv.len() - 1 - i))) as u8)
    }
}

/// The per-record nonce, every byte by `nonce_byte`.
#[cfg(test)]
pub(crate) fn spec_nonce(iv: &[u8], seq: u64) -> Vec<u8> {
    (0..iv.len()).map(|i| nonce_byte(iv, seq, i)).collect()
}

/// TLSPlaintext (RFC 8446:4384–4389).
pub(crate) struct Plaintext {
    pub(crate) content_type: u8,
    pub(crate) version: usize,
    pub(crate) fragment: Vec<u8>,
}

/// The TLSPlaintext at the start of `bytes`, and the number of bytes it
/// occupies: type, legacy_record_version, then a uint16 length and exactly
/// that many bytes of fragment.
pub(crate) fn read_plaintext(bytes: &[u8]) -> Option<(Plaintext, usize)> {
    if bytes.len() < 5 {
        return None;
    }
    let length = uint16(&bytes[3..bytes.len()]);
    if length > bytes.len() - 5 {
        return None;
    }
    Some((
        Plaintext {
            content_type: bytes[0],
            version: uint16(&bytes[1..bytes.len()]),
            fragment: bytes[5..5 + length].to_vec(),
        },
        5 + length,
    ))
}

/// Receiver rules for one TLSPlaintext: a length over 2^14 is a
/// record_overflow (RFC 8446:4402–4405); an undefined type is an
/// unexpected_message (4320–4322). legacy_record_version MUST be ignored
/// (4398).
pub(crate) fn plaintext_must_reject(p: &Plaintext) -> bool {
    p.fragment.len() > MAX_PLAINTEXT || !defined_type(p.content_type)
}

/// Sender rules: legacy_record_version 0x0303, or 0x0301 on a record holding
/// an initial ClientHello (RFC 8446:4394–4397; "initial" is state, so any
/// ClientHello here); no unprotected application data (4435–4436); no
/// zero-length handshake fragment (4350–4351); an alert record holds exactly
/// one two-byte alert (4353–4356; Alert, 4800–4803).
pub(crate) fn plaintext_well_formed(p: &Plaintext) -> bool {
    let n = p.fragment.len();
    let client_hello = p.content_type == HANDSHAKE && n > 0 && p.fragment[0] == 1;
    !plaintext_must_reject(p)
        && (p.version == 0x0303 || (p.version == 0x0301 && client_hello))
        && p.content_type != APPLICATION_DATA
        && (p.content_type != HANDSHAKE || n > 0)
        && (p.content_type != ALERT || n == 2)
}

/// TLSCiphertext (RFC 8446:4456–4461).
pub(crate) struct Ciphertext {
    pub(crate) opaque_type: u8,
    pub(crate) version: usize,
    pub(crate) encrypted_record: Vec<u8>,
}

/// One TLSCiphertext filling `bytes` exactly: type, legacy_record_version,
/// then a uint16 length equal to the rest. The AEAD additional data is the
/// first five bytes (RFC 8446:4517–4523).
pub(crate) fn read_ciphertext(bytes: &[u8]) -> Option<Ciphertext> {
    if bytes.len() < 5 || uint16(&bytes[3..bytes.len()]) != bytes.len() - 5 {
        return None;
    }
    Some(Ciphertext {
        opaque_type: bytes[0],
        version: uint16(&bytes[1..bytes.len()]),
        encrypted_record: bytes[5..bytes.len()].to_vec(),
    })
}

/// Receiver rules for one TLSCiphertext: a length over 2^14 + 256 is a
/// record_overflow (RFC 8446:4504–4507,4563–4566); an undefined outer type is
/// an unexpected_message (4320–4322).
pub(crate) fn ciphertext_must_reject(c: &Ciphertext) -> bool {
    c.encrypted_record.len() > MAX_CIPHERTEXT || !defined_type(c.opaque_type)
}

/// Sender rules: opaque_type 23 and legacy_record_version 0x0303
/// (RFC 8446:4457–4458,4487–4499).
pub(crate) fn ciphertext_well_formed(c: &Ciphertext) -> bool {
    !ciphertext_must_reject(c) && c.opaque_type == APPLICATION_DATA && c.version == 0x0303
}

/// The number of zero bytes at the end of `b` (RFC 8446:4655–4659, the
/// backward scan; MiTLS.StreamPlain.fst:79). Structural recursion, no loop.
#[hax_lib::ensures(|n| n <= b.len())]
#[hax_lib::decreases(b.len().to_int())]
pub(crate) fn padding_length(b: &[u8]) -> usize {
    if b.is_empty() || b[b.len() - 1] != 0 {
        0
    } else {
        1 + padding_length(&b[0..b.len() - 1])
    }
}

/// TLSInnerPlaintext (RFC 8446:4450–4454; MiTLS.StreamPlain.fst:33).
pub(crate) struct InnerPlaintext {
    pub(crate) content: Vec<u8>,
    pub(crate) content_type: u8,
    pub(crate) padding: usize,
}

// Proof lemmas about the readers (F* only; no executable code), for the P4
// contracts in src/tls13record.rs and src/tls13formats.rs.
#[cfg_attr(
    hax,
    hax_lib::fstar::after(
        r#"
/// The bytes of a `Vec<u8>` field.
let vec (x: Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global) : t_Slice u8 = x._0

let lemma_to_vec (s: t_Slice u8)
  : Lemma (vec (Alloc.Slice.impl__to_vec #u8 s) == s)
    [SMTPat (Alloc.Slice.impl__to_vec #u8 s)]
  = Seq.append_empty_l s

/// An encoded TLSInnerPlaintext (RFC 8446:4450–4454): content, type, `pad`
/// zero bytes.
let inner (content: t_Slice u8) (t: u8) (pad: nat{Seq.length content + 1 + pad <= max_usize})
    : t_Slice u8 =
  Seq.append (Seq.append content (Seq.create 1 t)) (Seq.create pad (mk_u8 0))

/// The backward scan counts exactly the zeros appended after a non-zero byte.
#push-options "--fuel 1 --ifuel 1 --z3rlimit 40"
let rec lemma_padding_length_zeros (s: t_Slice u8) (k: nat)
  : Lemma
    (requires
      Seq.length s > 0 /\ v (Seq.index s (Seq.length s - 1)) <> 0 /\
      Seq.length s + k <= max_usize)
    (ensures v (padding_length (Seq.append s (Seq.create k (mk_u8 0)))) == k)
    (decreases k)
  = let x = Seq.append s (Seq.create k (mk_u8 0)) in
    if k = 0 then assert (Seq.equal x s)
    else begin
      let y = Seq.append s (Seq.create (k - 1) (mk_u8 0)) in
      assert (Seq.equal (Seq.slice x 0 (Seq.length x - 1)) y);
      lemma_padding_length_zeros s (k - 1)
    end
#pop-options

/// `read_inner_plaintext` once the backward scan has found a type byte.
#push-options "--z3rlimit 40"
let lemma_read_inner_at (plain: t_Slice u8)
  : Lemma (requires v (padding_length plain) < Seq.length plain)
    (ensures
      (let at = Seq.length plain - v (padding_length plain) - 1 in
       match read_inner_plaintext plain with
       | Core_models.Option.Option_Some p ->
         vec p.f_content == Seq.slice plain 0 at /\ p.f_content_type == Seq.index plain at /\
         p.f_padding == padding_length plain
       | _ -> False))
  = ()
#pop-options

/// `read_inner_plaintext` on content, a non-zero type and `pad` zeros.
#push-options "--z3rlimit 40"
let lemma_read_inner (content: t_Slice u8) (t: u8) (pad: nat)
  : Lemma (requires v t <> 0 /\ Seq.length content + 1 + pad <= max_usize)
    (ensures
      (match read_inner_plaintext (inner content t pad) with
       | Core_models.Option.Option_Some p ->
         vec p.f_content == content /\ p.f_content_type == t /\ v p.f_padding == pad
       | _ -> False))
  = let s = Seq.append content (Seq.create 1 t) in
    lemma_padding_length_zeros s pad;
    let x = inner content t pad in
    lemma_read_inner_at x;
    assert (Seq.equal (Seq.slice x 0 (Seq.length content)) content)
#pop-options

/// `read_ciphertext` on a record whose length field matches.
#push-options "--z3rlimit 40"
let lemma_read_ciphertext (r: t_Slice u8)
  : Lemma
    (requires Seq.length r >= 5 /\ 256 * v (Seq.index r 3) + v (Seq.index r 4) == Seq.length r - 5)
    (ensures
      (match read_ciphertext r with
       | Core_models.Option.Option_Some c ->
         c.f_oopaque_type == Seq.index r 0 /\
         v c.f_version == 256 * v (Seq.index r 1) + v (Seq.index r 2) /\
         vec c.f_encrypted_record == Seq.slice r 5 (Seq.length r)
       | _ -> False))
  = ()
#pop-options

/// `read_plaintext` on bytes whose length field fits.
#push-options "--z3rlimit 40"
let lemma_read_plaintext (r: t_Slice u8)
  : Lemma
    (requires Seq.length r >= 5 /\ 256 * v (Seq.index r 3) + v (Seq.index r 4) <= Seq.length r - 5)
    (ensures
      (let len = 256 * v (Seq.index r 3) + v (Seq.index r 4) in
       match read_plaintext r with
       | Core_models.Option.Option_Some (p, n) ->
         p.f_content_type == Seq.index r 0 /\
         v p.f_version == 256 * v (Seq.index r 1) + v (Seq.index r 2) /\
         vec p.f_fragment == Seq.slice r 5 (5 + len) /\ v n == 5 + len
       | _ -> False))
  = ()
#pop-options
"#
    )
)]
/// The TLSInnerPlaintext of an AEAD plaintext: the last non-zero byte is the
/// type, the zeros after it are padding, everything before it is content
/// (RFC 8446:4655–4659). Without a non-zero byte there is no type, and the
/// receiver terminates with unexpected_message (4666–4669).
pub(crate) fn read_inner_plaintext(plain: &[u8]) -> Option<InnerPlaintext> {
    let padding = padding_length(plain);
    if padding >= plain.len() {
        return None;
    }
    let type_at = plain.len() - padding - 1;
    Some(InnerPlaintext {
        content: plain[0..type_at].to_vec(),
        content_type: plain[type_at],
        padding,
    })
}

/// Receiver rules for a decrypted record: a protected change_cipher_spec
/// (RFC 8446:4304–4306) or an undefined type (4320–4322) is an
/// unexpected_message, and so is a handshake or alert record with empty
/// content (4634–4638). An encoded TLSInnerPlaintext over 2^14 + 1 bytes
/// (content, type and padding; 4671–4673) is a record_overflow: the
/// deprotected record is a TLSPlaintext whose limit binds the receiver
/// (4402–4405, 4440–4442). This is the wider reading, chosen by Andrew on
/// 2026-11-30 (NOTES.md, P4 run 2).
pub(crate) fn inner_plaintext_must_reject(p: &InnerPlaintext) -> bool {
    p.content_type == CHANGE_CIPHER_SPEC
        || !defined_type(p.content_type)
        || (p.content.is_empty() && (p.content_type == HANDSHAKE || p.content_type == ALERT))
        || p.content.len() >= MAX_INNER_PLAINTEXT
        || p.padding > MAX_INNER_PLAINTEXT - 1 - p.content.len()
}

/// Sender rules: an alert record holds exactly one two-byte alert
/// (RFC 8446:4353–4356; Alert, 4800–4803). The length limit is a receiver
/// rule (`inner_plaintext_must_reject`).
pub(crate) fn inner_plaintext_well_formed(p: &InnerPlaintext) -> bool {
    !inner_plaintext_must_reject(p) && (p.content_type != ALERT || p.content.len() == 2)
}
