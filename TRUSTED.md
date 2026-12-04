# Maintained Bertie trust boundary

Updated 2026-11-25.

## Cryptographic backend

`src/tls13crypto/backend.rs` is the libcrux trust boundary. hax generates its
interface from Rust; F* checks signatures only. No backend function carries a
precondition, and only `hkdf_expand_okm` carries a postcondition: the approved
HKDF link below. In particular, F* assumes no digest, ciphertext,
public-key or shared-secret length beyond the signature's fixed-size arrays.
The Rust wrappers, error translation, allocation, encoding, dependency dispatch
and correspondence to upstream crypto remain trusted. Upstream verification
claims below do not establish those wrapper properties or entropy quality.

The inventory covers all feature gates, including algorithms outside the pinned
F* extraction. Versions are resolved from Cargo.lock. Evidence was inspected in
`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/` on 2026-11-23:
each named crate's README.md and src/lib.rs, plus the implementation paths below.
No upstream proof was rerun.

| Backend function | Direct libcrux crate/version | Upstream status and source evidence |
| --- | --- | --- |
| `sha2_digest` | libcrux-sha2 0.0.3 | HACL*-verified implementation; README Verification section, src/lib.rs exports impl_hacl and generated hacl code. |
| `hmac_compute` | libcrux-hmac 0.0.3 | HACL*-verified implementation; README Verification section and src/impl_hacl.rs. |
| `hkdf_extract_prk` | libcrux-hkdf 0.0.3 | HACL*-verified implementation; README Verification section and src/impl_hacl.rs. |
| `hkdf_expand_okm` | libcrux-hkdf 0.0.3 | Same evidence as hkdf_extract_prk. |
| `chacha20poly1305_seal` | libcrux-chacha20poly1305 0.0.9 | HACL*-verified ChaCha20-Poly1305 implementation; README Verification section and src/impl_hacl.rs. The README excludes XChaCha wrappers, which this backend does not call. |
| `chacha20poly1305_open` | libcrux-chacha20poly1305 0.0.9 | Same evidence as chacha20poly1305_seal. |
| `ecdsa_p256_sha256_sign` | libcrux-ecdsa 0.0.10 | HACL*-verified implementation; README Verification section, src/lib.rs describes verified P-curve ECDSA. Randomness and our signature conversion remain trusted. |
| `ecdsa_p256_sha256_verify` | libcrux-ecdsa 0.0.10 | Same upstream evidence as ecdsa_p256_sha256_sign. |
| `mldsa65_sign` | libcrux-ml-dsa 0.0.11 | README.md (Verification) covers portable and AVX2 field arithmetic, NTT polynomial arithmetic and serialization. The claim excludes key generation, sampling and the complete signing loop. See src/ml_dsa_65.rs for the API. |
| `mldsa65_verify` | libcrux-ml-dsa 0.0.11 | Same upstream evidence. Verification as a whole remains trusted. |
| `ed25519_sign` | libcrux-ed25519 0.0.9 | HACL*-verified implementation; README Verification section and src/lib.rs generated hacl/impl_hacl modules. |
| `ed25519_verify` | libcrux-ed25519 0.0.9 | Same evidence as ed25519_sign. |
| `rsa_pss_sha256_sign` | libcrux-rsa 0.0.2 | HACL*-verified implementation; README Verification section and src/lib.rs hacl/impl_hacl exports. Our modulus slicing and fixed signature buffer remain trusted. |
| `rsa_pss_sha256_verify` | libcrux-rsa 0.0.2 | Same upstream evidence as rsa_pss_sha256_sign. |
| `kem_generate` | libcrux-kem 0.0.10 | Verification of the KEM interface/composition is not established: README explicitly marks it pre-verification. See component evidence below. |
| `kem_encapsulate` | libcrux-kem 0.0.10 | Same status as kem_generate, including decode/encode and hybrid composition. |
| `kem_decapsulate` | libcrux-kem 0.0.10 | Same status as kem_generate. |

The KEM component claims do not upgrade the generic libcrux-kem wrapper:
libcrux-ecdh 0.0.9's README Verification section claims HACL*-verified code;
libcrux-ml-kem 0.0.11's README Verification section claims hax/F* verification
for ML-KEM (and separately calls the optional Kyber implementation unverified).
The ML-KEM README links proofs/verification_status.md, which is not shipped in
the inspected registry crate, so detailed per-function verification status is
not established here. Hybrid composition is not claimed verified.

The ML-DSA wrappers fix the context to the empty string. Signing regenerates the key pair from the seed and passes the caller’s randomness to libcrux. The wrappers translate signing errors to `CRYPTO_ERROR` and verification errors to `INVALID_SIGNATURE`. F* trusts this glue.

`src/tls13crypto/backend.rs::non_hax` is deliberately excluded from hax.
Its four algorithm translators return libcrux-specific enums. `KemRng` forwards
rand 0.9 CryptoRng to rand_core 0.10 TryCryptoRng through try_next_u32,
try_next_u64 and try_fill_bytes (infallible, same caller RNG). Its key_gen,
encapsulate and ecdsa_p256_sign wrappers keep those trait instances inside the
boundary (hax rejects `&mut KemRng(rng)` even in an interface-only body). The three
RNG methods, three wrappers and four translators remain trusted compatibility
glue. Retained-group handshake and key-share/shared-secret tests exercise wiring;
`ecdsa_sign_tests` pins the `r || s` bytes libcrux-ecdsa 0.0.3 produced for a
seeded RNG, so the 0.0.10 upgrade is checked to sign identically.

The generated backend interface still opens
`Libcrux_ecdsa.P256.Conversions` as an implicit trait dependency. Since `rsa`
joined the F* extraction features it also opens `Libcrux_rsa.Impl_hacl`, for the
`VarLenPublicKey` conversion inside the RSA wrapper bodies. The two files in
`proofs/fstar/libcrux-models` supply only those empty namespaces: no value, type,
instance or cryptographic claim. The nine unused models are removed.

Algorithms::validate is included in strict crypto body checking; it is no
longer an interface-only trusted configuration helper.

## Known defects in unreachable PSK code

Recorded 2026-11-22. PSK and 0-RTT are disabled: `Algorithms::validate`
(`src/tls13crypto.rs`) rejects `psk_mode` and `zero_rtt` on every public
entry point (`Client::connect`, `Server::accept` and the stream wrappers).
Client PSK construction (`get_psk_extensions`, `pre_shared_key` and
`psk_key_exchange_modes`) has been removed, including the false lax truncation
claim and hard-coded offsets. `client_hello` now returns
`UNSUPPORTED_ALGORITHM` for PSK mode with a ticket. The server also refuses
PSK acceptance in `lookup_db` with `UNSUPPORTED_ALGORITHM`; with PSK mode
false it continues to ignore a client's ticket.

`process_psk_binder_zero_rtt` (`src/tls13handshake.rs`) still shadows the
received binder with the server's own derived value, so `hmac_verify`
compares that value with itself and any client binder is accepted. This is
now unreachable through both public configuration validation and the server
PSK refusal in `lookup_db`. It must be fixed against RFC 8448 before PSK is
re-enabled (ask in an issue first, per AGENTS.md). The failing binder
regression lives on branch `fix/psk-trunc-len`, not on main.

## Derived-trait instances

`src/tls13crypto/algorithm_types.rs` contains declarations only: HashAlgorithm,
KemScheme, AeadAlgorithm, SignatureScheme, Algorithms, RsaVerificationKey and
PublicVerificationKey. Original paths are re-exported from tls13crypto. hax
retains 25 inherited existence-only instances: six for HashAlgorithm, five for
KemScheme, four each for AeadAlgorithm, SignatureScheme and Algorithms, and
one Debug instance each for the two verification-key types. Clone bodies are
extracted. This module is a strict root, but those assumptions remain hazards;
no behavioral property follows from an instance's mere existence. All handwritten
logic remains in tls13crypto.rs. The original opaque TryFrom instance was removed:
hax now extracts and checks the actual name parser, including its error formatting.
The existing non-hax Display implementation remains outside F* coverage.


`src/tls13keyscheduler/key_names.rs` holds declarations only: `TLSnames`
and `Label`, with their derive attributes. hax assumes the existence of
Copy, StructuralPartialEq, PartialEq, Eq and Hash instances for `TLSnames`,
and StructuralPartialEq, PartialEq and Eq instances for `Label`. These
are trusted existence-only declarations with no behavioral claims; F*
proofs cannot use any property of them. Clone is extracted as code, and
Debug is derived only outside hax. Key-schedule logic stays in
`key_schedule.rs`, separated from these trusted declarations.

`src/tls13formats/handshake_type.rs` holds the `HandshakeType` declaration
with its original `repr(u8)` and `hax-pv` opaque attributes. hax assumes
Copy, StructuralPartialEq and PartialEq instances there.
`src/server/server_db.rs` holds the `ServerDB` declaration and its fields;
hax assumes its Default instance there. Clone is extracted as code for
both types, and Debug is derived only outside hax. These are the same
trusted existence-only declarations described above. All handwritten
functions and impl blocks remain in `handshake_data.rs` and `server.rs`;
no new proofs were added. The coverage gain comes from making
`Handshake_data` and `Server` strict F* roots (see COVERAGE.md).

`src/tls13formats/wire_types.rs` holds only the `AlertLevel`,
`AlertDescription` and `ContentType` enum declarations, with their original
wire values, `repr(u8)` and doc comments. For each enum, hax assumes Copy,
StructuralPartialEq and PartialEq instances (nine instances total). Clone
is extracted as code; Debug is derived only outside hax. All handwritten
conversions, parsing and serialization stay in `tls13formats.rs`, which
re-exports the three types at their original paths. These are the same
trusted existence-only declarations described above; no new proofs were
added.

## Hexadecimal debugging constructor

`Bytes::from_hex` in `src/tls13utils.rs::non_hax` is excluded from F*
extraction. It retains its public path and signature and its existing whitespace
handling and panic behavior for invalid hex. The string iterator model required
by `split_whitespace` is unavailable in the pinned hax library. This debugging
constructor remains unproven; stream callers use it to build a constant.

## External randomness helper

`random_bytes` in `src/tls13utils.rs::non_hax` is excluded from F* extraction
and re-exported at its original public path with its signature unchanged. It
calls `rand::random`, an external OS-backed randomness effect that the pinned
hax/F* libraries cannot model (`Rand` cannot be resolved). No library function
in `src/` calls it; integration tests use it. Entropy and this helper remain
unproven; the library receives randomness as parameters.

## Byte type declarations

`src/tls13utils/byte_types.rs` contains the `Bytes` and `AppData` declarations,
re-exported at their original public paths. hax assumes StructuralPartialEq
and PartialEq for both types, plus Debug and Default for Bytes (six
existence-only instances). Clone is extracted as code; Debug for Error is
derived only outside hax. Bytes retains Debug because the extracted crypto
interface derives Debug for a type containing Bytes. All handwritten logic stays in `tls13utils.rs`, whose bodies
are extracted for strict checking rather than trusted as interface-only. The
excluded `from_hex` and `random_bytes` helpers remain unproven as described above.

## Certificate parser

`src/tls13cert.rs` is no longer interface-only: its bodies are extracted and checked in strict F*.
Every offset and length step is checked against the buffer and returns an error when the input is
too short or inconsistent. `CertificateKey` writes out `Clone` and `Copy` so hax extracts them as
code rather than as an assumed instance. Nothing in this module is listed as trusted.

## Server key loading

`init_db` in `src/stream/server.rs` reads the key and certificate files the operator supplies,
not network input. `src/stream` is not extracted, so this code is tested, not proven. EC and
RSA key loading is unchanged.

For an ML-DSA-65 certificate (feature `mldsa65`), the proven `tls13cert::mldsa65_private_key`
parses the PKCS#8 OneAsymmetricKey (RFC 5958 §2, RFC 9881 §6). Its contract says it returns
exactly what `read_mldsa65_private_key` in `src/tls13cert/rfc9881_spki_spec.rs` reads. That
specification is a trusted translation of RFC 5958 §2 and RFC 9881 §§2 and 6. It accepts
version 0 without attributes or public key, and the `seed` and `both` forms. It rejects the
`expandedKey` form, because bertie stores only the seed. Its audit checks the Appendix C.1.2
seed and both forms, and rejects the expandedKey form, version 1, the ML-DSA-44 OID,
parameters, trailing data, attributes, wrong seed and expandedKey lengths, a plain OCTET STRING
seed and a non-minimal length.

`init_db` then calls `libcrux_ml_dsa::ml_dsa_65::generate_key_pair` (libcrux-ml-dsa 0.0.11,
the backend row above) directly to regenerate the key pair from the seed. This call is trusted
and tested, not a backend wrapper. The proven `tls13cert::check_mldsa65_key_pair` compares the
regenerated expanded key with the file's, for the `both` form (the RFC 9881 §8.2 consistency
check). It also compares the regenerated public key with the certificate's. `init_db` stores
only the 32-byte seed as the signature key. Other certificate key types return
`UNSUPPORTED_ALGORITHM` instead of panicking.

## Specifications

The ML-DSA-65 SubjectPublicKeyInfo specification is a trusted translation
of RFC 5280 §4.1.2.7, RFC 9881 §§2 and 4, and the DER length rules in
X.690 §§8.1.3 and 10.1. The audit compares both Appendix C examples
with the printed public key and checks parameters, unused bits, key
length, minimal length encoding, trailing data and the adjacent ML-DSA OIDs.

`src/tls13keyscheduler/rfc8446_spec.rs` is an executable specification, compiled
only for the sha256-gated RFC 8448 test or `cfg(hax)`. It covers RFC 8446 §7.1
(full handshake, (EC)DHE, no PSK/0-RTT), §7.3 write keys/IVs and §4.4.4 Finished keys.
RFC line citations and per-item miTLS provenance are in the source. Structure
is ported from miTLS at `9a75fa8c46e50897b1f43002885d25a34dfa929a`:
`src/parsers/MiTLS.Parsers.HKDF.rfc:1–5`, `src/tls/MiTLS.HKDF.fst:188,216,241`,
`src/tls/MiTLS.Old.KeySchedule.fst:155,160,234,236,265,458,460,463,549,573`
and `.fsti:255,267`. The specification is a trusted translation, checked against
RFC 8448 §3 (all 21 printed key-schedule values, `test_rfc8448_vectors.rs`).
hax extracts it with full definitions (no `.fsti`, `hax-driver.py`) so that
implementation proofs can unfold it; it is an additional strict F* root.

Functional (RFC) contracts proved against it (P2 M2): `hkdf_expand_label`
(non-empty labels, errors included), `derive_finished_key` and
`derive_aead_key_iv` (for the secret stored under the given handle). P2 M3
replaces the HashMap with a private list. F* proves that a stored value can be
read back and that other handles retain their values. The secret-chain proofs
use this store contract (see COVERAGE.md) and add no trusted assumption.

The spec and the implementation call the same bertie `hkdf_extract`/`hkdf_expand`.
Their meaning in terms of HACL* is stated only by the assumption below.

`src/tls13formats/rfc8446_spec.rs` (P3a) is an executable specification of the
ClientHello and ServerHello formats, compiled only for tests or `cfg(hax)`. It
covers the Handshake header (RFC 8446 §4), ClientHello and ServerHello
(§4.1.2, §4.1.3), the Extension envelope (§4.2), and the bodies of the
extensions bertie sends or reads in hellos: server_name (RFC 6066 §3),
supported_groups, signature_algorithms, supported_versions,
psk_key_exchange_modes and key_share. pre_shared_key, early_data and cookie are
outside its domain (PSK, 0-RTT and HelloRetryRequest are disabled). It has three
parts, each citing RFC lines:
- `read`, the grammar; a message that does not parse must be rejected
  (RFC 8446:4739–4743);
- `receiver_must_reject`, the rules where the RFC tells the receiver of one
  hello to abort;
- `well_formed`, the sender grammar.

The extension-envelope and hello structure is ported from miTLS at
`9a75fa8c46e50897b1f43002885d25a34dfa929a` (`src/parsers/MiTLS.Parsers.rfc:454–519,
564–641,1154–1173,1232–1273`), with the corrections listed in the source. EverParse
was used as a reference only, and LowParse is not imported. The specification is
a trusted translation, checked against RFC 8448 §3 (every printed ClientHello
and ServerHello field, `test_rfc8446_hello_audit.rs`) and against a 51-case
deviation audit. Like the key-schedule spec, hax extracts it with full
definitions, and it is a strict F* root. It also holds F*-only lemmas about
`read` (no executable code).

P3b extends it to the server's authentication messages, read with the same
three parts (`read_*`, `*_must_reject`, `*_well_formed`): EncryptedExtensions
(§4.3.1), Certificate with X.509 entries (§4.4.2, §4.4.2.4), CertificateVerify
(§4.4.3) and Finished (§4.4.4). Extension bodies in EncryptedExtensions and
CertificateEntry are opaque envelopes. Checks that need earlier messages (offered
extensions, the offered signature scheme, signature validity, verify_data length
and value, chain validation) are listed in the source as state-dependent and are
not part of it. The structure is ported from the same miTLS commit
(`src/parsers/MiTLS.Parsers.rfc:644–663,696–706,1177,1184–1192,1194–1197,1203–1214`).
It is checked against RFC 8448 §3 (the server's EncryptedExtensions, Certificate,
CertificateVerify and Finished, and the ECDSA CertificateVerify of §5;
`test_rfc8446_auth_audit.rs`) and against a 50-case deviation audit, with no
deviation since #111. bertie is stricter than the spec on unoffered extensions
in EncryptedExtensions and CertificateEntry, which the spec reads as opaque.

Functional (RFC) contracts proved against it:
- P3a M2: every hello extension check and the seven extension builders.
- P3a M3:
  - `parse_client_hello` (PSK off) and `parse_server_hello`: on success, the
    spec reads the message, no receiver rule rejects it, and every returned
    value is the spec's field;
  - `client_hello` and `server_hello` (PSK off): the bytes are a
    `well_formed` hello carrying exactly the inputs.
- P3b M2:
  - `parse_encrypted_extensions`, `parse_server_certificate`,
    `parse_certificate_verify` and `parse_finished`: on success, the spec reads
    the message and no receiver rule rejects it; the returned certificate is
    the first entry's cert_data, the returned signature is the spec's field
    (RSA-PSS) or what `der::decode_ecdsa_signature` reads from it (ECDSA), and
    the returned verify_data is the spec's;
  - `encrypted_extensions`, `server_certificate`, `certificate_verify` and
    `finished`: the bytes are a `well_formed` message carrying exactly the
    inputs (no extensions; one entry with no extensions; the input or
    `der::encode_ecdsa_signature` of it; the input). These hold from the
    construction, without the `defensive` reparse. `certificate_verify`
    returns `UNSUPPORTED_ALGORITHM` for Ed25519.

The round trip is proved from the construction for all inputs except an empty
server name or key share, a session id over 32 bytes and the HelloRetryRequest
random. For those, the proof uses the `defensive` reparse, which is part of the
verified feature set. Without `defensive`, bertie would emit a malformed hello
for those inputs.

`src/tls13formats/rfc8446_record_spec.rs` (P4) is an executable specification of
the record layer, RFC 8446 §5, in bertie's configuration (no 0-RTT, KeyUpdate or
record_size_limit), compiled only for tests or `cfg(hax)`. It is a separate module
so that its definitions stay out of other modules' solver context. It defines the
per-record nonce (§5.3, byte by byte), readers for TLSPlaintext, TLSCiphertext and
TLSInnerPlaintext (the backward scan over padding as structural recursion), the
length limits, and for each structure `*_must_reject` and `*_well_formed`, each
rule citing RFC lines. A decrypted TLSInnerPlaintext over 2^14+1 bytes is a
receiver rejection (record_overflow, 4671–4673 with 4402–4405; the wider reading,
Andrew 2026-11-30). Rules that need connection state (which record types are
expected, unprotected change_cipher_spec, key changes, fragmentation and
coalescing, sequence numbers across records) are listed in the source and are not
part of it. miTLS (`src/tls` at the same commit) was a reference only; nothing is
ported. It is checked against RFC 8448 §3 (the nonces from the printed IVs, all
seven printed protected records and the two hello records;
`test_rfc8446_record_audit.rs`) and against a deviation audit, with no deviation
since #114. RFC 8448 protects its records with AES-128-GCM and bertie has only
ChaCha20-Poly1305, so bertie's records are compared with the printed headers and
lengths and with the AEAD of the spec's arguments under a test key, not byte for
byte. bertie is stricter than the spec on legacy_record_version (it rejects 0x0301
on a ClientHello record; an interop limitation, unchanged) and on the outer type
of protected records. The spec is a strict F* root with full definitions and
F*-only lemmas about its readers.

**AEAD boundary.** The record contracts do not model the AEAD. They state that
`encrypt_record_payload`'s encrypted_record equals `aead_encrypt(key, spec nonce,
spec TLSInnerPlaintext, header)`, and that `decrypt_record_payload`'s result is
what the spec reads from `aead_decrypt(key, spec nonce, encrypted_record,
header)`. Whether `aead_encrypt` / `aead_decrypt` are a correct AEAD rests on the
libcrux boundary below; the key and IV are taken as given (P2 ties
`derive_aead_key_iv` to the key schedule).

Functional (RFC) contracts proved against it (P4 M2):
- `derive_iv_ctr` equals the spec nonce;
- `encrypt_record_payload`: a well-formed TLSCiphertext whose encrypted_record is
  the AEAD above of a well-formed TLSInnerPlaintext (content, type, padding);
- `decrypt_record_payload`: no TLSCiphertext or TLSInnerPlaintext receiver rule
  rejects the record, and the returned type and content are the spec's;
- `padlen` is the spec's backward scan;
- `encrypt_handshake`, `decrypt_handshake`, `encrypt_data`, `decrypt_data` and
  `decrypt_data_or_hs` use the state's counter for the record and return the
  state with that counter one higher and everything else unchanged (u64::MAX is
  refused); `encrypt_close_notify` uses the counter;
- `handshake_record` writes one well-formed handshake TLSPlaintext carrying the
  input; `check_handshake_record` and `get_handshake_record` return the fragment
  and consumed length the spec reads, with no receiver rule rejecting;
- the #114 checks `check_protected_content`, `check_alert_length`,
  `check_plaintext_length` and `check_record_length`.

`src/tls13handshake/rfc8446_handshake_spec.rs` (P5) is an executable specification
of the handshake state machine: RFC 8446 §2 Figure 1, the §4 message order, the
§4.4.1 transcript, §4.6 (NewSessionTicket, KeyUpdate), the §5.1 key-change rule and
Appendix A.1/A.2, restricted to bertie's configuration (one full handshake, (EC)DHE,
server authenticated by certificate; no PSK, 0-RTT, HelloRetryRequest, client
authentication or KeyUpdate). It is compiled only for tests or `cfg(hax)`, is a
separate strict F* root with full definitions, and is excluded from the ProVerif
extraction. It defines the client and server states, the restricted relations
`client_step` / `server_step` as total functions over (state, message kind), the
transcript walks `run_client` / `run_server`, record-level receipt
(`client_receive` / `server_receive`: fragmentation, coalescing and the key-change
rule), the change_cipher_spec and application-data rules, the §4.4.1
Transcript-Hash inputs (`context`), the two ServerHello rules that need the
ClientHello (`server_hello_must_reject_given`) and the CertificateVerify content
prefix (`SERVER_SIGNATURE_PREFIX`, checked against the RFC's description by a test).
Every kept edge and dropped branch cites RFC lines; miTLS and Tamarin were
references only, nothing is ported. It is checked against RFC 8448 §3 (the
Transcript-Hash at each §4.4.1 point, finished keys and verify_data) and a
249-row transition matrix (`test_rfc8446_handshake_audit.rs`) with no deviation
since #116. Seven rows are stricter than the spec and unchanged for interop:
change_cipher_spec compatibility records (3) and a message split across records
(4, including a NewSessionTicket in `Client1`).

**Hash, HMAC and signature boundary.** The P5 contracts do not model these
primitives. They state that the transcript bytes bertie passes to `hash` are the
spec's §4.4.1 input, that the received Finished is accepted only when
`hmac_verify(key, hash(spec input), verify_data)` succeeds, that bertie's own
Finished is `hmac_tag(key, hash(spec input))`, and that the CertificateVerify is
accepted only when `verify` succeeds over the 98-byte prefix and `hash(spec
input)`. Whether these primitives are correct rests on the libcrux boundary above.
The finished keys and the key schedule's use of the transcript hash are P2's.

Functional (RFC) contracts proved against it (P5 M2):
- client steps `put_server_hello` / `client_set_params`, `put_server_signature`,
  `put_server_finished`, `get_client_finished` and `client_finish`; server steps
  `put_client_hello`, `get_server_finished`, `put_client_finished` /
  `server_finish`: each step's messages join the transcript in order, the spec
  relation allows them from the mapped state, where the step derives keys the
  transcript held afterwards is the §4.4.1 input it hashes, and the
  CertificateVerify and Finished checks gate the step (`*_step` facts in
  `tls13handshake.rs`);
- `server_signature_input`: the RFC prefix then the digest;
- `Transcript::new`, `add` and `transcript_hash`; `HandshakeData::concat`,
  `to_four` and `next_handshake_message` (including when no complete message is
  there); `length_u24_encoded`'s error case;
- tls13api: `Client::read_handshake` keeps the state mapping (`client_inv`); in
  `Client0` the ServerHello also passes the two hello-pair rules (D4, D5); in
  `ClientH` the decrypted bytes join the buffer in order, the spec client accepts
  the buffer record by record, and when the flight completes the transcript is the
  old one, then the whole buffer, then the client Finished (D1);
  `Client::read` accepts handshake content only when the spec client in CONNECTED
  does (D2, D3) and application data only in CONNECTED; `Client::write` and the
  `Server` methods only in their mapped states; `Server::read_handshake` keeps
  `server_inv`; the #116 checks `check_server_flight`, `check_new_session_tickets`,
  `check_session_id_echo`, `check_server_hello_extensions_offered` and
  `check_offered_extension_types` against the spec.

- the steps that take the random generator: `build_client_hello` / `client_init`
  (the transcript is exactly the ClientHello bertie sent, which the spec reads with
  a 32-byte zero session id offering supported_versions and key_share; spec client
  WAIT_SH), `get_server_hello` and `get_server_signature*` (the ServerHello, then
  EncryptedExtensions, Certificate and CertificateVerify bertie built join the
  transcript as the spec server sends them; the transcript after the ServerHello is
  the HandshakeKeys input), `server_init*` (ClientHello, ServerHello and the flight
  are the transcript of the spec server's WAIT_FINISHED), `Client::connect`
  (returns `Client0` satisfying `client_inv`) and `Server::accept` (returns
  `ServerH` satisfying `server_inv`). So the initial states are proved to satisfy
  the state mapping, and every later step to preserve it. `Algorithms::validate`
  states that an accepted ciphersuite is not in PSK mode, and
  `lemma_psk_mode_field` (called explicitly, not a postcondition) that
  `psk_mode()` returns the field.

## HKDF link to HACL* (assumed, approved by Andrew 2026-11-26)

The only cryptographic postcondition in the backend:
`src/tls13crypto/backend.rs:88` (the `ensures` of `hkdf_expand_okm`). It says: on
`Ok okm`, `hkdf_expand_is_hacl alg prk info len okm`, i.e. `len <= 255 * HashLen`
and, whenever HACL*'s own preconditions hold (`hash_length a <= |prk|`,
`keysized a |prk|`, `expand_info_length_pred a |info|`), the bytes of `okm` equal
`Spec.Agile.HKDF.expand a prk info len` (RFC 5869), with `a` SHA2_256/384/512 for
bertie's SHA256/384/512. Nothing is said about errors. `hacl_hash`, `hacl_bytes`
and `hkdf_expand_is_hacl` (same file, emitted before it) are definitions, not
assumptions. It is a declared interface postcondition on an interface-only
function, the same mechanism as the other backend signatures; no `assume`,
`admit`, axiom, `--lax` or option change.

Why it cannot be proved here: libcrux-hkdf 0.0.3 is Rust generated from HACL*
(registry `src/impl_hacl.rs`), but libcrux ships no F* contracts, so no checked
statement connects its `expand` to `Spec.Agile.HKDF`. The 255 * HashLen bound
is libcrux's own check (`expand_vec`, `OkmTooLarge`); libcrux does not check
the PRK length, hence the conditional.

HACL* files: commit `f557259007db9933442dde10aa995c1b00bd3446`,
`specs/Spec.Agile.HKDF.fsti:27` (`expand`; definition `specs/Spec.Agile.HKDF.fst:37–72`),
vendored unedited with their 12-file interface closure in `proofs/fstar/hacl-specs/`
(list, SHA-256s, the one KaRaMeL file: its README). HKDF-Extract is not linked:
nothing proved here needs it (minimum-claim rule).

Payoff, proved from this link and the M2 equality:
`key_schedule.rs::hkdf_expand_label_is_rfc8446_over_hacl` — for a non-empty label,
a successful `hkdf_expand_label` is HACL*'s `expand` of the specification's
HkdfLabel bytes (RFC 8446 §7.1 HKDF-Expand-Label over `Spec.Agile.HKDF`).

## ProVerif model assumptions

ProVerif extraction omits ML-DSA. The signature replacements model RSA and ECDSA only.

P1 run 4 (Andrew approved, 2026-11-25) replaces only the ProVerif body of
`tls13handshake::server_signature_input`, via `hax_lib::proverif::replace_body`
under `cfg_attr(feature = "hax-pv")`. It preserves prefix conversion and
concatenation with the digest, and omits the `digest.len() > 64` failure branch.
Both callers supply `Transcript::transcript_hash()` output. The model assumes
that the abstract hash returns its selected algorithm's output length: SHA-256,
SHA-384 and SHA-512 produce 32, 48 and 64 bytes, respectively. Thus the omitted
branch is unreachable for these callers with the real hash implementation.
Runtime Rust and the strict F* extraction (which does not enable `hax-pv`) retain
the check. This is a symbolic-model assumption, not a new Rust/F* proof or a
checked end-to-end refinement from libcrux to HACL*.

Backing upstream specification/proof source: HACL* commit
`f557259007db9933442dde10aa995c1b00bd3446`,
[`specs/Spec.Agile.Hash.fsti`](https://github.com/hacl-star/hacl-star/blob/f557259007db9933442dde10aa995c1b00bd3446/specs/Spec.Agile.Hash.fsti)
(`hash'` returns `lbytes (hash_length' a l)`, `hash` specializes fixed lengths),
with implementation `specs/Spec.Agile.Hash.fst`. The corresponding
[`specs/Spec.Hash.Definitions.fst`](https://github.com/hacl-star/hacl-star/blob/f557259007db9933442dde10aa995c1b00bd3446/specs/Spec.Hash.Definitions.fst)
defines `hash_length`, `hash_length'`, `word_length` and `hash_word_length`, giving
the lengths above. This run inspects those sources; it does not reverify HACL*.
The replacement uses the same upstream Bertie `replace_body` mechanism already
used by `tls13crypto::sign` and `tls13formats::client_hello`.

New handwritten declarations: **0/15** (rename-only edits to existing names are listed in
`proofs/proverif/renames.txt`).

### Generator type name (`impl_CryptoRng` → `v_R`, P5 run 4, 2026-12-01)

Approved by Andrew 2026-12-01 ("a' is good for Bertie"). The handshake functions that
take the random generator (`build_client_hello`, `client_init`, `get_server_hello`,
`get_server_signature_no_psk`, `get_server_signature`, `server_init_no_psk`,
`server_init`, `Client::connect`, `Server::accept`) and `tls13crypto::sign`,
`kem_keygen` and `kem_encap` take it as a named type parameter `<R: CryptoRng>`
instead of `&mut impl CryptoRng`. Reason: hax 0.4.2 names an anonymous `impl
CryptoRng` parameter's type differently in a postcondition than in the signature, so
F* rejected any contract on these functions; a named parameter fixes that, and hax
prints its ProVerif type as `v_R`. The model follows with a type rename only:
`type impl_CryptoRng.` → `type v_R.` and `rand_core__f_fill_bytes`' parameter type in
`handwritten_lib.pvl`, and the four generator declarations in `analysis.pv`
(`renames.txt` row `impl_CryptoRng v_R`, checked by `scripts/check-proverif-renames`).
No new function, reduction, type or assumption; the generated library differs only by
the type name, and the seven query results are unchanged. Callers compile unchanged.

### PSK acceptance (`server::psk_offered`, 2026-11-25)

`server::psk_offered(tkt, psk_opt)` is a private helper holding the test
`tkt.is_some() && psk_opt.is_some()` from `lookup_db`. Under `hax-pv` only, its body is replaced
by `false`: the model says "no PSK offered". Reason: hax would otherwise emit
`core_models__option__impl__is_some`, which cannot be defined in ProVerif's library load order.
Effect: in the PSK branch of `lookup_db`, the model returns `PSK_MODE_MISMATCH` instead of
`UNSUPPORTED_ALGORITHM`. Both are errors and PSK acceptance is disabled in the code (fail
closed), so the queries, which exercise only the non-PSK path, are unaffected. Runtime Rust and
the strict F* extraction keep the real test. The replacement string is
`false (* PSK disabled: no PSK offered *)` because hax rewrites a bare `false` to `r#false`,
which ProVerif rejects.

### Query results

Results of the model, with these assumptions, are in `proofs/proverif/expected-results.txt`
and are checked by CI. They are symbolic results about the model, not about the whole library.
