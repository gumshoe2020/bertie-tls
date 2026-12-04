//! The libcrux trust boundary.
//!
//! Every call into a libcrux crate made by `tls13crypto` lives here, one small
//! function per operation. Signatures use only std and Bertie types. This
//! module is extracted interface-only for F*: its signatures carry no
//! contracts, so nothing is assumed about libcrux beyond the types, except the
//! one approved HKDF link on `hkdf_expand_okm` (TRUSTED.md).

#[cfg(feature = "chacha20poly1305")]
use libcrux_chacha20poly1305::{decrypt_detached, encrypt_detached, TAG_LEN};
#[cfg(feature = "ecdsa-p256")]
use libcrux_ecdsa::DigestAlgorithm as EcDsaDigestAlgorithm;
use libcrux_hkdf::{expand, extract};
use libcrux_hmac::hmac;
use libcrux_kem::{Ct, PrivateKey, PublicKey};
#[cfg(feature = "rsa")]
use libcrux_rsa::{
    sign_varlen, verify_varlen, DigestAlgorithm as RsaDigestAlgorithm, VarLenPrivateKey,
    VarLenPublicKey,
};
use rand::CryptoRng;

use super::algorithm_types::{HashAlgorithm, KemScheme};
use crate::std::vec::Vec;
use crate::tls13utils::{
    tlserr, TLSError, CRYPTO_ERROR, INCORRECT_ARRAY_LENGTH, INVALID_SIGNATURE,
};
use std::vec;

/// SHA-2 digest of `data`.
pub(super) fn sha2_digest(alg: &HashAlgorithm, data: &[u8]) -> Result<Vec<u8>, TLSError> {
    let hasher = non_hax::sha2_algorithm(alg)?;
    let mut digest = vec![0u8; hasher.hash_len()];
    hasher.hash(data, &mut digest);
    Ok(digest)
}

/// HMAC tag of `data` under `key`.
pub(super) fn hmac_compute(
    alg: &HashAlgorithm,
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, TLSError> {
    Ok(hmac(non_hax::hmac_algorithm(alg)?, key, data, None))
}

/// HKDF-Extract.
pub(super) fn hkdf_extract_prk(
    alg: &HashAlgorithm,
    salt: &[u8],
    ikm: &[u8],
) -> Result<Vec<u8>, TLSError> {
    extract(non_hax::hkdf_algorithm(alg)?, salt, ikm).map_err(|_| CRYPTO_ERROR)
}

/// HKDF-Expand to `len` bytes.
///
/// The `ensures` below is the one approved HKDF link (TRUSTED.md, "HKDF link to
/// HACL*"): an unproved, declared postcondition, since this module is extracted
/// interface-only. On `Ok`, libcrux's expansion is HACL*'s RFC 5869
/// `Spec.Agile.HKDF.expand` whenever HACL*'s own preconditions hold, and the
/// requested length is within RFC 5869's 255 * HashLen bound.
#[cfg_attr(hax, hax_lib::fstar::before(interface, r#"
/// HACL* algorithm for a bertie hash algorithm (definition, not an assumption).
let hacl_hash (alg: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
    : Spec.Hash.Definitions.fixed_len_alg =
  match alg with
  | Bertie_tls.Tls13crypto.Algorithm_types.HashAlgorithm_SHA256 -> Spec.Hash.Definitions.SHA2_256
  | Bertie_tls.Tls13crypto.Algorithm_types.HashAlgorithm_SHA384 -> Spec.Hash.Definitions.SHA2_384
  | Bertie_tls.Tls13crypto.Algorithm_types.HashAlgorithm_SHA512 -> Spec.Hash.Definitions.SHA2_512

/// HACL* byte sequence with the same byte values (definition, not an assumption).
let hacl_bytes (s: Seq.seq u8) : Spec.Hash.Definitions.bytes =
  FStar.Seq.init (FStar.Seq.length s)
    (fun i -> Lib.IntTypes.u8 (Rust_primitives.Integers.v (FStar.Seq.index s i)))

/// `okm` is HACL*'s HKDF-Expand output for these inputs (definition, not an assumption).
let hkdf_expand_is_hacl
      (alg: Bertie_tls.Tls13crypto.Algorithm_types.t_HashAlgorithm)
      (prk info: Seq.seq u8) (len: usize) (okm: Seq.seq u8) : Type0 =
  let a = hacl_hash alg in
  Rust_primitives.Integers.v len <= 255 * Spec.Hash.Definitions.hash_length a /\
  ((Spec.Hash.Definitions.hash_length a <= FStar.Seq.length prk /\
    Spec.Agile.HMAC.keysized a (FStar.Seq.length prk) /\
    Spec.Agile.HKDF.expand_info_length_pred a (FStar.Seq.length info)) ==>
   hacl_bytes okm == Spec.Agile.HKDF.expand a (hacl_bytes prk) (hacl_bytes info) (Rust_primitives.Integers.v len))
"#))]
#[hax_lib::ensures(|result| fstar!(r#"match result with
  | Core_models.Result.Result_Ok okm -> hkdf_expand_is_hacl alg prk info len okm._0
  | _ -> True"#))]
pub(super) fn hkdf_expand_okm(
    alg: &HashAlgorithm,
    prk: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, TLSError> {
    match expand(non_hax::hkdf_algorithm(alg)?, prk, info, len) {
        Ok(okm) => Ok(okm),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

/// ChaCha20-Poly1305 encryption, returning the ciphertext and the detached tag.
#[cfg(feature = "chacha20poly1305")]
pub(super) fn chacha20poly1305_seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), TLSError> {
    let mut ctxt = vec![0u8; plain.len()];
    let mut tag = [0u8; TAG_LEN];
    match encrypt_detached(key, plain, &mut ctxt, &mut tag, aad, iv) {
        Ok(_) => Ok((ctxt, tag)),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

/// ChaCha20-Poly1305 decryption of `ctxt` with the detached `tag`.
#[cfg(feature = "chacha20poly1305")]
pub(super) fn chacha20poly1305_open(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    ctxt: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, TLSError> {
    let mut ptxt = vec![0u8; ctxt.len()];
    match decrypt_detached(key, &mut ptxt, ctxt, tag, aad, iv) {
        Ok(plain) => Ok(plain.to_vec()),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

/// ECDSA P-256/SHA-256 signature, returned as `r || s`.
#[cfg(feature = "ecdsa-p256")]
pub(super) fn ecdsa_p256_sha256_sign(
    input: &[u8],
    sk: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, TLSError> {
    let sk = libcrux_ecdsa::p256::PrivateKey::try_from(sk).map_err(|_| INCORRECT_ARRAY_LENGTH)?;
    non_hax::ecdsa_p256_sign(EcDsaDigestAlgorithm::Sha256, input, &sk, rng)
        .map_err(|_| CRYPTO_ERROR)
        .map(|s| {
            let (r, s) = s.as_bytes();
            let mut out = r.to_vec();
            out.extend_from_slice(s);
            out
        })
}

/// ECDSA P-256/SHA-256 verification of an `r || s` signature.
#[cfg(feature = "ecdsa-p256")]
pub(super) fn ecdsa_p256_sha256_verify(
    input: &[u8],
    sig: [u8; 64],
    pk: &[u8; 64],
) -> Result<(), TLSError> {
    libcrux_ecdsa::p256::verify(
        EcDsaDigestAlgorithm::Sha256,
        input,
        &libcrux_ecdsa::p256::Signature::from_bytes(sig),
        &libcrux_ecdsa::p256::PublicKey::try_from(pk).map_err(|_| CRYPTO_ERROR)?,
    )
    .map_err(|_| INVALID_SIGNATURE)
}

#[cfg(feature = "mldsa65")]
pub(crate) fn mldsa65_sign(
    seed: &[u8; 32],
    msg: &[u8],
    randomness: [u8; 32],
) -> Result<[u8; 3309], TLSError> {
    use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};
    let keys = generate_key_pair(*seed);
    sign(&keys.signing_key, msg, &[], randomness)
        .map(|signature| *signature.as_ref())
        .map_err(|_| CRYPTO_ERROR)
}

#[cfg(feature = "mldsa65")]
pub(crate) fn mldsa65_verify(
    pk: &[u8; 1952],
    msg: &[u8],
    sig: &[u8; 3309],
) -> Result<(), TLSError> {
    use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
    verify(
        &MLDSA65VerificationKey::new(*pk),
        msg,
        &[],
        &MLDSA65Signature::new(*sig),
    )
    .map_err(|_| INVALID_SIGNATURE)
}

/// Ed25519 signature.
#[cfg(feature = "ed25519")]
pub(super) fn ed25519_sign(input: &[u8], sk: &[u8; 32]) -> Result<Vec<u8>, TLSError> {
    libcrux_ed25519::sign(input, sk)
        .map_err(|_| CRYPTO_ERROR)
        .map(|s| s.into())
}

/// Ed25519 verification.
#[cfg(feature = "ed25519")]
pub(super) fn ed25519_verify(input: &[u8], pk: &[u8; 32], sig: &[u8; 64]) -> Result<(), TLSError> {
    libcrux_ed25519::verify(input, pk, sig).map_err(|_| INVALID_SIGNATURE)
}

/// RSA-PSS/SHA-256 signature. `modulus` carries the leading zero byte of the
/// DER integer, and the salt has the digest length.
#[cfg(feature = "rsa")]
pub(super) fn rsa_pss_sha256_sign(
    modulus: &[u8],
    sk: &[u8],
    msg: &[u8],
    salt: &[u8; 32],
) -> Result<Vec<u8>, TLSError> {
    // The public key is only checked for well-formedness.
    VarLenPublicKey::try_from(&modulus[1..]).map_err(|_| INCORRECT_ARRAY_LENGTH)?;
    let sk =
        VarLenPrivateKey::from_components(&modulus[1..], sk).map_err(|_| INCORRECT_ARRAY_LENGTH)?;
    // XXX: hard coded length because of bad libcrux API
    let mut signature = [0u8; 512];
    sign_varlen(RsaDigestAlgorithm::Sha2_256, &sk, msg, salt, &mut signature)
        .map_err(|_| CRYPTO_ERROR)?;
    Ok(signature.to_vec())
}

/// RSA-PSS/SHA-256 verification. `modulus` carries the leading zero byte.
#[cfg(feature = "rsa")]
pub(super) fn rsa_pss_sha256_verify(
    modulus: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), TLSError> {
    let pk = VarLenPublicKey::try_from(&modulus[1..]).map_err(|_| INCORRECT_ARRAY_LENGTH)?;
    verify_varlen(
        RsaDigestAlgorithm::Sha2_256,
        &pk,
        msg,
        32, // salt must be same length as digest ouput length
        sig,
    )
    .map_err(|_| CRYPTO_ERROR)
}

/// Generate a KEM key pair, returning the encoded `(sk, pk)`.
pub(super) fn kem_generate(
    alg: KemScheme,
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), TLSError> {
    match non_hax::key_gen(non_hax::kem_algorithm(alg)?, rng) {
        Ok((sk, pk)) => Ok((sk.encode(), pk.encode())),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

/// KEM encapsulation to the raw public key `pk`, returning `(shared_secret, ciphertext)`.
pub(super) fn kem_encapsulate(
    alg: KemScheme,
    pk: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), TLSError> {
    let pk = PublicKey::decode(non_hax::kem_algorithm(alg)?, pk).map_err(|_| CRYPTO_ERROR)?;
    match non_hax::encapsulate(&pk, rng) {
        Ok((shared_secret, ct)) => Ok((shared_secret.encode(), ct.encode())),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

/// KEM decapsulation of the raw ciphertext `ct` with the secret key `sk`.
pub(super) fn kem_decapsulate(alg: KemScheme, ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, TLSError> {
    let algorithm = non_hax::kem_algorithm(alg)?;
    let sk = PrivateKey::decode(algorithm, sk).map_err(|_| CRYPTO_ERROR)?;
    let ct = Ct::decode(algorithm, ct).map_err(|_| CRYPTO_ERROR)?;
    match ct.decapsulate(&sk) {
        Ok(shared_secret) => Ok(shared_secret.encode()),
        Err(_) => tlserr(CRYPTO_ERROR),
    }
}

// Implementation glue, outside the existing abstract cryptographic proof interface.
mod non_hax {
    use super::{HashAlgorithm, KemScheme};
    use crate::tls13utils::{tlserr, TLSError, UNSUPPORTED_ALGORITHM};
    use libcrux_hkdf::Algorithm as HkdfAlgorithm;
    use libcrux_hmac::Algorithm as HmacAlgorithm;
    use libcrux_sha2::Algorithm as Sha2Algorithm;
    use rand::CryptoRng;

    pub(super) fn sha2_algorithm(alg: &HashAlgorithm) -> Result<Sha2Algorithm, TLSError> {
        match alg {
            #[cfg(feature = "sha256")]
            HashAlgorithm::SHA256 => Ok(Sha2Algorithm::Sha256),
            #[cfg(feature = "sha384")]
            HashAlgorithm::SHA384 => Ok(Sha2Algorithm::Sha384),
            #[cfg(feature = "sha512")]
            HashAlgorithm::SHA512 => Ok(Sha2Algorithm::Sha512),
            #[cfg(not(all(feature = "sha256", feature = "sha384", feature = "sha512")))]
            _ => tlserr(UNSUPPORTED_ALGORITHM),
        }
    }

    pub(super) fn hmac_algorithm(alg: &HashAlgorithm) -> Result<HmacAlgorithm, TLSError> {
        match alg {
            #[cfg(feature = "sha256")]
            HashAlgorithm::SHA256 => Ok(HmacAlgorithm::Sha256),
            #[cfg(feature = "sha384")]
            HashAlgorithm::SHA384 => Ok(HmacAlgorithm::Sha384),
            #[cfg(feature = "sha512")]
            HashAlgorithm::SHA512 => Ok(HmacAlgorithm::Sha512),
            #[cfg(not(all(feature = "sha256", feature = "sha384", feature = "sha512")))]
            _ => tlserr(UNSUPPORTED_ALGORITHM),
        }
    }

    pub(super) fn hkdf_algorithm(alg: &HashAlgorithm) -> Result<HkdfAlgorithm, TLSError> {
        match alg {
            #[cfg(feature = "sha256")]
            HashAlgorithm::SHA256 => Ok(HkdfAlgorithm::Sha256),
            #[cfg(feature = "sha384")]
            HashAlgorithm::SHA384 => Ok(HkdfAlgorithm::Sha384),
            #[cfg(feature = "sha512")]
            HashAlgorithm::SHA512 => Ok(HkdfAlgorithm::Sha512),
            #[cfg(not(all(feature = "sha256", feature = "sha384", feature = "sha512")))]
            _ => tlserr(UNSUPPORTED_ALGORITHM),
        }
    }

    pub(super) fn kem_algorithm(alg: KemScheme) -> Result<libcrux_kem::Algorithm, TLSError> {
        match alg {
            #[cfg(feature = "x25519")]
            KemScheme::X25519 => Ok(libcrux_kem::Algorithm::X25519),
            #[cfg(feature = "p256")]
            KemScheme::Secp256r1 => Ok(libcrux_kem::Algorithm::Secp256r1),
            #[cfg(feature = "mlkem768")]
            KemScheme::X25519MlKem768 => Ok(libcrux_kem::Algorithm::X25519MlKem768Draft00),
            _ => tlserr(UNSUPPORTED_ALGORITHM),
        }
    }

    // Bridge the rand_core 0.10 API of libcrux-kem and libcrux-ecdsa to Bertie's existing caller RNG.
    pub(super) struct KemRng<'a, R: CryptoRng>(pub(super) &'a mut R);

    impl<R: CryptoRng> rand_core::TryRng for KemRng<'_, R> {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.0.next_u32())
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.0.next_u64())
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            self.0.fill_bytes(dest);
            Ok(())
        }
    }
    impl<R: CryptoRng> rand_core::TryCryptoRng for KemRng<'_, R> {}

    pub(super) fn key_gen(
        alg: libcrux_kem::Algorithm,
        rng: &mut impl CryptoRng,
    ) -> Result<(libcrux_kem::PrivateKey, libcrux_kem::PublicKey), libcrux_kem::Error> {
        libcrux_kem::key_gen(alg, &mut KemRng(rng))
    }

    pub(super) fn encapsulate(
        pk: &libcrux_kem::PublicKey,
        rng: &mut impl CryptoRng,
    ) -> Result<(libcrux_kem::Ss, libcrux_kem::Ct), libcrux_kem::Error> {
        pk.encapsulate(&mut KemRng(rng))
    }

    #[cfg(feature = "ecdsa-p256")]
    pub(super) fn ecdsa_p256_sign(
        hash: libcrux_ecdsa::DigestAlgorithm,
        input: &[u8],
        sk: &libcrux_ecdsa::p256::PrivateKey,
        rng: &mut impl CryptoRng,
    ) -> Result<libcrux_ecdsa::p256::Signature, libcrux_ecdsa::Error> {
        libcrux_ecdsa::p256::rand::sign(hash, input, sk, &mut KemRng(rng))
    }
}

#[cfg(all(test, feature = "ecdsa-p256"))]
mod ecdsa_sign_tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    const SK: [u8; 32] = [
        0x23, 0x0c, 0xa2, 0x5a, 0x0a, 0xb6, 0x2b, 0xbe, 0x4b, 0xf3, 0x2a, 0x37, 0x88, 0xbe, 0x3e,
        0xd8, 0x67, 0x7c, 0x48, 0x8d, 0x2b, 0x36, 0x9b, 0x91, 0x66, 0x4a, 0x7b, 0x3a, 0xbe, 0xbb,
        0x4f, 0x4a,
    ];
    const MSG: &[u8] = b"bertie-tls ECDSA P-256 regression";
    // `r || s` produced by libcrux-ecdsa 0.0.3 (main d8344ee) for SK, MSG and StdRng seed 0x5eed.
    const EXPECTED: [u8; 64] = [
        0xb1, 0xc6, 0x05, 0xb9, 0x11, 0x89, 0x6b, 0x7a, 0x18, 0x7c, 0xb0, 0x17, 0x7b, 0xbb, 0x1b,
        0x41, 0x0d, 0xe0, 0x62, 0x99, 0x42, 0x17, 0x7a, 0xad, 0xd4, 0x35, 0xf5, 0xcf, 0x8c, 0x6c,
        0x57, 0x7f, 0xfe, 0x53, 0xad, 0xcc, 0x91, 0xda, 0x2e, 0x9b, 0x8a, 0x70, 0xa0, 0xb2, 0xd5,
        0xfa, 0x30, 0x82, 0xaa, 0x2d, 0xf7, 0x96, 0x21, 0x69, 0x34, 0x6c, 0x9f, 0xbd, 0x8e, 0xaa,
        0x3c, 0x87, 0xaa, 0xf6,
    ];

    #[test]
    fn signature_bytes_match_previous_libcrux_ecdsa() {
        let sk: libcrux_ecdsa::p256::PrivateKey = SK[..].try_into().unwrap();
        let mut rng = StdRng::seed_from_u64(0x5eed);
        let raw =
            non_hax::ecdsa_p256_sign(EcDsaDigestAlgorithm::Sha256, MSG, &sk, &mut rng).unwrap();
        let (r, s) = raw.as_bytes();
        assert_eq!([&r[..], &s[..]].concat(), EXPECTED);

        let mut rng = StdRng::seed_from_u64(0x5eed);
        let sig = ecdsa_p256_sha256_sign(MSG, &SK, &mut rng).unwrap();
        assert_eq!(sig, EXPECTED);

        let pk = sk.public_key().unwrap().0;
        assert!(ecdsa_p256_sha256_verify(MSG, EXPECTED, &pk).is_ok());
    }
}
