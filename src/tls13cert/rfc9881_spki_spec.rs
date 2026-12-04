//! SubjectPublicKeyInfo as carried in RFC 8446 §4.4.2 X.509 certificates.
use crate::std::vec::Vec;

/// X.690 §8.1.3 and §10.1: definite length in the shortest possible form.
/// Returns the content length and the number of length octets consumed.
pub(crate) fn der_length(b: &[u8]) -> Option<(usize, usize)> {
    if b.is_empty() {
        return None;
    }
    let first = b[0];
    if first < 128 {
        return Some((first as usize, 1));
    }
    let count = (first - 128) as usize;
    if count == 0 || b.len() <= count || b[1] == 0 {
        return None;
    }
    if count == 2 {
        return Some((b[1] as usize * 256 + b[2] as usize, 3));
    }
    let mut value = 0usize;
    for i in 0..count {
        value = value.checked_mul(256)?.checked_add(b[1 + i] as usize)?;
    }
    if value < 128 {
        None
    } else {
        Some((value, count + 1))
    }
}

/// X.690 §8.1.2–3: split a tagged value from the remaining octets.
fn field(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if b.is_empty() || b[0] != tag {
        return None;
    }
    let (length, width) = der_length(&b[1..])?;
    if width >= b.len() {
        return None;
    }
    let start = 1 + width;
    if length > b.len() - start {
        return None;
    }
    Some((&b[start..start + length], &b[start + length..]))
}

pub(crate) fn read_mldsa65_spki(b: &[u8]) -> Option<Vec<u8>> {
    // RFC 5280 §4.1.2.7: exactly AlgorithmIdentifier and subjectPublicKey.
    let (spki, trailing) = field(b, 0x30)?;
    let (algorithm, rest) = field(spki, 0x30)?;
    let (oid, parameters) = field(algorithm, 0x06)?;
    let (bits, extra) = field(rest, 0x03)?;
    // RFC 9881 §§2,4: absent parameters, id-ml-dsa-65, raw 1952-octet key.
    // X.690 §8.6.2: the initial octet counts unused bits.
    if !trailing.is_empty()
        || !extra.is_empty()
        || !parameters.is_empty()
        || oid != [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x12]
        || bits.len() != 1953
        || bits[0] != 0
    {
        return None;
    }
    Some(bits[1..].to_vec())
}

#[cfg_attr(hax, hax_lib::fstar::after(r#"
#push-options "--z3rlimit 90"
let canonical_field (b:t_Slice u8) (tag:u8) (n w:nat)
  : Lemma (requires (w + 1 + n <= Seq.length b /\ Seq.index b 0 == tag /\
      der_length (Seq.slice b 1 (Seq.length b)) ==
        Core_models.Option.Option_Some (mk_usize n, mk_usize w)))
    (ensures (field b tag == Core_models.Option.Option_Some
      (Seq.slice b (1+w) (1+w+n), Seq.slice b (1+w+n) (Seq.length b))))
  = ()

let canonical_spki (b:t_Slice u8)
  : Lemma (requires (Seq.length b == 1974 /\
       Seq.index b 0 == mk_u8 48 /\ Seq.index b 1 == mk_u8 130 /\
       Seq.index b 2 == mk_u8 7 /\ Seq.index b 3 == mk_u8 178 /\
       Seq.index b 4 == mk_u8 48 /\ Seq.index b 5 == mk_u8 11 /\
       Seq.index b 6 == mk_u8 6 /\ Seq.index b 7 == mk_u8 9 /\
       Seq.slice b 8 17 == Seq.seq_of_list
       [mk_u8 96;mk_u8 134;mk_u8 72;mk_u8 1;mk_u8 101;mk_u8 3;mk_u8 4;mk_u8 3;mk_u8 18] /\
       Seq.index b 17 == mk_u8 3 /\ Seq.index b 18 == mk_u8 130 /\
       Seq.index b 19 == mk_u8 7 /\ Seq.index b 20 == mk_u8 161 /\
       Seq.index b 21 == mk_u8 0))
    (ensures (not (spki_must_reject b) /\ read_mldsa65_spki b ==
      Core_models.Option.Option_Some (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 22 1974))))
  = canonical_field b (mk_u8 48) 1970 3;
    let spki = Seq.slice b 4 1974 in
    canonical_field spki (mk_u8 48) 11 1;
    Seq.slice_slice b 4 1974 2 13;
    Seq.slice_slice b 4 1974 13 1970;
    let alg = Seq.slice b 6 17 in
    canonical_field alg (mk_u8 6) 9 1;
    Seq.slice_slice b 6 17 2 11;
    let bitstring = Seq.slice b 17 1974 in
    canonical_field bitstring (mk_u8 3) 1953 3;
    Seq.slice_slice b 17 1974 4 1957;
    Seq.slice_slice b 21 1974 1 1953;
    let key = Seq.slice b 22 1974 in
    Seq.append_empty_l key;
    assert ((Alloc.Slice.impl__to_vec #u8 key)._0 == key);
    assert (read_mldsa65_spki b == Core_models.Option.Option_Some (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global key))
#pop-options
"#))]
pub(crate) fn spki_must_reject(b: &[u8]) -> bool {
    read_mldsa65_spki(b).is_none()
}

#[cfg(hax)]
pub(crate) fn mldsa65_key_matches(
    cert: &crate::tls13utils::Bytes,
    start: usize,
    len: usize,
    key: &crate::tls13utils::Bytes,
) -> bool {
    if start > cert.len() || len > cert.len() - start {
        return false;
    }
    let bytes = cert.slice_range(start..start + len).declassify();
    !spki_must_reject(&bytes) && read_mldsa65_spki(&bytes) == Some(key.declassify())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(crate) const SPKI: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/spki.bin");
    pub(crate) const KEY: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/key.bin");
    pub(crate) const CERT: &[u8] =
        include_bytes!("../../tests/assets/mldsa65-rfc9881/certificate.bin");
    pub(crate) const OFFSET: usize = 152;

    pub(crate) fn deviations() -> Vec<Vec<u8>> {
        let mut cases = Vec::new();
        for tag in [5, 4] {
            let mut b = SPKI.to_vec();
            b.splice(17..17, [tag, 0]);
            b[5] += 2;
            b[3] += 2;
            cases.push(b);
        }
        let mut b = SPKI.to_vec();
        b[21] = 1;
        cases.push(b);
        for longer in [false, true] {
            let mut b = SPKI.to_vec();
            if longer {
                b.push(0);
                b[3] += 1;
                b[20] += 1;
            } else {
                b.pop();
                b[3] -= 1;
                b[20] -= 1;
            }
            cases.push(b);
        }
        let mut b = SPKI.to_vec();
        b.insert(2, 0);
        b[1] = 0x83;
        cases.push(b);
        let mut b = SPKI.to_vec();
        b.push(0);
        b[3] += 1;
        cases.push(b);
        for oid in [0x11, 0x13] {
            let mut b = SPKI.to_vec();
            b[16] = oid;
            cases.push(b);
        }
        cases
    }

    #[test]
    fn definite_minimal_lengths() {
        assert_eq!(der_length(&[0x7f]), Some((127, 1)));
        assert_eq!(der_length(&[0x81, 0x80]), Some((128, 2)));
        assert_eq!(der_length(&[0x83, 1, 0, 0]), Some((65536, 4)));
        for invalid in [
            &[][..],
            &[0x80],
            &[0x81, 127],
            &[0x82, 0, 128],
            &[0x83, 1],
            &[0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(der_length(invalid), None);
        }
    }

    #[test]
    fn appendix_c_and_deviations() {
        for spki in [SPKI, &CERT[OFFSET..OFFSET + SPKI.len()]] {
            assert_eq!(read_mldsa65_spki(spki).as_deref(), Some(KEY));
            assert!(!spki_must_reject(spki));
        }
        for bad in deviations() {
            assert!(spki_must_reject(&bad));
            assert!(read_mldsa65_spki(&bad).is_none());
        }
    }
}
