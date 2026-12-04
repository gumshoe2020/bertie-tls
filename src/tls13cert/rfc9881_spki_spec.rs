//! SubjectPublicKeyInfo as carried in RFC 8446 §4.4.2 X.509 certificates.
use crate::std::vec::Vec;

/// X.690 §8.1.3 and §10.1: definite length in the shortest possible form.
/// Returns the content length and the number of length octets consumed.
pub(crate) fn der_length(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    if first < 128 {
        return Some((first as usize, 1));
    }
    let count = (first - 128) as usize;
    if count == 0 || count > core::mem::size_of::<usize>() || b.len() <= count || b[1] == 0 {
        return None;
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
    if *b.first()? != tag {
        return None;
    }
    let (length, width) = der_length(b.get(1..)?)?;
    let content = b.get(width.checked_add(1)?..)?;
    Some((content.get(..length)?, content.get(length..)?))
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

pub(crate) fn spki_must_reject(b: &[u8]) -> bool {
    read_mldsa65_spki(b).is_none()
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
