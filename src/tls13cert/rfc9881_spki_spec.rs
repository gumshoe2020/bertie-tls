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

/// RFC 5958 §2 OneAsymmetricKey holding an RFC 9881 §6 ML-DSA-65-PrivateKey.
/// Returns the seed and, for the `both` choice, the expanded key.
pub(crate) fn read_mldsa65_private_key(b: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    // RFC 5958 §2: version, privateKeyAlgorithm, privateKey. bertie accepts
    // version 0 (v1) without attributes [0] or publicKey [1].
    let (key, trailing) = field(b, 0x30)?;
    let (version, rest) = field(key, 0x02)?;
    let (algorithm, rest) = field(rest, 0x30)?;
    let (oid, parameters) = field(algorithm, 0x06)?;
    let (private_key, extra) = field(rest, 0x04)?;
    // RFC 9881 §2: id-ml-dsa-65 with absent parameters.
    if !trailing.is_empty()
        || version != [0]
        || !parameters.is_empty()
        || oid != [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x12]
        || !extra.is_empty()
    {
        return None;
    }
    // RFC 9881 §6: the tag selects the CHOICE; seed [0] IMPLICIT is 0x80.
    match field(private_key, 0x80) {
        Some((seed, rest)) => {
            if seed.len() != 32 || !rest.is_empty() {
                return None;
            }
            Some((seed.to_vec(), None))
        }
        None => read_mldsa65_both(private_key),
    }
}

/// RFC 9881 §6: `both SEQUENCE { seed OCTET STRING (SIZE (32)),
/// expandedKey OCTET STRING (SIZE (4032)) }`. The `expandedKey` choice alone
/// is not read: bertie keeps the seed (DESIGN question 5).
fn read_mldsa65_both(b: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let (both, rest) = field(b, 0x30)?;
    let (seed, rest_of_both) = field(both, 0x04)?;
    let (expanded, extra) = field(rest_of_both, 0x04)?;
    if !rest.is_empty() || !extra.is_empty() || seed.len() != 32 || expanded.len() != 4032 {
        return None;
    }
    Some((seed.to_vec(), Some(expanded.to_vec())))
}

#[cfg(hax)]
#[hax_lib::fstar::after(r#"
let mldsa65_oid : list u8 =
  [mk_u8 96;mk_u8 134;mk_u8 72;mk_u8 1;mk_u8 101;mk_u8 3;mk_u8 4;mk_u8 3;mk_u8 18]

let mldsa65_version_zero (b:t_Slice u8)
  : Lemma (requires Seq.length b == 1 /\ Seq.index b 0 == mk_u8 0)
    (ensures b == Seq.seq_of_list [mk_u8 0])
  = assert_norm (List.Tot.length [mk_u8 0] == 1);
    assert_norm (List.Tot.index [mk_u8 0] 0 == mk_u8 0);
    Seq.lemma_eq_intro b (Seq.seq_of_list [mk_u8 0])

#push-options "--z3rlimit 120"
let canonical_seed_key (b:t_Slice u8)
  : Lemma (requires (Seq.length b == 54 /\
       Seq.index b 0 == mk_u8 48 /\ Seq.index b 1 == mk_u8 52 /\
       Seq.index b 2 == mk_u8 2 /\ Seq.index b 3 == mk_u8 1 /\ Seq.index b 4 == mk_u8 0 /\
       Seq.index b 5 == mk_u8 48 /\ Seq.index b 6 == mk_u8 11 /\
       Seq.index b 7 == mk_u8 6 /\ Seq.index b 8 == mk_u8 9 /\
       Seq.slice b 9 18 == Seq.seq_of_list mldsa65_oid /\
       Seq.index b 18 == mk_u8 4 /\ Seq.index b 19 == mk_u8 34 /\
       Seq.index b 20 == mk_u8 128 /\ Seq.index b 21 == mk_u8 32))
    (ensures (read_mldsa65_private_key b == Core_models.Option.Option_Some
      (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 22 54),
       (Core_models.Option.Option_None <: Core_models.Option.t_Option (Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global)))))
  = canonical_field b (mk_u8 48) 52 1;
    let key = Seq.slice b 2 54 in
    canonical_field key (mk_u8 2) 1 1;
    Seq.slice_slice b 2 54 2 3;
    Seq.slice_slice b 2 54 3 52;
    mldsa65_version_zero (Seq.slice b 4 5);
    let rest = Seq.slice b 5 54 in
    canonical_field rest (mk_u8 48) 11 1;
    Seq.slice_slice b 5 54 2 13;
    Seq.slice_slice b 5 54 13 49;
    let alg = Seq.slice b 7 18 in
    canonical_field alg (mk_u8 6) 9 1;
    Seq.slice_slice b 7 18 2 11;
    Seq.slice_slice b 7 18 11 11;
    let rest2 = Seq.slice b 18 54 in
    canonical_field rest2 (mk_u8 4) 34 1;
    Seq.slice_slice b 18 54 2 36;
    Seq.slice_slice b 18 54 36 36;
    let pk = Seq.slice b 20 54 in
    canonical_field pk (mk_u8 128) 32 1;
    Seq.slice_slice b 20 54 2 34;
    Seq.slice_slice b 20 54 34 34;
    let seed = Seq.slice b 22 54 in
    Seq.append_empty_l seed;
    assert ((Alloc.Slice.impl__to_vec #u8 seed)._0 == seed)
#pop-options

#push-options "--z3rlimit 150"
let canonical_both_key (b:t_Slice u8)
  : Lemma (requires (Seq.length b == 4098 /\
       Seq.index b 0 == mk_u8 48 /\ Seq.index b 1 == mk_u8 130 /\
       Seq.index b 2 == mk_u8 15 /\ Seq.index b 3 == mk_u8 254 /\
       Seq.index b 4 == mk_u8 2 /\ Seq.index b 5 == mk_u8 1 /\ Seq.index b 6 == mk_u8 0 /\
       Seq.index b 7 == mk_u8 48 /\ Seq.index b 8 == mk_u8 11 /\
       Seq.index b 9 == mk_u8 6 /\ Seq.index b 10 == mk_u8 9 /\
       Seq.slice b 11 20 == Seq.seq_of_list mldsa65_oid /\
       Seq.index b 20 == mk_u8 4 /\ Seq.index b 21 == mk_u8 130 /\
       Seq.index b 22 == mk_u8 15 /\ Seq.index b 23 == mk_u8 234 /\
       Seq.index b 24 == mk_u8 48 /\ Seq.index b 25 == mk_u8 130 /\
       Seq.index b 26 == mk_u8 15 /\ Seq.index b 27 == mk_u8 230 /\
       Seq.index b 28 == mk_u8 4 /\ Seq.index b 29 == mk_u8 32 /\
       Seq.index b 62 == mk_u8 4 /\ Seq.index b 63 == mk_u8 130 /\
       Seq.index b 64 == mk_u8 15 /\ Seq.index b 65 == mk_u8 192))
    (ensures (read_mldsa65_private_key b == Core_models.Option.Option_Some
      (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 30 62),
       Core_models.Option.Option_Some (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 66 4098)))))
  = canonical_field b (mk_u8 48) 4094 3;
    let key = Seq.slice b 4 4098 in
    canonical_field key (mk_u8 2) 1 1;
    Seq.slice_slice b 4 4098 2 3;
    Seq.slice_slice b 4 4098 3 4094;
    mldsa65_version_zero (Seq.slice b 6 7);
    let rest = Seq.slice b 7 4098 in
    canonical_field rest (mk_u8 48) 11 1;
    Seq.slice_slice b 7 4098 2 13;
    Seq.slice_slice b 7 4098 13 4091;
    let alg = Seq.slice b 9 20 in
    canonical_field alg (mk_u8 6) 9 1;
    Seq.slice_slice b 9 20 2 11;
    Seq.slice_slice b 9 20 11 11;
    let rest2 = Seq.slice b 20 4098 in
    canonical_field rest2 (mk_u8 4) 4074 3;
    Seq.slice_slice b 20 4098 4 4078;
    Seq.slice_slice b 20 4098 4078 4078;
    let pk = Seq.slice b 24 4098 in
    canonical_field pk (mk_u8 48) 4070 3;
    Seq.slice_slice b 24 4098 4 4074;
    Seq.slice_slice b 24 4098 4074 4074;
    let both = Seq.slice b 28 4098 in
    canonical_field both (mk_u8 4) 32 1;
    Seq.slice_slice b 28 4098 2 34;
    Seq.slice_slice b 28 4098 34 4070;
    let rest_of_both = Seq.slice b 62 4098 in
    canonical_field rest_of_both (mk_u8 4) 4032 3;
    Seq.slice_slice b 62 4098 4 4036;
    Seq.slice_slice b 62 4098 4036 4036;
    let seed = Seq.slice b 30 62 in
    let expanded = Seq.slice b 66 4098 in
    Seq.append_empty_l seed;
    Seq.append_empty_l expanded;
    assert ((Alloc.Slice.impl__to_vec #u8 seed)._0 == seed);
    assert ((Alloc.Slice.impl__to_vec #u8 expanded)._0 == expanded)
#pop-options

let rec bytes_at (b:t_Slice u8) (s:nat) (l:list u8) : Tot Type0 (decreases l) =
  match l with
  | [] -> True
  | x :: t -> s < Seq.length b /\ Seq.index b s == x /\ bytes_at b (s + 1) t

#push-options "--fuel 1 --ifuel 1"
let rec prefix_bytes (b:t_Slice u8) (s:nat) (l:list u8)
  : Lemma (requires s + List.Tot.length l <= Seq.length b /\
             Seq.slice b s (s + List.Tot.length l) == Seq.seq_of_list l)
    (ensures bytes_at b s l) (decreases l)
  = match l with
    | [] -> ()
    | x :: t ->
      let n = List.Tot.length l in
      Seq.lemma_index_slice b s (s + n) 0;
      FStar.Seq.Properties.lemma_seq_of_list_index l 0;
      FStar.Seq.Properties.seq_of_list_tl l;
      Seq.slice_slice b s (s + n) 1 n;
      prefix_bytes b (s + 1) t
#pop-options

#push-options "--fuel 11 --z3rlimit 60"
let mldsa65_seed_key_file (b:t_Slice u8)
  : Lemma (requires (Seq.length b == 54 /\
       Seq.slice b 0 9 == Seq.seq_of_list [mk_u8 48; mk_u8 52; mk_u8 2; mk_u8 1; mk_u8 0; mk_u8 48; mk_u8 11; mk_u8 6; mk_u8 9] /\
       Seq.slice b 9 18 == Seq.seq_of_list mldsa65_oid /\
       Seq.slice b 18 22 == Seq.seq_of_list [mk_u8 4; mk_u8 34; mk_u8 128; mk_u8 32]))
    (ensures (read_mldsa65_private_key b == Core_models.Option.Option_Some
      (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 22 54),
       (Core_models.Option.Option_None <: Core_models.Option.t_Option (Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global)))))
  = prefix_bytes b 0 [mk_u8 48; mk_u8 52; mk_u8 2; mk_u8 1; mk_u8 0; mk_u8 48; mk_u8 11; mk_u8 6; mk_u8 9];
    prefix_bytes b 18 [mk_u8 4; mk_u8 34; mk_u8 128; mk_u8 32];
    canonical_seed_key b

let mldsa65_both_key_file (b:t_Slice u8)
  : Lemma (requires (Seq.length b == 4098 /\
       Seq.slice b 0 11 == Seq.seq_of_list [mk_u8 48; mk_u8 130; mk_u8 15; mk_u8 254; mk_u8 2; mk_u8 1; mk_u8 0; mk_u8 48; mk_u8 11; mk_u8 6; mk_u8 9] /\
       Seq.slice b 11 20 == Seq.seq_of_list mldsa65_oid /\
       Seq.slice b 20 30 == Seq.seq_of_list [mk_u8 4; mk_u8 130; mk_u8 15; mk_u8 234; mk_u8 48; mk_u8 130; mk_u8 15; mk_u8 230; mk_u8 4; mk_u8 32] /\
       Seq.slice b 62 66 == Seq.seq_of_list [mk_u8 4; mk_u8 130; mk_u8 15; mk_u8 192]))
    (ensures (read_mldsa65_private_key b == Core_models.Option.Option_Some
      (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 30 62),
       Core_models.Option.Option_Some (Alloc.Vec.from_seq #u8 #Alloc.Alloc.t_Global (Seq.slice b 66 4098)))))
  = prefix_bytes b 0 [mk_u8 48; mk_u8 130; mk_u8 15; mk_u8 254; mk_u8 2; mk_u8 1; mk_u8 0; mk_u8 48; mk_u8 11; mk_u8 6; mk_u8 9];
    prefix_bytes b 20 [mk_u8 4; mk_u8 130; mk_u8 15; mk_u8 234; mk_u8 48; mk_u8 130; mk_u8 15; mk_u8 230; mk_u8 4; mk_u8 32];
    prefix_bytes b 62 [mk_u8 4; mk_u8 130; mk_u8 15; mk_u8 192];
    canonical_both_key b
#pop-options
"#)]
pub(crate) fn mldsa65_private_key_matches(
    key: &crate::tls13utils::Bytes,
    seed: &crate::tls13utils::Bytes,
    expanded: &Option<crate::tls13utils::Bytes>,
) -> bool {
    let expanded = match expanded {
        Some(expanded) => Some(expanded.declassify()),
        None => None,
    };
    read_mldsa65_private_key(&key.declassify()) == Some((seed.declassify(), expanded))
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

    pub(crate) const SEED_KEY: &[u8] =
        include_bytes!("../../tests/assets/mldsa65-rfc9881/seed.der");
    pub(crate) const BOTH_KEY: &[u8] =
        include_bytes!("../../tests/assets/mldsa65-rfc9881/both.der");
    pub(crate) const EXPANDED_KEY: &[u8] =
        include_bytes!("../../tests/assets/mldsa65-rfc9881/expanded.der");
    pub(crate) const SEED: &[u8] = include_bytes!("../../tests/assets/mldsa65-rfc9881/seed.bin");

    /// Overwrite the two-octet long-form length at `pos` with `old + delta`.
    fn adjust_length(b: &mut [u8], pos: usize, delta: isize) {
        let len = u16::from_be_bytes([b[pos], b[pos + 1]]) as isize + delta;
        b[pos..pos + 2].copy_from_slice(&(len as u16).to_be_bytes());
    }

    /// Private keys that RFC 5958 §2 and RFC 9881 §6, as bertie reads them, reject.
    pub(crate) fn private_key_deviations() -> Vec<Vec<u8>> {
        let mut cases = crate::std::vec![EXPANDED_KEY.to_vec()];
        let mut b = SEED_KEY.to_vec();
        b[4] = 1; // version 1 (v2) without a publicKey
        cases.push(b);
        let mut b = SEED_KEY.to_vec();
        b[17] = 0x11; // id-ml-dsa-44
        cases.push(b);
        let mut b = SEED_KEY.to_vec();
        b.splice(18..18, [5, 0]); // NULL parameters
        b[1] += 2;
        b[6] += 2;
        cases.push(b);
        let mut b = SEED_KEY.to_vec();
        b.push(0); // trailing octet after the OneAsymmetricKey
        cases.push(b);
        let mut b = SEED_KEY.to_vec();
        b.extend([0xa0, 0]); // empty attributes [0]
        b[1] += 2;
        cases.push(b);
        for longer in [false, true] {
            let mut b = SEED_KEY.to_vec();
            if longer {
                b.push(0);
                b[1] += 1;
                b[19] += 1;
                b[21] += 1;
            } else {
                b.pop();
                b[1] -= 1;
                b[19] -= 1;
                b[21] -= 1;
            }
            cases.push(b);
        }
        let mut b = SEED_KEY.to_vec();
        b[20] = 4; // seed as a plain OCTET STRING, not [0]
        cases.push(b);
        let mut b = SEED_KEY.to_vec();
        b.insert(2, 0x34); // non-minimal long-form length
        b[1] = 0x81;
        cases.push(b);
        let mut b = BOTH_KEY.to_vec();
        b.pop(); // expandedKey of 4031 octets
        for pos in [2, 22, 26, 64] {
            adjust_length(&mut b, pos, -1);
        }
        cases.push(b);
        let mut b = BOTH_KEY.to_vec();
        b[29] = 31; // both with a 31-octet seed
        b.remove(61);
        for pos in [2, 22, 26] {
            adjust_length(&mut b, pos, -1);
        }
        cases.push(b);
        cases
    }

    #[test]
    fn appendix_c_private_keys_and_deviations() {
        assert_eq!(
            read_mldsa65_private_key(SEED_KEY),
            Some((SEED.to_vec(), None))
        );
        assert_eq!(
            read_mldsa65_private_key(BOTH_KEY),
            Some((SEED.to_vec(), Some(BOTH_KEY[66..].to_vec())))
        );
        for bad in private_key_deviations() {
            assert_eq!(read_mldsa65_private_key(&bad), None, "{:02x?}", &bad[..24]);
        }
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
