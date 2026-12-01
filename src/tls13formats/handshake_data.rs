pub use super::handshake_type::HandshakeType;

use crate::tls13utils::{
    check_eq1, encode_length_u24, eq1, length_u24_encoded, parse_failed, tlserr, Bytes, TLSError,
    PAYLOAD_TOO_LONG, U8,
};
#[allow(unused_imports)]
use hax_lib::ToInt;
#[cfg(hax)]
use hax_lib::ToProp;
#[cfg(feature = "hax-pv")]
use hax_lib::{proverif, pv_constructor};

pub fn get_hs_type(t: u8) -> Result<HandshakeType, TLSError> {
    match t {
        1 => Ok(HandshakeType::ClientHello),
        2 => Ok(HandshakeType::ServerHello),
        4 => Ok(HandshakeType::NewSessionTicket),
        5 => Ok(HandshakeType::EndOfEarlyData),
        8 => Ok(HandshakeType::EncryptedExtensions),
        11 => Ok(HandshakeType::Certificate),
        13 => Ok(HandshakeType::CertificateRequest),
        15 => Ok(HandshakeType::CertificateVerify),
        20 => Ok(HandshakeType::Finished),
        24 => Ok(HandshakeType::KeyUpdate),
        254 => Ok(HandshakeType::MessageHash),
        _ => tlserr(parse_failed()),
    }
}

/// Hadshake data of the TLS handshake.
pub struct HandshakeData(pub(crate) Bytes);

#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "reduc forall
                   hs1: $:{Bytes},
                   hs2: $:{Bytes};

            ${to_two_inner}(
                ${HandshakeData}(
                    ${crate::tls13utils::concat_inner}(hs1, hs2)
                )
            )
            = (hs1, hs2).
    "
    )
)]
fn to_two_inner(hs_data: &HandshakeData) -> Result<(HandshakeData, HandshakeData), TLSError> {
    let (message1, payload_rest) = hs_data.next_handshake_message()?;
    let (message2, payload_rest) = payload_rest.next_handshake_message()?;
    if payload_rest.len() != 0 {
        tlserr(parse_failed())
    } else {
        Ok((message1, message2))
    }
}
#[cfg_attr(
    feature = "hax-pv",
    proverif::replace(
        "reduc forall
                   hs1: $:{Bytes},
                   hs2: $:{Bytes},
                   hs3: $:{Bytes},
                   hs4: $:{Bytes};

            ${to_four_inner}(
                ${HandshakeData}(
                    ${crate::tls13utils::concat_inner}(
                        ${crate::tls13utils::concat_inner}(
                            ${crate::tls13utils::concat_inner}(
                                hs1,
                                hs2
                            ),
                            hs3
                        ),
                        hs4
                    )
                )
            )
            = (hs1,
               hs2,
               hs3,
               hs4)."
    )
)]
#[hax_lib::ensures(|result| match result {
    Ok((m1, m2, m3, m4)) => fstar!("framed (hraw m1) /\\ framed (hraw m2) /\\ framed (hraw m3) /\\
        framed (hraw m4) /\\
        hraw hs_data == Seq.append (hraw m1) (Seq.append (hraw m2) (Seq.append (hraw m3) (hraw m4)))"),
    _ => true.to_prop() })]
fn to_four_inner(
    hs_data: &HandshakeData,
) -> Result<(HandshakeData, HandshakeData, HandshakeData, HandshakeData), TLSError> {
    let (message1, rest1) = hs_data.next_handshake_message()?;
    let (message2, rest2) = rest1.next_handshake_message()?;
    let (message3, rest3) = rest2.next_handshake_message()?;
    let (message4, payload_rest) = rest3.next_handshake_message()?;

    if payload_rest.len() != 0 {
        tlserr(parse_failed())
    } else {
        #[cfg(hax)]
        hax_lib::fstar!(
            "lemma_split_message (hraw hs_data) (hraw message1) (hraw rest1);
             lemma_split_message (hraw rest1) (hraw message2) (hraw rest2);
             lemma_split_message (hraw rest2) (hraw message3) (hraw rest3);
             lemma_split_message (hraw rest3) (hraw message4) (hraw payload_rest);
             Seq.append_empty_r (hraw message4)"
        );
        Ok((message1, message2, message3, message4))
    }
}

#[cfg_attr(feature = "hax-pv", pv_constructor)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        interface,
        r#"
/// The bytes of a handshake message and of a byte string.
let hraw (h: t_HandshakeData) : t_Slice u8 =
  match h with | HandshakeData b -> b.Bertie_tls.Tls13utils.Byte_types._0._0

let braw (b: Bertie_tls.Tls13utils.Byte_types.t_Bytes) : t_Slice u8 =
  b.Bertie_tls.Tls13utils.Byte_types._0._0

/// `m` starts with a handshake header whose uint24 length is the rest of `m`
/// (RFC 8446:1366–1368): one complete message.
let framed (m: t_Slice u8) : prop =
  Seq.length m >= 4 /\
  65536 * v (Seq.index m 1) + 256 * v (Seq.index m 2) + v (Seq.index m 3) == Seq.length m - 4
"#
    )
)]
#[cfg_attr(
    hax,
    hax_lib::fstar::before(
        r#"
/// The type byte `t` in front of `w`, the uint24-length-prefixed body.
let lemma_type_prefix (t: u8) (w: t_Slice u8)
  : Lemma (requires Seq.length w >= 3)
          (ensures (let r = Seq.append (Seq.seq_of_list [t]) w in
                    Seq.length r == Seq.length w + 1 /\ Seq.index r 0 == t /\
                    Seq.index r 1 == Seq.index w 0 /\ Seq.index r 2 == Seq.index w 1 /\
                    Seq.index r 3 == Seq.index w 2 /\
                    Seq.slice r 4 (Seq.length r) == Seq.slice w 3 (Seq.length w)))
  = assert_norm (List.Tot.length [t] == 1);
    FStar.Seq.Properties.lemma_seq_of_list_index [t] 0;
    assert_norm (List.Tot.index [t] 0 == t);
    let r = Seq.append (Seq.seq_of_list [t]) w in
    assert (Seq.equal (Seq.slice r 4 (Seq.length r)) (Seq.slice w 3 (Seq.length w)))

/// A message split off the front of `s` and the rest put back together.
let lemma_split_message (s m r: t_Slice u8)
  : Lemma (requires Seq.length m <= Seq.length s /\ m == Seq.slice s 0 (Seq.length m) /\
                    r == Seq.slice s (Seq.length m) (Seq.length s))
          (ensures s == Seq.append m r)
  = Seq.lemma_split s (Seq.length m)
"#
    )
)]
#[hax_lib::ensures(|result| match result {
    Ok(hd) => (hd.len() >= 4 && hd.len() - 4 == handshake_bytes.len()).to_prop().and(fstar!(
    "let r = hraw hd in
     v (Seq.index r 0) == v (Bertie_tls.Tls13formats.Handshake_type.t_HandshakeType_cast_to_repr handshake_type) /\\
     65536 * v (Seq.index r 1) + 256 * v (Seq.index r 2) + v (Seq.index r 3) == Seq.length r - 4 /\\
     Seq.slice r 4 (Seq.length r) == braw handshake_bytes")),
    _ => true.to_prop() })]
pub(crate) fn from_bytes_inner(
    handshake_type: HandshakeType,
    handshake_bytes: &Bytes,
) -> Result<HandshakeData, TLSError> {
    // The tuple constructor, not `HandshakeData::from`: F* callers do not see
    // the postconditions of trait implementations.
    let encoded = encode_length_u24(handshake_bytes)?;
    #[cfg(hax)]
    hax_lib::fstar!(
        "lemma_type_prefix (Bertie_tls.Tls13formats.Handshake_type.t_HandshakeType_cast_to_repr handshake_type)
           (braw encoded)"
    );
    Ok(HandshakeData(encoded.prefix(&[U8(handshake_type as u8)])))
}

#[cfg_attr(feature = "hax-pv", pv_constructor)]
#[hax_lib::ensures(|result| result.len() == hs.len())]
pub(crate) fn to_bytes_inner(hs: &HandshakeData) -> Bytes {
    hs.0.clone()
}

#[hax_lib::attributes]
impl HandshakeData {
    /// Generate a new [`HandshakeData`] from [`Bytes`] and the [`HandshakeType`].
    #[hax_lib::ensures(|result| match result {
        Ok(hd) => (hd.len() >= 4 && hd.len() - 4 == handshake_bytes.len()).to_prop().and(fstar!(
        "let r = hraw hd in
     v (Seq.index r 0) == v (Bertie_tls.Tls13formats.Handshake_type.t_HandshakeType_cast_to_repr handshake_type) /\\
     65536 * v (Seq.index r 1) + 256 * v (Seq.index r 2) + v (Seq.index r 3) == Seq.length r - 4 /\\
     Seq.slice r 4 (Seq.length r) == braw handshake_bytes")),
        _ => true.to_prop() })]
    pub(crate) fn from_bytes(
        handshake_type: HandshakeType,
        handshake_bytes: &Bytes,
    ) -> Result<HandshakeData, TLSError> {
        from_bytes_inner(handshake_type, handshake_bytes)
    }

    /// Returns the length, in bytes.
    #[hax_lib::ensures(|result| result == self.0.len())]
    #[hax_lib::proverif::replace_body("(0)")]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns the handshake data bytes.
    #[hax_lib::ensures(|result| result.len() == self.len())]
    pub(crate) fn to_bytes(&self) -> Bytes {
        to_bytes_inner(self)
    }

    /// Returns a new [`HandshakeData`] that contains the bytes of
    /// `other` appended to the bytes of `self`.
    #[hax_lib::pv_constructor]
    #[hax_lib::ensures(|result| match result {
        Ok(d) => fstar!("hraw d == Seq.append (hraw self) (hraw other)"),
        _ => true.to_prop() })]
    pub(crate) fn concat(self, other: &HandshakeData) -> Result<HandshakeData, TLSError> {
        if other.len() > usize::MAX - self.len() {
            return Err(PAYLOAD_TOO_LONG);
        }
        // The bytes themselves, not clones: F* callers do not see the
        // postconditions of trait implementations such as `Clone`.
        let HandshakeData(mut message1) = self;
        message1.extend_from_slice(&other.0);
        Ok(HandshakeData(message1))
    }

    /// Attempt to parse exactly one handshake message of the `expected_type` from
    /// `payload`.
    ///
    /// If successful, returns the parsed handshake message. Returns a [TLSError] if
    /// parsing is unsuccessful or the type of the parsed message disagrees with the
    /// expected type.
    #[hax_lib::ensures(|result| match result {
                                    Result::Ok(d) => (self.len() >= 4 && self.len() - 4 == d.len()).to_prop().and(fstar!(
    "let r = hraw self in
     v (Seq.index r 0) == v (Bertie_tls.Tls13formats.Handshake_type.t_HandshakeType_cast_to_repr expected_type) /\\
     65536 * v (Seq.index r 1) + 256 * v (Seq.index r 2) + v (Seq.index r 3) == Seq.length r - 4 /\\
     hraw d == Seq.slice r 4 (Seq.length r)")),
                                    _ => true.to_prop() })]
    pub(crate) fn as_handshake_message(
        &self,
        expected_type: HandshakeType,
    ) -> Result<HandshakeData, TLSError> {
        let (message, payload_rest) = self.next_handshake_message()?;
        if payload_rest.len() != 0 {
            tlserr(parse_failed())
        } else {
            let HandshakeData(tagged_message_bytes) = message;
            // `as_raw()[0]` rather than `Index`: F* callers do not see trait
            // implementation postconditions.
            check_eq1(U8(expected_type as u8), tagged_message_bytes.as_raw()[0])?;
            Ok(HandshakeData(
                tagged_message_bytes.slice_range(4..tagged_message_bytes.len()),
            ))
        }
    }

    /// Attempt to parse a handshake message from the beginning of the payload.
    ///
    /// If successful, returns the parsed message and the unparsed rest of the
    /// payload. Returns a [TLSError] if the payload is too short to contain a
    /// handshake message or if the payload is shorter than the expected length
    /// encoded in its first three bytes.
    #[hax_lib::ensures(|result| match result {
                                    Result::Ok((m,r)) => (m.len() >= 4 && self.len() >= m.len() && self.len() - m.len() == r.len()).to_prop().and(fstar!(
    "let s = hraw self in
     65536 * v (Seq.index s 1) + 256 * v (Seq.index s 2) + v (Seq.index s 3) == Seq.length (hraw m) - 4 /\\
     hraw m == Seq.slice s 0 (Seq.length (hraw m)) /\\
     hraw r == Seq.slice s (Seq.length (hraw m)) (Seq.length s)")),
                                    _ => fstar!("let s = hraw self in
     Seq.length s < 4 \\/
     65536 * v (Seq.index s 1) + 256 * v (Seq.index s 2) + v (Seq.index s 3) > Seq.length s - 4") })]
    pub(crate) fn next_handshake_message(&self) -> Result<(Self, Self), TLSError> {
        if (self.len()) < 4 {
            tlserr(parse_failed())
        } else {
            let len = length_u24_encoded(self.0.raw_slice(1..self.0.len()))?;
            let message = self.0.slice_range(0..4 + len);
            let rest = self.0.slice_range(4 + len..self.0.len());
            Ok((HandshakeData(message), HandshakeData(rest)))
        }
    }

    /// Attempt to parse exactly two handshake messages from `payload`.
    ///
    /// If successful, returns the parsed handshake messages. Returns a [TLSError]
    /// if parsing of either message fails or if the payload is not fully consumed
    /// by parsing two messages.
    pub(crate) fn to_two(&self) -> Result<(HandshakeData, HandshakeData), TLSError> {
        to_two_inner(self)
    }

    /// Attempt to parse exactly four handshake messages from `payload`.
    ///
    /// If successful, returns the parsed handshake messages. Returns a [TLSError]
    /// if parsing of any message fails or if the payload is not fully consumed
    /// by parsing four messages.
    #[hax_lib::ensures(|result| match result {
        Ok((m1, m2, m3, m4)) => fstar!("framed (hraw m1) /\\ framed (hraw m2) /\\ framed (hraw m3) /\\
            framed (hraw m4) /\\
            hraw self == Seq.append (hraw m1) (Seq.append (hraw m2) (Seq.append (hraw m3) (hraw m4)))"),
        _ => true.to_prop() })]
    pub(crate) fn to_four(
        &self,
    ) -> Result<(HandshakeData, HandshakeData, HandshakeData, HandshakeData), TLSError> {
        to_four_inner(self)
    }
    /// Beginning at offset `start`, attempt to find a message of type `handshake_type` in `payload`.
    ///
    /// Returns `true`` if `payload` contains a message of the given type, `false` otherwise.
    #[hax_lib::requires(self.len() >= start)]
    #[hax_lib::decreases(self.len().to_int() - start.to_int())]
    pub(crate) fn find_handshake_message(
        &self,
        handshake_type: HandshakeType,
        start: usize,
    ) -> bool {
        if self.len() - start < 4 {
            false
        } else {
            match length_u24_encoded(self.0.raw_slice(start + 1..self.0.len())) {
                Err(_) => false,
                Ok(len) => {
                    if eq1(self.0[start], U8(handshake_type as u8)) {
                        true
                    } else {
                        self.find_handshake_message(handshake_type, start + 4 + len)
                    }
                }
            }
        }
    }
}

#[hax_lib::attributes]
impl From<Bytes> for HandshakeData {
    #[ensures(|result| fstar!("result._0 = value"))]
    fn from(value: Bytes) -> Self {
        HandshakeData(value)
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn concatenation_preserves_valid_messages() {
        let first = HandshakeData::from_bytes(HandshakeType::Finished, &Bytes::zeroes(32)).unwrap();
        let second =
            HandshakeData::from_bytes(HandshakeType::Finished, &Bytes::zeroes(48)).unwrap();
        let expected = first.to_bytes().concat(second.to_bytes());
        let combined = first.concat(&second).unwrap();
        assert_eq!(combined.to_bytes(), expected);
        let empty = HandshakeData::from(Bytes::new());
        assert_eq!(combined.concat(&empty).unwrap().to_bytes(), expected);
    }
}
