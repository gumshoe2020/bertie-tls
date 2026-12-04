<!-- measured coverage: begin -->

| Security runtime | Lines | Share |
| --- | ---: | ---: |
| proven | 4554 | 82.66% |
| tested | 330 | 5.99% |
| unverified | 625 | 11.35% |

Total: **5509** first-party security runtime SLoC. Proven includes explicitly labelled
`proven-extracted` hax credit (4554 lines); Verus proven: 0 lines.

Proof-to-code ratio: **1.09** (4966 proof SLoC / 4554 proven + proven-extracted runtime SLoC); informational, never blocking.

Proof components: 4534 hax annotation SLoC, 412 standalone `cfg(hax)` proof-code SLoC, and 887 inline `cfg(hax)` SLoC (overlaps count once). F* models: 2 SLoC of trusted assumptions, excluded from the ratio.

| Module | Proven runtime | Proof SLoC | Proof / proven runtime |
| --- | ---: | ---: | ---: |
| bertie_tls::der | 90 | 364 | 4.04 |
| bertie_tls::server | 31 | 0 | 0.00 |
| bertie_tls::server::ServerDB | 13 | 0 | 0.00 |
| bertie_tls::tls13api | 98 | 219 | 2.23 |
| bertie_tls::tls13api::Client | 74 | 52 | 0.70 |
| bertie_tls::tls13api::Server | 63 | 37 | 0.59 |
| bertie_tls::tls13cert | 369 | 60 | 0.16 |
| bertie_tls::tls13cert::CloneforCertificateKey | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto | 352 | 23 | 0.07 |
| bertie_tls::tls13crypto::AeadAlgorithm | 16 | 0 | 0.00 |
| bertie_tls::tls13crypto::AeadKey | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto::AeadKeyIV | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto::Algorithms | 113 | 69 | 0.61 |
| bertie_tls::tls13crypto::HashAlgorithm | 12 | 2 | 0.17 |
| bertie_tls::tls13crypto::backend | 0 | 26 | n/a |
| bertie_tls::tls13formats | 1025 | 2248 | 2.19 |
| bertie_tls::tls13formats::ContentType | 9 | 4 | 0.44 |
| bertie_tls::tls13formats::Extensions | 8 | 6 | 0.75 |
| bertie_tls::tls13formats::Transcript | 53 | 13 | 0.25 |
| bertie_tls::tls13formats::handshake_data | 93 | 70 | 0.75 |
| bertie_tls::tls13formats::handshake_data::HandshakeData | 75 | 35 | 0.47 |
| bertie_tls::tls13formats::handshake_type | 0 | 32 | n/a |
| bertie_tls::tls13formats::wire_types | 0 | 27 | n/a |
| bertie_tls::tls13handshake | 725 | 579 | 0.80 |
| bertie_tls::tls13keyscheduler | 250 | 476 | 1.90 |
| bertie_tls::tls13keyscheduler::key_schedule | 304 | 129 | 0.42 |
| bertie_tls::tls13keyscheduler::key_schedule::KeySchedule<TLSnames>forTLSkeyscheduler | 45 | 0 | 0.00 |
| bertie_tls::tls13keyscheduler::key_schedule::TLSkeyscheduler | 28 | 22 | 0.79 |
| bertie_tls::tls13record | 282 | 217 | 0.77 |
| bertie_tls::tls13record::DuplexCipherStateH | 13 | 0 | 0.00 |
| bertie_tls::tls13utils | 305 | 183 | 0.60 |
| bertie_tls::tls13utils::<constC:usize>From<&[u8 ; C]>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::<constC:usize>From<[u8 ; C]>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::AppData | 9 | 0 | 0.00 |
| bertie_tls::tls13utils::Bytes | 87 | 64 | 0.74 |
| bertie_tls::tls13utils::From<&[u8]>forBytes | 0 | 5 | n/a |
| bertie_tls::tls13utils::From<Bytes>forAppData | 3 | 0 | 0.00 |
| bertie_tls::tls13utils::From<Vec<u8>>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::core::ops::Index<Range<usize>>forBytes | 0 | 1 | n/a |

### Proof depth

| Contract depth | Lines | Share of proven lines |
| --- | ---: | ---: |
| safety-only | 2794 | 61.35% |
| functional, checked only against own code | 173 | 3.80% |
| functional | 1587 | 34.85% |

Safety-only means proven free of panics, overflows and out-of-bounds access, including length and range facts; it says nothing about what the code computes.

<!-- measured coverage: end -->
