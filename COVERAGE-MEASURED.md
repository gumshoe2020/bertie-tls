<!-- measured coverage: begin -->

| Security runtime | Lines | Share |
| --- | ---: | ---: |
| proven | 4285 | 81.65% |
| tested | 251 | 4.78% |
| unverified | 712 | 13.57% |

Total: **5248** first-party security runtime SLoC. Proven includes explicitly labelled
`proven-extracted` hax credit (4285 lines); Verus proven: 0 lines.

Proof-to-code ratio: **0.75** (3216 proof SLoC / 4285 proven + proven-extracted runtime SLoC); informational, never blocking.

Proof components: 2812 hax annotation SLoC, 377 standalone `cfg(hax)` proof-code SLoC, and 566 inline `cfg(hax)` SLoC (overlaps count once). F* models: 1 SLoC of trusted assumptions, excluded from the ratio.

| Module | Proven runtime | Proof SLoC | Proof / proven runtime |
| --- | ---: | ---: | ---: |
| bertie_tls::der | 90 | 364 | 4.04 |
| bertie_tls::server | 31 | 0 | 0.00 |
| bertie_tls::server::ServerDB | 13 | 0 | 0.00 |
| bertie_tls::tls13api | 16 | 0 | 0.00 |
| bertie_tls::tls13api::Client | 68 | 0 | 0.00 |
| bertie_tls::tls13api::Server | 63 | 0 | 0.00 |
| bertie_tls::tls13cert | 306 | 45 | 0.15 |
| bertie_tls::tls13cert::CloneforCertificateKey | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto | 298 | 6 | 0.02 |
| bertie_tls::tls13crypto::AeadAlgorithm | 16 | 0 | 0.00 |
| bertie_tls::tls13crypto::AeadKey | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto::AeadKeyIV | 3 | 0 | 0.00 |
| bertie_tls::tls13crypto::Algorithms | 115 | 26 | 0.23 |
| bertie_tls::tls13crypto::HashAlgorithm | 12 | 2 | 0.17 |
| bertie_tls::tls13crypto::backend | 0 | 26 | n/a |
| bertie_tls::tls13formats | 1002 | 1768 | 1.76 |
| bertie_tls::tls13formats::ContentType | 9 | 0 | 0.00 |
| bertie_tls::tls13formats::Extensions | 8 | 6 | 0.75 |
| bertie_tls::tls13formats::Transcript | 53 | 1 | 0.02 |
| bertie_tls::tls13formats::handshake_data | 93 | 46 | 0.49 |
| bertie_tls::tls13formats::handshake_data::HandshakeData | 76 | 25 | 0.33 |
| bertie_tls::tls13formats::handshake_type | 0 | 24 | n/a |
| bertie_tls::tls13handshake | 714 | 3 | 0.00 |
| bertie_tls::tls13keyscheduler | 250 | 476 | 1.90 |
| bertie_tls::tls13keyscheduler::key_schedule | 304 | 129 | 0.42 |
| bertie_tls::tls13keyscheduler::key_schedule::KeySchedule<TLSnames>forTLSkeyscheduler | 45 | 0 | 0.00 |
| bertie_tls::tls13keyscheduler::key_schedule::TLSkeyscheduler | 28 | 22 | 0.79 |
| bertie_tls::tls13record | 252 | 6 | 0.02 |
| bertie_tls::tls13record::DuplexCipherStateH | 13 | 0 | 0.00 |
| bertie_tls::tls13utils | 296 | 177 | 0.60 |
| bertie_tls::tls13utils::<constC:usize>From<&[u8 ; C]>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::<constC:usize>From<[u8 ; C]>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::AppData | 9 | 0 | 0.00 |
| bertie_tls::tls13utils::Bytes | 93 | 55 | 0.59 |
| bertie_tls::tls13utils::From<&[u8]>forBytes | 0 | 5 | n/a |
| bertie_tls::tls13utils::From<Bytes>forAppData | 3 | 0 | 0.00 |
| bertie_tls::tls13utils::From<Vec<u8>>forBytes | 0 | 1 | n/a |
| bertie_tls::tls13utils::core::ops::Index<Range<usize>>forBytes | 0 | 1 | n/a |

### Proof depth

| Contract depth | Lines | Share of proven lines |
| --- | ---: | ---: |
| safety-only | 3226 | 75.29% |
| functional, checked only against own code | 165 | 3.85% |
| functional | 894 | 20.86% |

Safety-only means proven free of panics, overflows and out-of-bounds access, including length and range facts; it says nothing about what the code computes.

<!-- measured coverage: end -->
