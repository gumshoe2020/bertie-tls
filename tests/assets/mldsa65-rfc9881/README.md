RFC 9881 Appendix C.2 supplies the ML-DSA-65 SubjectPublicKeyInfo
(spki.bin, decoded from PEM) and the raw public key (key.bin, decoded
from the printed hexadecimal BIT STRING after its unused-bits octet).
Appendix C.3 supplies certificate.bin, the DER from the ML-DSA-65 PEM.
Appendix C.1 supplies seed.bin, the 32-byte ML-DSA.KeyGen seed (ξ)
000102...1e1f from which every example key is derived; for ML-DSA-65
it is the seed [0] OCTET STRING of C.1.2.1 (Seed Format). Its
ML-DSA-65 public key is key.bin.

The private keys are the DER decoded from the RFC's PEM blocks:

- seed.der: C.1.2.1, Seed Format (54 bytes).
- expanded.der: C.1.2.2, Expanded Format (4060 bytes). bertie rejects it.
- both.der: C.1.2.3, Both Format (4098 bytes).
- c4-1.der, c4-2.der, c4-3.der: the three C.4 inconsistent keys, in
  order. They are ML-DSA-44 keys (id-ml-dsa-44), so an ML-DSA-65
  server rejects them at the algorithm identifier.

These are public example keys: the RFC marks the C.4 keys "purposely
bad; do not use them in production systems".
