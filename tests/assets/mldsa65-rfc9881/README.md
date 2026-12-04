RFC 9881 Appendix C.2 supplies the ML-DSA-65 SubjectPublicKeyInfo
(spki.bin, decoded from PEM) and the raw public key (key.bin, decoded
from the printed hexadecimal BIT STRING after its unused-bits octet).
Appendix C.3 supplies certificate.bin, the DER from the ML-DSA-65 PEM.
Appendix C.1 supplies seed.bin, the 32-byte ML-DSA.KeyGen seed (ξ)
000102...1e1f from which every example key is derived; for ML-DSA-65
it is the seed [0] OCTET STRING of C.1.2.1 (Seed Format). Its
ML-DSA-65 public key is key.bin.
