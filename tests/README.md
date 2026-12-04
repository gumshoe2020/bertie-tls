# Bertie Tests

Most tests can be run with `cargo test`.

## Interop tests

Bertie implements a number of interop tests.

### BoGo

Bogo is a TLS test framework from BoringSSL.
Please see the [Bogo Readme] for more details.

### OpenSSL

The [openssl-interop.sh] script can be used to run Bertie against OpenSSL.

## Test assets

`assets/` holds throwaway keys and self-signed certificates for tests and
interop. They protect nothing. `assets/mldsa65-rfc9881/` holds the public
RFC 9881 examples (see its README).

The ML-DSA-65 certificate and key (`mldsa65_cert.{der,pem}`,
`mldsa65_key.{der,pem}`) were generated with OpenSSL 3.5.9. The key is in
the RFC 9881 seed form, the only form besides `both` that bertie loads:

```sh
openssl genpkey -algorithm ML-DSA-65 \
  -provparam ml-dsa.output_formats=seed-only -out mldsa65_key.pem
openssl pkey -in mldsa65_key.pem \
  -provparam ml-dsa.output_formats=seed-only -outform DER -out mldsa65_key.der
openssl req -x509 -new -key mldsa65_key.pem \
  -subj "/O=bertie-tls test/CN=localhost" -days 36500 -out mldsa65_cert.pem
openssl x509 -in mldsa65_cert.pem -outform DER -out mldsa65_cert.der
```

[bogo readme]: ../bogo_shim/README.md
[openssl-interop.sh]: ./openssl-interop.sh
