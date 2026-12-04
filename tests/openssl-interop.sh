#!/usr/bin/env bash
# Interop tests: Bertie against OpenSSL 3, in both directions.
#
# Every case prints PASS or FAIL, and the script exits nonzero if any case
# fails. The ML-DSA-65 cases need OpenSSL 3.5 or later; with an older
# OpenSSL they fail.
#
# Environment:
#   OPENSSL_CMD      the OpenSSL 3 binary (default: openssl)
#   INTEROP_ASSETS   directory with the certificates and keys (default: tests/assets)
#   INTEROP_PORT     local port for the servers (default: 6443)
#   CARGO_TARGET_DIR cargo's target directory (default: target)

set -u -o pipefail

cwd=$(cd "$(dirname "$0")" && pwd -P)
repo=$(dirname "$cwd")
assets=${INTEROP_ASSETS:-$cwd/assets}
openssl_cmd=${OPENSSL_CMD:-openssl}
port=${INTEROP_PORT:-6443}
bin=${CARGO_TARGET_DIR:-$repo/target}/debug
logs=$(mktemp -d)
failures=0
server_pid=

openssl_version=$("$openssl_cmd" version) || {
  echo "Cannot run '$openssl_cmd'. Set OPENSSL_CMD to your OpenSSL 3 binary."
  exit 1
}
if [[ ! $openssl_version =~ ^OpenSSL\ 3\.([0-9]+) ]]; then
  echo "This script requires OpenSSL 3, found: $openssl_version"
  echo "Set OPENSSL_CMD to your OpenSSL 3 binary."
  exit 1
fi
openssl_minor=${BASH_REMATCH[1]}
echo "Using $openssl_version"

stop_server() {
  if [[ -n $server_pid ]]; then
    kill "$server_pid" 2>/dev/null
    wait "$server_pid" 2>/dev/null
    server_pid=
  fi
}
trap 'stop_server; rm -rf "$logs"' EXIT

pass() {
  echo "    PASS: $1"
}

# Report a failed case and show the end of the log that explains it.
fail() {
  echo "    FAIL: $1"
  failures=$((failures + 1))
  if [[ -n ${2:-} && -f $2 ]]; then
    tail -n 5 "$2" | sed 's/^/      | /'
  fi
}

# The ML-DSA-65 code points and OIDs are in OpenSSL 3.5 and later.
has_mldsa() {
  ((openssl_minor >= 5))
}

# === OpenSSL server <-> Bertie client ===

tls13_suites="TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"

# start_openssl_server <asset prefix> <groups> <TLS 1.3 ciphersuites>
start_openssl_server() {
  server_log=$logs/s_server.log
  "$openssl_cmd" s_server \
    -cert "$assets/$1_cert.pem" \
    -key "$assets/$1_key.pem" \
    -groups "$2" \
    -ciphersuites "$3" \
    -port "$port" \
    -naccept 1 -www -trace >"$server_log" 2>&1 &
  server_pid=$!
  wait_for_line '^ACCEPT' "$server_log"
}

# wait_for_line <pattern> <file>: up to 10 seconds, for output still being written.
wait_for_line() {
  for _ in $(seq 100); do
    grep -q -- "$1" "$2" && return 0
    sleep 0.1
  done
  return 1
}

# wait_for_exit <pid>: up to 10 seconds.
wait_for_exit() {
  for _ in $(seq 100); do
    kill -0 "$1" 2>/dev/null || return 0
    sleep 0.1
  done
  return 1
}

# bertie_client_case <asset prefix> <groups> <ciphersuites> <scheme> <suite>
#
# Starts a fresh OpenSSL server, so its trace belongs to this case only.
# Passes when the Bertie client completes the handshake and its HTTP request
# (it exits 0 only after a non-empty response), and the server's trace shows
# a CertificateVerify signed with the expected scheme.
bertie_client_case() {
  local prefix=$1 groups=$2 ciphersuites=$3 scheme=$4 suite=$5
  local name="Bertie client, $suite"
  local client_log=$logs/client.log
  echo "OpenSSL server with the $prefix certificate"
  if ! start_openssl_server "$prefix" "$groups" "$ciphersuites"; then
    stop_server
    fail "$name: s_server did not start" "$server_log"
    return
  fi
  "$bin/tls13client" localhost --port "$port" --ciphersuite "$suite" >"$client_log" 2>&1
  local status=$?
  local pattern="Signature Algorithm: $scheme ("
  # After its one connection s_server exits, which flushes the trace.
  if ((status == 0)); then
    wait_for_exit "$server_pid"
  fi
  stop_server
  if ((status != 0)); then
    fail "$name: the client did not complete (exit $status)" "$client_log"
    return
  fi
  local report
  report=$(grep -m 1 -- "$pattern" "$server_log")
  if [[ -z $report ]]; then
    fail "$name: the server did not report signature scheme $scheme" "$server_log"
    return
  fi
  pass "$name (s_server: ${report#"${report%%[![:space:]]*}"})"
}

bertie_client_tests() {
  local p256=(p256 P-256:X25519 "$tls13_suites" ecdsa_secp256r1_sha256)
  local rsa=(rsa P-256:X25519 "$tls13_suites" rsa_pss_rsae_sha256)
  bertie_client_case "${p256[@]}" SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519
  bertie_client_case "${p256[@]}" SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_P256
  bertie_client_case "${rsa[@]}" SHA256_Chacha20Poly1305_RsaPssRsaSha256_X25519
  bertie_client_case "${rsa[@]}" SHA256_Chacha20Poly1305_RsaPssRsaSha256_P256
  if has_mldsa; then
    bertie_client_case mldsa65 X25519MLKEM768 TLS_CHACHA20_POLY1305_SHA256 mldsa65 \
      SHA256_Chacha20Poly1305_MlDsa65_X25519MLKEM768
  else
    echo "OpenSSL server with the mldsa65 certificate"
    fail "Bertie client, SHA256_Chacha20Poly1305_MlDsa65_X25519MLKEM768: requires OpenSSL 3.5 or later"
  fi
}

# === Bertie server <-> OpenSSL client ===

# bertie_server_case <asset prefix> <ciphersuite> <scheme> <s_client options>...
#
# Passes when s_client completes the handshake, receives the server's
# greeting, and reports the expected peer signature type.
bertie_server_case() {
  local prefix=$1 suite=$2 scheme=$3
  shift 3
  local name="Bertie server, $suite, s_client $*"
  local client_log=$logs/s_client.log
  echo "Bertie server with the $prefix certificate"
  "$bin/tls13server" localhost --port "$port" --ciphersuite "$suite" \
    --key "$assets/${prefix}_key.der" --cert "$assets/${prefix}_cert.der" \
    >"$logs/server.log" 2>&1 &
  server_pid=$!
  # Probing the port would start a handshake, so wait for the server to say it listens.
  if ! wait_for_line '^Listening on ' "$logs/server.log"; then
    stop_server
    fail "Bertie server, $suite: the server did not start" "$logs/server.log"
    return
  fi
  # The server binds the first address "localhost" resolves to, ::1 or 127.0.0.1
  # (its "Listening on" line says which).
  # s_client's own lookup may skip ::1, so try both: a refused connection never
  # reaches the server.
  local address status
  for address in "[::1]" 127.0.0.1; do
    "$openssl_cmd" s_client -connect "$address:$port" -servername localhost -ign_eof "$@" \
      </dev/null >"$client_log" 2>&1
    status=$?
    grep -q '^connect:errno=' "$client_log" || break
  done
  stop_server
  if ((status != 0)) || ! grep -q "Hello, this is the Bertie TLS 1.3 server." "$client_log"; then
    fail "$name: the handshake or greeting failed (s_client exit $status)" "$client_log"
    return
  fi
  local report
  report=$(grep -m 1 "^Peer signature type: $scheme\$" "$client_log")
  if [[ -z $report ]]; then
    fail "$name: s_client did not report signature type $scheme" "$client_log"
    return
  fi
  pass "$name (s_client: $report)"
}

bertie_server_tests() {
  bertie_server_case p256 SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_X25519 \
    ecdsa_secp256r1_sha256 -groups X25519
  bertie_server_case p256 SHA256_Chacha20Poly1305_EcdsaSecp256r1Sha256_P256 \
    ecdsa_secp256r1_sha256 -groups P-256
  bertie_server_case rsa SHA256_Chacha20Poly1305_RsaPssRsaSha256_X25519 \
    rsa_pss_rsae_sha256 -groups X25519
  bertie_server_case rsa SHA256_Chacha20Poly1305_RsaPssRsaSha256_P256 \
    rsa_pss_rsae_sha256 -groups P-256
  if has_mldsa; then
    bertie_server_case mldsa65 SHA256_Chacha20Poly1305_MlDsa65_X25519MLKEM768 mldsa65 \
      -sigalgs mldsa65 -groups X25519MLKEM768 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
  else
    echo "Bertie server with the mldsa65 certificate"
    fail "Bertie server, SHA256_Chacha20Poly1305_MlDsa65_X25519MLKEM768: requires OpenSSL 3.5 or later"
  fi
}

echo "Building the Bertie example client and server"
if ! (cd "$repo" && cargo build --locked -q -p simple_https_client -p simple_https_server \
  --features simple_https_client/mldsa65,simple_https_server/mldsa65); then
  echo "FAIL: the build failed"
  exit 1
fi

bertie_client_tests
bertie_server_tests

if ((failures > 0)); then
  echo "$failures case(s) failed"
  exit 1
fi
echo "All cases passed"
