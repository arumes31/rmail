#!/bin/sh
# Generate a local CA, server certificate and client certificate for the
# antispam sidecar TLS proxy. Run inside a container that provides OpenSSL 3:
#
#   docker run --rm -v "$PWD/lab/antispam/tls:/tls" alpine:3.20 \
#     sh -c 'apk add --no-cache openssl >/dev/null && sh /tls/generate-certs.sh /tls'
#
# Files are lab secrets and are gitignored. The server SAN covers the compose
# service name `antispam-tls` plus the sidecar names and loopback.
set -eu

directory=${1:-/tls}
if [ -e "$directory/ca.crt" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "certificates already exist in $directory (set FORCE=1 to replace)" >&2
    exit 1
fi

san=${TLS_SAN:-DNS:antispam-tls,DNS:laya,DNS:llama,DNS:localhost,IP:127.0.0.1}
umask 077
mkdir -p "$directory"
cd "$directory"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=Rmail Antispam Lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
openssl req -new -key server.key -subj "/CN=antispam-tls" -out server.csr
cat >server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$san
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 -extfile server.ext -out server.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
openssl req -new -key client.key -subj "/CN=rmail-antispam-client" \
    -out client.csr
cat >client.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:rmail-antispam-client
EOF
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 -extfile client.ext -out client.crt

rm -f server.csr server.ext client.csr client.ext ca.srl
chmod 600 ca.key server.key client.key
chmod 644 ca.crt server.crt client.crt
echo "generated CA, server and client certificates in $directory"
