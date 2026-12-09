#!/bin/sh
# Runs inside the fixture image. Every key, CA and .p12 stays in /tmp/work.
set -eu
export HOME=/tmp/home TQSLDIR=/tmp/tqsl
mkdir -p "$HOME" /tmp/work
g++ -x c++ -I "$TQSL_INC" /fixtures/generate.c -L"$TQSL_LIB" -Wl,-rpath,"$TQSL_LIB" -ltqsllib -o /tmp/generate-tq5
cd /tmp/work
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 \
    -subj '/CN=Disposable Fixture CA/emailAddress=ca@example.org' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl req -new -newkey rsa:1024 -nodes -keyout signer.key -out signer.csr \
    -subj '/1.3.6.1.4.1.12348.1.1=KF0TST/CN=Fixture Operator' -config /fixtures/openssl.cnf >/dev/null 2>&1
openssl x509 -req -in signer.csr -CA ca.pem -CAkey ca.key -set_serial 12345 -days 3650 \
    -out signer.pem -extfile /fixtures/openssl.cnf -extensions user_cert >/dev/null 2>&1
openssl pkcs12 -export -out signer.p12 -inkey signer.key -in signer.pem -certfile ca.pem -passout pass:
cp signer.pem /output/

for case in /fixtures/cases/*.case; do
    name=$(basename "$case" .case)
    rm -rf "$TQSLDIR"
    mkdir -p "$TQSLDIR"
    /tmp/generate-tq5 "$case" "/output/$name.tq5" || {
        printf 'case %s failed\n' "$name" >&2
        exit 1
    }
    printf 'case %s ok\n' "$name"
done
