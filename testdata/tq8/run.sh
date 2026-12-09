#!/bin/sh
# Runs inside the fixture image. Every key, CA and .p12 stays in /tmp/work.
set -eu
export HOME=/tmp/home TQSLDIR=/tmp/tqsl
mkdir -p "$HOME" /tmp/work
g++ -x c++ -I "$TQSL_INC" /fixtures/converter.c -L"$TQSL_LIB" -Wl,-rpath,"$TQSL_LIB" -ltqsllib -o /tmp/converter
cd /tmp/work

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 \
    -subj '/CN=Disposable Fixture CA/emailAddress=ca@example.org' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1

hex() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

# make_cert DIR N CALL DXCC NOTBEFORE NOTAFTER SERIAL writes DIR/certN.p12.
make_cert() {
    base=$1/cert$2
    {
        cat /fixtures/openssl.cnf
        printf '[user_cert]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n'
        printf '1.3.6.1.4.1.12348.1.2 = DER:%s\n' "$(hex "$5")"
        printf '1.3.6.1.4.1.12348.1.3 = DER:%s\n' "$(hex "$6")"
        printf '1.3.6.1.4.1.12348.1.4 = DER:%s\n' "$(hex "$4")"
    } > "$base.cnf"
    openssl req -new -newkey rsa:1024 -nodes -keyout "$base.key" -out "$base.csr" \
        -subj "/1.3.6.1.4.1.12348.1.1=$3/CN=Fixture Operator" -config "$base.cnf" >/dev/null 2>&1
    openssl x509 -req -in "$base.csr" -CA ca.pem -CAkey ca.key -set_serial "$7" \
        -days 3650 -out "$base.pem" -extfile "$base.cnf" -extensions user_cert >/dev/null 2>&1
    openssl pkcs12 -export -out "$base.p12" -inkey "$base.key" -in "$base.pem" \
        -certfile ca.pem -passout pass:
}

for case in /fixtures/cases/*.case; do
    name=$(basename "$case" .case)
    rm -rf "$TQSLDIR" "/tmp/work/$name"
    mkdir -p "$TQSLDIR" "/tmp/work/$name"
    n=0
    grep -E '^[[:space:]]*cert[[:space:]]' "$case" | while read -r _ call dxcc notbefore notafter serial; do
        n=$((n + 1))
        make_cert "/tmp/work/$name" "$n" "$call" "$dxcc" "$notbefore" "$notafter" "$serial"
    done
    (cd "/tmp/work/$name" && /tmp/converter "$case" /output "$name") || {
        printf 'case %s failed\n' "$name" >&2
        exit 1
    }
    printf 'case %s ok\n' "$name"
done
