#!/bin/sh
set -eu

mkdir -p .local
if [ ! -s .local/localhost.pem ] || [ ! -s .local/localhost-key.pem ]; then
    if ! command -v mkcert >/dev/null; then
        echo "Install mkcert and run mkcert -install to trust HTTPS on localhost." >&2
        exit 1
    fi
    mkcert -cert-file .local/localhost.pem -key-file .local/localhost-key.pem localhost
fi
npm ci --no-audit --no-fund
export TEST_ORIGIN=https://localhost:8443 PORT=8443 LISTEN_HOST=localhost
export TLS_CERT=.local/localhost.pem TLS_KEY=.local/localhost-key.pem
exec npm start
