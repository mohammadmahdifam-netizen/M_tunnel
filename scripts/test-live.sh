#!/usr/bin/env bash
set -euo pipefail
bin="$1"
work=$(mktemp -d)
cd "$work"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout key.pem -out cert.pem \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' 2>/dev/null
"$bin" init-monitor keys de se
"$bin" serve 127.0.0.1:18443 cert.pem key.pem keys &
hub=$!
trap 'kill "$hub" ${agent:-} ${second:-} 2>/dev/null || true' EXIT
sleep 1
export SSL_CERT_FILE="$work/cert.pem"
url=https://localhost:18443
test "$(curl -sS --cacert cert.pem -o /dev/null -w '%{http_code}' "$url/")" = 401
"$bin" agent "$url" lo keys/de.token &
agent=$!
"$bin" agent "$url" lo keys/se.token &
second=$!
sleep 7
printf 'machine localhost login viewer password %s\n' "$(cat keys/viewer.token)" > auth
chmod 600 auth
curl --cacert cert.pem --netrc-file auth -fsS "$url/" > panel.html
grep -q '2 / 2' panel.html
grep -q 'class="online"' panel.html
grep -q '</html>' panel.html
echo "Live monitor: two active Linux agents, HTTPS and login passed"
