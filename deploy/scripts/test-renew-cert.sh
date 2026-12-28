#!/usr/bin/env bash
# renew-cert.sh against a real TLS listener and a stand-in for docker.
# Needs only bash and openssl:  ./deploy/scripts/test-renew-cert.sh [script]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="${1:-$HERE/renew-cert.sh}"
export T; T=$(mktemp -d)
export PORT=$((20000 + RANDOM % 20000))
stop() { [ -f "$T/pid" ] && kill "$(cat "$T/pid")" 2>/dev/null; rm -f "$T/pid"; return 0; }
trap 'stop; rm -rf "$T"' EXIT

mkdir -p "$T/front/scripts" "$T/bin" "$T/vol"
cp "$SCRIPT" "$T/front/scripts/renew-cert.sh"; cp "$HERE/lib.sh" "$T/front/scripts/"
echo "DOMAIN=localhost" > "$T/front/.env"

key()  { openssl ecparam -name prime256v1 -genkey -noout -out "$T/$1.key"; }
cert() { openssl req -x509 -new -key "$T/$2.key" -subj /CN=localhost -days "$3" -out "$T/$1.pem" 2>/dev/null; }
key a; key b
cert old a 11; cert new a 90; cert foreign b 90

cat > "$T/bin/serve" <<'S'
#!/usr/bin/env bash
[ -f "$T/pid" ] && kill "$(cat "$T/pid")" 2>/dev/null && sleep 0.3
openssl s_server -accept "$PORT" -cert "$T/vol/cert.pem" -key "$T/vol/key.pem" -quiet >/dev/null 2>&1 </dev/null &
echo $! > "$T/pid"
S
cat > "$T/bin/docker" <<'S'
#!/usr/bin/env bash
case "$*" in
  *"certbot renew"*)      [ "$SCENARIO" = renew_fails ] && exit 1
                          [ -f "$T/next.pem" ] && mv "$T/next.pem" "$T/vol/cert.pem" && mv "$T/next.key" "$T/vol/key.pem"; exit 0 ;;
  *"--entrypoint cat"*)   cat "$T/vol/cert.pem" ;;
  *"compose restart"*)    echo restart >> "$T/restarts"; [ "$SCENARIO" = restart_ignored ] || serve ;;
esac
S
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH" RELAY_ADDR="127.0.0.1:$PORT"

put()  { cp "$T/$1.pem" "$T/vol/cert.pem"; cp "$T/$2.key" "$T/vol/key.pem"; }
next() { cp "$T/$1.pem" "$T/next.pem"; cp "$T/$2.key" "$T/next.key"; }
FAILED=0
# run <scenario> <expected exit> <expected restarts>
run() {
  export SCENARIO=$1; rm -f "$T/restarts"; local code=0 n=0
  bash "$T/front/scripts/renew-cert.sh" > "$T/out" 2>&1 || code=$?
  [ -f "$T/restarts" ] && n=$(wc -l < "$T/restarts" | tr -d ' ')
  if [ "$code" = "$2" ] && [ "$n" = "$3" ]; then echo "ok    $1"
  else echo "FAIL  $1: exit $code (want $2), restarts $n (want $3)"; sed 's/^/      /' "$T/out"; FAILED=1; fi
}
start() { rm -f "$T"/next.*; put old a; serve; sleep 0.5; }

start;                       run not_due          0 0
start; next new a;           run renewed          0 1
start; put new a;            run earlier_missed   0 1
start; put new a;            run renew_fails      1 1
start; next foreign b;       run key_rotated      1 0
start; next new a;           run restart_ignored  1 1
start; put new a; stop;      run relay_down       0 1
exit $FAILED
