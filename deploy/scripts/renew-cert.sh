#!/usr/bin/env bash
# Renew the Let's Encrypt cert via webroot challenge (the cover is still up and
# serves /.well-known/acme-challenge from the shared volume), then make sure the
# relay serves the cert that is in the volume.
#
# Wire into the crontab of a user who may run docker (root is not needed):
#   0 3 * * 1 cd /opt/veil-front && COMPOSE_FILE=docker-compose.prod.yml ./scripts/renew-cert.sh >> /opt/veil-front/renew.log 2>&1
#
# "Does the relay need a restart" is answered by comparing the cert it serves
# with the cert in the volume, not by the file's mtime: /var/lib/docker is closed
# to a non-root user, so the mtime read as 0 before and after, and a front went on
# serving the old cert for two weeks after a successful renewal. The comparison
# also catches a restart that an earlier run missed.

set -euo pipefail
cd "$(dirname "$0")/.."

set -a; source .env; set +a
: "${DOMAIN:?DOMAIN must be set in .env}"

# Resolve the fixed external volume name (no longer the project/dir basename).
. scripts/lib.sh

# This machine's relay, not whatever $DOMAIN resolves to.
RELAY_ADDR="${RELAY_ADDR:-127.0.0.1:443}"

served_cert() {
  echo | openssl s_client -connect "$RELAY_ADDR" -servername "$DOMAIN" 2>/dev/null \
    | openssl x509 2>/dev/null
}

# Read through the certbot container: the volume's path on the host needs root.
stored_cert() {
  docker compose run --rm --no-TTY --entrypoint cat certbot \
    "/etc/letsencrypt/live/${DOMAIN}/cert.pem" </dev/null 2>/dev/null
}

fingerprint() { openssl x509 -noout -fingerprint -sha256 <<<"$1"; }
expiry()      { openssl x509 -noout -enddate <<<"$1" | cut -d= -f2; }
spki() {
  openssl x509 -pubkey -noout <<<"$1" | openssl pkey -pubin -outform DER \
    | openssl dgst -sha256 -r | awk '{print $1}'
}

echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ▸ renew attempt for $DOMAIN"

# --reuse-key freezes the TLS keypair so the SPKI pin (and every issued config
# link) survives renewal. bootstrap.sh persists this into the renewal config;
# passing it here guarantees it even on certs issued before the flag existed.
# A failure here is reported at the end: a cert renewed earlier may still be
# waiting for its restart.
RENEW_OK=1
docker compose run --rm --no-TTY certbot renew --webroot -w /var/www/certbot --reuse-key --quiet \
  </dev/null || RENEW_OK=0

STORED=$(stored_cert || true)
if [ -z "$STORED" ]; then
  echo "  ✗ cannot read the cert for $DOMAIN from the volume $LETSENCRYPT_VOLUME"
  exit 1
fi
SERVED=$(served_cert || true)   # empty when the relay is down

if [ -n "$SERVED" ] && [ "$(fingerprint "$SERVED")" = "$(fingerprint "$STORED")" ]; then
  echo "  relay serves the current cert, valid until $(expiry "$SERVED")"
else
  # Clients pin the key. While the relay keeps running it still serves the old
  # one, so a rotated key is stopped here, before the restart that would cut
  # every client off.
  if [ -n "$SERVED" ] && [ "$(spki "$SERVED")" != "$(spki "$STORED")" ]; then
    echo "  ✗ the key changed despite --reuse-key: $(spki "$SERVED") → $(spki "$STORED")"
    echo "    relay NOT restarted. Put the old key back, or restart it by hand and"
    echo "    re-issue every link with ./scripts/provision-link.sh"
    exit 1
  fi

  # certbot may leave a freshly issued privkey 0600 root:root; the relay is
  # uid 65532 and has to read it after the restart.
  docker compose run --rm --no-TTY --entrypoint sh certbot -c '
    chmod 0755 /etc/letsencrypt/live /etc/letsencrypt/archive 2>/dev/null || true
    chmod 0755 /etc/letsencrypt/live/* /etc/letsencrypt/archive/* 2>/dev/null || true
    chmod 0644 /etc/letsencrypt/archive/*/privkey*.pem 2>/dev/null || true
  ' </dev/null

  echo "  the volume holds another cert than the relay serves, restarting relay"
  docker compose restart relay

  SERVED=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    SERVED=$(served_cert || true)
    [ -n "$SERVED" ] && break
  done
  if [ -z "$SERVED" ] || [ "$(fingerprint "$SERVED")" != "$(fingerprint "$STORED")" ]; then
    echo "  ✗ the relay does not serve the new cert after the restart"
    exit 1
  fi
  echo "  ✓ relay serves the new cert, valid until $(expiry "$SERVED"), spki $(spki "$SERVED")"
fi

if [ "$RENEW_OK" = 0 ]; then
  echo "  ✗ certbot renew failed"
  exit 1
fi
