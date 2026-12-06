#!/bin/sh
# Isolated Compose integration test; uses synthetic data and a self-signed certificate.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
export MCP_TEST_IMAGE=${MCP_TEST_IMAGE:-yandex-mail-mcp:test}
dir=$(mktemp -d /tmp/yamcp-compose-test.XXXXXX)
suffix=${dir##*.}
project=yamcpcheck$(echo "$suffix" | tr '[:upper:]' '[:lower:]')
anchor=yamcp-anchor-$suffix
cleanup() {
  envfile="$root/deploy/server.env.example"
  [ ! -f "$dir/output/server.env" ] || envfile="$dir/output/server.env"
  docker compose -p "$project" --env-file "$envfile" -f "$root/deploy/identity.compose.example.yaml" -f "$root/deploy/compose.yaml" -f "$root/deploy/edge.compose.example.yaml" -f "$dir/override.yml" down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f "$anchor" >/dev/null 2>&1 || true
  case "$dir" in /tmp/yamcp-compose-test.*) rm -rf -- "$dir";; esac
}
trap cleanup EXIT INT TERM
chmod 755 "$dir"
mkdir -m 700 "$dir/private-parent" "$dir/data"
mkdir -m 750 "$dir/output"
mkdir -m 755 "$dir/certs"
chown root:10001 "$dir/output"
chown 10001:10001 "$dir/data"
docker run --rm --network none --user 0:0 --read-only -v "$dir/private-parent:/private-parent" --entrypoint python "$MCP_TEST_IMAGE" /app/setup_identity_secrets.py --destination /private-parent/private
export MCP_DOMAIN=localhost:19443 IDENTITY_DB_ENV="$dir/private-parent/private/database.env" IDENTITY_ENV="$dir/private-parent/private/identity.env"
export MAIL_MCP_DATA_DIR="$dir/data" MAIL_MCP_SECRETS_DIR="$dir/output"
export MCP_RESOURCE_URL=https://localhost:19443/mcp OAUTH_ISSUER=https://localhost:19443/auth/realms/mail OAUTH_INTROSPECTION_URL=https://localhost:19443/auth/realms/mail/protocol/openid-connect/token/introspect OAUTH_INTROSPECTION_CLIENT_ID=mail-resource OAUTH_ALLOWED_SUBJECT=placeholder
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/certs/key.pem" -out "$dir/certs/cert.pem" >/dev/null 2>&1
chmod 644 "$dir/certs/key.pem" "$dir/certs/cert.pem"
awk '/^\{\$MCP_DOMAIN\} \{/ { print "https://localhost:19443 {"; print " tls /certs/cert.pem /certs/key.pem"; next } { print }' "$root/deploy/Caddyfile.example" > "$dir/certs/Caddyfile"
cat > "$dir/override.yml" <<EOF
services:
  identity-db:
    network_mode: container:$anchor
  identity:
    network_mode: container:$anchor
  edge:
    network_mode: container:$anchor
    volumes:
      - $dir/certs/Caddyfile:/etc/caddy/Caddyfile:ro
      - $dir/certs:/certs:ro
  mcp:
    image: $MCP_TEST_IMAGE
    network_mode: container:$anchor
    environment:
      SSL_CERT_FILE: /certs/cert.pem
    volumes:
      - $dir/certs:/certs:ro
EOF
compose() { docker compose -p "$project" -f "$root/deploy/identity.compose.example.yaml" -f "$root/deploy/compose.yaml" -f "$root/deploy/edge.compose.example.yaml" -f "$dir/override.yml" "$@"; }
docker run -d --name "$anchor" --network none --entrypoint python "$MCP_TEST_IMAGE" -c 'import time; time.sleep(3600)' >/dev/null
compose up -d identity-db identity
i=0
until docker run --rm --network "container:$anchor" --entrypoint python "$MCP_TEST_IMAGE" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18080/auth/realms/master',timeout=2)" >/dev/null 2>&1; do
 i=$((i+1)); [ "$i" -lt 100 ] || { echo 'Keycloak failed to start' >&2; exit 1; }; sleep 1
done
docker run --rm --network "container:$anchor" --user 0:0 --read-only -v "$IDENTITY_ENV:/run/identity.env:ro" -v "$dir/output:/output" --entrypoint python "$MCP_TEST_IMAGE" /app/setup_identity.py --public-url https://localhost:19443 --identity-env /run/identity.env --secret-file /output/introspection-secret --write-scopes
docker run --rm --network "container:$anchor" --user 0:0 --read-only -v "$IDENTITY_ENV:/run/identity.env:ro" -v "$dir/output:/output" --entrypoint python "$MCP_TEST_IMAGE" -c "from setup_owner import enroll_owner; enroll_owner(username='testowner',email='owner@example.test',password='synthetic-password',identity_env='/run/identity.env',output_env='/output/server.env',public_url='https://localhost:19443')"
printf '%s\n' '{"test":{"email":"test@example.test","auth_type":"oauth","oauth_token_file":"/var/lib/yandex-mail-mcp/token"}}' > "$dir/data/accounts.json"
printf '%s\n' synthetic-token > "$dir/data/token"
chown 10001:10001 "$dir/data/accounts.json" "$dir/data/token"
chmod 600 "$dir/data/accounts.json" "$dir/data/token"
unset MCP_RESOURCE_URL OAUTH_ISSUER OAUTH_INTROSPECTION_URL OAUTH_INTROSPECTION_CLIENT_ID OAUTH_ALLOWED_SUBJECT
export YANDEX_MCP_CONFIG=/var/lib/yandex-mail-mcp/accounts.json
docker compose -p "$project" --env-file "$dir/output/server.env" -f "$root/deploy/identity.compose.example.yaml" -f "$root/deploy/compose.yaml" -f "$root/deploy/edge.compose.example.yaml" -f "$dir/override.yml" up -d edge mcp
docker run --rm --network "container:$anchor" -v "$dir/certs:/certs:ro" --entrypoint python "$MCP_TEST_IMAGE" -c "import httpx,ssl,time; c=httpx.Client(verify=ssl.create_default_context(cafile='/certs/cert.pem'),trust_env=False); [(time.sleep(.2)) for _ in range(10)]; a=c.get('https://localhost:19443/mcp'); b=c.get('https://localhost:19443/.well-known/oauth-protected-resource/mcp'); admin=c.get('https://localhost:19443/auth/admin/'); assert a.status_code==401,a.status_code; assert b.status_code==200,b.status_code; assert b.json()['resource']=='https://localhost:19443/mcp'; assert admin.status_code==503,admin.status_code; print('Compose: HTTPS, metadata, unauthenticated rejection, admin route blocked OK')"
docker run --rm --network "container:$anchor" -v "$dir/certs:/certs:ro" -v "$root/tests/fresh_oauth_probe.py:/test/check-fresh-oauth.py:ro" --entrypoint python "$MCP_TEST_IMAGE" /test/check-fresh-oauth.py
echo 'COMPOSE_INSTALL_CHECK_OK'
