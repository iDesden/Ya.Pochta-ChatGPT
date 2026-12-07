#!/bin/sh
# All services share an isolated network-none namespace. No actual mail is used.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
image=${MCP_TEST_IMAGE:-yandex-mail-mcp:test}
docker build --pull -t yandex-mail-mcp-postgres:17.12-sec -f "$root/deploy/Dockerfile.postgres" "$root" >/dev/null
docker build --pull -t yandex-mail-mcp-caddy:2.11.9-sec -f "$root/deploy/Dockerfile.caddy" "$root" >/dev/null
dir=$(mktemp -d /tmp/ya-mail-install.XXXXXX)
suffix=${dir##*.}
db=ya-install-db-$suffix
kc=ya-install-kc-$suffix
edge=ya-install-edge-$suffix
mcp=ya-install-mcp-$suffix
volume=ya-install-data-$suffix
cleanup() {
  docker rm -f "$mcp" "$edge" "$kc" "$db" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  case "$dir" in /tmp/ya-mail-install.*) rm -rf -- "$dir" ;; esac
}
trap cleanup EXIT INT TERM
chmod 755 "$dir"
mkdir -m 700 "$dir/private-parent"
mkdir -m 750 "$dir/output"
chown root:10001 "$dir/output"
docker run --rm --network none --user 0:0 --read-only \
  -v "$dir/private-parent:/private-parent" --entrypoint python "$image" \
  /app/setup_identity_secrets.py --destination /private-parent/private
docker volume create "$volume" >/dev/null
docker run -d --name "$db" --network none --env-file "$dir/private-parent/private/database.env" \
  -e POSTGRES_DB=keycloak -e POSTGRES_USER=keycloak -v "$volume:/var/lib/postgresql/data" \
  yandex-mail-mcp-postgres:17.12-sec postgres -c listen_addresses=127.0.0.1 -c port=15432 -c max_connections=30 >/dev/null
i=0
until docker exec "$db" pg_isready -h 127.0.0.1 -p 15432 -U keycloak >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -lt 50 ] || { echo 'PostgreSQL failed to start' >&2; exit 1; }; sleep 1
done
docker run -d --name "$kc" --network "container:$db" \
  --env-file "$dir/private-parent/private/identity.env" -e KC_CACHE=local -e KC_DB=postgres \
  -e KC_DB_URL=jdbc:postgresql://127.0.0.1:15432/keycloak -e KC_DB_USERNAME=keycloak \
  -e KC_HOSTNAME=https://localhost:19443/auth -e KC_HTTP_ENABLED=true -e KC_HTTP_HOST=127.0.0.1 \
  -e KC_HTTP_PORT=18080 -e KC_HTTP_RELATIVE_PATH=/auth -e KC_PROXY_HEADERS=xforwarded \
  -e KC_PROXY_TRUSTED_ADDRESSES=127.0.0.1/32 quay.io/keycloak/keycloak:26.8.2-3@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3 start >/dev/null
i=0
until docker run --rm --network "container:$db" --entrypoint python "$image" \
    -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18080/auth/realms/master',timeout=2)" >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -lt 75 ] || { echo 'Keycloak failed to start' >&2; exit 1; }; sleep 1
done
docker run --rm --network "container:$db" --user 0:0 --read-only \
  -v "$dir/private-parent/private/identity.env:/run/identity.env:ro" -v "$dir/output:/output" \
  --entrypoint python "$image" /app/setup_identity.py \
  --public-url https://localhost:19443 --identity-env /run/identity.env \
  --secret-file /output/introspection-secret --write-scopes
docker run --rm --network "container:$db" --user 0:0 --read-only \
  -v "$dir/private-parent/private/identity.env:/run/identity.env:ro" -v "$dir/output:/output" \
  --entrypoint python "$image" -c \
  "from setup_owner import enroll_owner; enroll_owner(username='testowner',email='owner@example.test',password='synthetic-password',identity_env='/run/identity.env',output_env='/output/server.env',public_url='https://localhost:19443')"
mkdir -m 755 "$dir/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$dir/certs/key.pem" -out "$dir/certs/cert.pem" >/dev/null 2>&1
chmod 644 "$dir/certs/key.pem" "$dir/certs/cert.pem"
# Exercise the provided routing rules with only the hostname, test certificate
# and isolated MCP port changed. The admin endpoint must remain blocked.
awk '/^\{\$MCP_DOMAIN\} \{/ { print "https://localhost:19443 {"; print " tls /certs/cert.pem /certs/key.pem"; next }
     { gsub(/127[.]0[.]0[.]1:8765/, "127.0.0.1:18765"); print }' \
  "$root/deploy/Caddyfile.example" > "$dir/certs/Caddyfile"
docker run -d --name "$edge" --network "container:$db" -v "$dir/certs:/certs:ro" \
  yandex-mail-mcp-caddy:2.11.9-sec caddy run --config /certs/Caddyfile >/dev/null
mkdir -m 700 "$dir/data"
chown 10001:10001 "$dir/data"
printf '%s\n' '{"test":{"email":"test@example.test","auth_type":"oauth","oauth_token_file":"/data/token"}}' > "$dir/data/accounts.json"
printf '%s\n' 'synthetic-token' > "$dir/data/token"
chown 10001:10001 "$dir/data/accounts.json" "$dir/data/token"
chmod 600 "$dir/data/accounts.json" "$dir/data/token"
docker run -d --name "$mcp" --network "container:$db" --user 10001:10001 --read-only \
  --env-file "$dir/output/server.env" -e MCP_PORT=18765 -e SSL_CERT_FILE=/certs/cert.pem \
  -e OAUTH_INTROSPECTION_SECRET_FILE=/secrets/introspection-secret -e YANDEX_MCP_CONFIG=/data/accounts.json \
  -v "$dir/output:/secrets:ro" -v "$dir/data:/data:ro" -v "$dir/certs:/certs:ro" \
  "$image" >/dev/null
docker run --rm --network "container:$db" -v "$dir/certs:/certs:ro" \
  --entrypoint python "$image" -c "import httpx,ssl,time; c=httpx.Client(verify=ssl.create_default_context(cafile='/certs/cert.pem'),trust_env=False); [(time.sleep(.2)) for _ in range(10)]; a=c.get('https://localhost:19443/mcp'); b=c.get('https://localhost:19443/.well-known/oauth-protected-resource/mcp'); admin=c.get('https://localhost:19443/auth/admin/'); assert a.status_code==401,(a.status_code); assert b.status_code==200,(b.status_code); assert b.json()['resource']=='https://localhost:19443/mcp'; assert admin.status_code==503,(admin.status_code); print('Fresh isolated deployment: HTTPS, metadata, unauthenticated rejection, admin route blocked OK')"
docker run --rm --network "container:$db" -v "$dir/certs:/certs:ro" \
  -v "$root/tests/fresh_oauth_probe.py:/test/check-fresh-oauth.py:ro" \
  --entrypoint python "$image" /test/check-fresh-oauth.py
