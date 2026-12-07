#!/bin/sh
# Disposable OAuth + MCP + local fake SMTP integration test. Linux and Docker only.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
image=${MCP_TEST_IMAGE:-yandex-mail-mcp:test}
docker build --pull -t yandex-mail-mcp-caddy:2.11.9-sec -f "$root/deploy/Dockerfile.caddy" "$root" >/dev/null
dir=$(mktemp -d /tmp/ya-pochta-oauth.XXXXXX)
suffix=${dir##*.}
identity=ya-pochta-identity-$suffix
proxy=ya-pochta-proxy-$suffix
cleanup() {
  docker rm -f "$proxy" "$identity" >/dev/null 2>&1 || true
  rm -f "$dir/Caddyfile" "$dir/cert.pem" "$dir/key.pem" "$dir/hosts"
  rmdir "$dir" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
chmod 755 "$dir"
# Credentials and certificate below are ephemeral and used only inside a network-none namespace.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost,DNS:smtp.yandex.ru \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" >/dev/null 2>&1
chmod 644 "$dir/key.pem" "$dir/cert.pem"
printf '127.0.0.1 localhost smtp.yandex.ru\n::1 localhost\n' > "$dir/hosts"
cat > "$dir/Caddyfile" <<'EOF'
{
 admin off
}
https://localhost:19443 {
 tls /certs/cert.pem /certs/key.pem
 handle /mcp {
  reverse_proxy 127.0.0.1:18765
 }
 handle {
  reverse_proxy 127.0.0.1:19091
 }
}
EOF
docker run -d --name "$identity" --network none \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=test-admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=temporary-test-password \
  -e KC_HTTP_PORT=19091 -e KC_HOSTNAME=https://localhost:19443 -e KC_PROXY_HEADERS=xforwarded \
  quay.io/keycloak/keycloak:26.8.2-3@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3 start-dev >/dev/null
docker run -d --name "$proxy" --network "container:$identity" \
  -v "$dir:/certs:ro" yandex-mail-mcp-caddy:2.11.9-sec caddy run --config /certs/Caddyfile >/dev/null
i=0
while [ "$i" -lt 50 ]; do
  if docker run --rm --network "container:$identity" --entrypoint python "$image" \
      -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:19091/realms/master',timeout=2)" >/dev/null 2>&1; then
    break
  fi
  i=$((i+1))
  sleep 1
done
[ "$i" -lt 50 ] || { echo 'Disposable Keycloak did not become ready' >&2; exit 1; }
docker run --rm --network "container:$identity" --user 0:0 \
  -e MCP_TEST_IDENTITY_HTTPS=https://localhost:19443 -e MCP_TEST_IDENTITY_ISOLATED=1 \
  -e MCP_TEST_IDENTITY_CA=/testcert/cert.pem -e MCP_STAGE_ISOLATED=1 \
  -v "$dir:/testcert:ro" -v "$dir/hosts:/etc/hosts:ro" \
  -v "$root:/test:ro" -w /test --entrypoint python "$image" \
  -m unittest discover -s tests -p test_oauth_mcp_live.py -v
