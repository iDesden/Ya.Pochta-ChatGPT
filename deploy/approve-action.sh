#!/bin/sh
# Review and approve one action in the owner's private interactive terminal.
set -eu
if [ "$(id -u)" != 0 ] || [ ! -t 0 ] || [ ! -t 1 ] || [ "$#" -ne 1 ]; then
  printf '%s\n' 'Run as root in a private terminal with exactly one request ID.' >&2
  exit 1
fi
request_id=$1
case "$request_id" in
  *[!0-9a-f]*|'') printf '%s\n' 'Invalid request ID.' >&2; exit 1 ;;
esac
if [ "${#request_id}" -ne 64 ]; then
  printf '%s\n' 'Invalid request ID.' >&2
  exit 1
fi
exec docker run --rm -it --network none --user 0:0 --read-only --cap-drop ALL \
  --cap-add DAC_OVERRIDE --cap-add CHOWN --security-opt no-new-privileges:true --pids-limit 32 --memory 128m \
  -v /var/lib/yandex-mail-mcp-approvals/approval:/run/approval \
  -v /etc/yandex-mail-mcp/server.env:/run/owner-server.env:ro \
  -v /opt/yandex-mail-mcp/owner-tools:/owner:ro \
  -e PYTHONPATH=/app:/owner --entrypoint python yandex-mail-mcp:local \
  /owner/approve_mail_action.py --root /run/approval --server-env /run/owner-server.env --request-id "$request_id"
