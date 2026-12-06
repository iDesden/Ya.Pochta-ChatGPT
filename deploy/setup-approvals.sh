#!/bin/sh
# Experimental one-time owner storage setup. Does not enable mail actions.
set -eu
if [ "$(id -u)" != 0 ]; then
  printf '%s\n' 'Run this setup as root.' >&2
  exit 1
fi
base=/var/lib/yandex-mail-mcp-approvals
tools=/opt/yandex-mail-mcp/owner-tools
if [ -e "$base" ] || [ -L "$base" ]; then
  printf '%s\n' 'Approval storage already exists; nothing was overwritten.' >&2
  exit 1
fi
mkdir -m 0755 "$base"
exec docker run --rm --network none --user 0:0 --read-only --cap-drop ALL \
  --cap-add CHOWN --cap-add FOWNER --security-opt no-new-privileges:true --pids-limit 32 --memory 128m \
  -v "$base:/approval-parent" -v "$tools:/owner:ro" \
  -e PYTHONPATH=/app:/owner --entrypoint python yandex-mail-mcp:local \
  /owner/setup_approval.py --destination /approval-parent/approval --service-uid 10001 --service-gid 10001
