#!/bin/sh
# Run the real owner-storage installer against disposable paths and test data.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run as root on isolated Linux with Docker' >&2; exit 1; }
source_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
image=${MCP_TEST_IMAGE:-yandex-mail-mcp:local}
dir=$(mktemp -d /tmp/yamcp-approval-install.XXXXXXXX)
cleanup() { case "$dir" in /tmp/yamcp-approval-install.*) rm -rf -- "$dir";; esac; }
trap cleanup EXIT INT TERM
mkdir -m 0700 "$dir/owner"
install -m 0600 "$source_root/setup_approval.py" "$source_root/approve_mail_action.py" "$source_root/approval_issue.py" "$dir/owner/"
# Only fixed example paths and image are replaced; the installer itself runs
# with its real container capability restrictions and separate service UID.
sed -e "s|/var/lib/yandex-mail-mcp-approvals|$dir/data|g" \
    -e "s|/opt/yandex-mail-mcp/owner-tools|$dir/owner|g" \
    -e "s|yandex-mail-mcp:local|$image|g" \
    "$source_root/deploy/setup-approvals.sh" > "$dir/setup.sh"
sh "$dir/setup.sh"
test "$(stat -c '%u:%g:%a' "$dir/data/approval/replay/used.sqlite")" = '10001:10001:600'
test "$(stat -c '%u:%g:%a' "$dir/data/approval/owner-private.pem")" = '0:0:600'
docker run --rm --network none --user 10001:10001 --read-only \
  -v "$dir/data/approval/replay:/data:ro" --entrypoint python "$image" \
  -c "import sqlite3; c=sqlite3.connect('file:/data/used.sqlite?mode=ro',uri=True); t={r[0] for r in c.execute('SELECT name FROM sqlite_master WHERE type=\"table\"')}; assert {'used_approvals','approval_clock'} <= t; c.close()"
if sh "$dir/setup.sh" >/dev/null 2>&1; then echo 'Installer overwrote existing data' >&2; exit 1; fi
echo 'Isolated approval installer: permissions, replay schema and overwrite protection OK'
