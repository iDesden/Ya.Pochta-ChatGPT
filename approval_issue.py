"""Offline owner approval for the experimental MCP write flow.

Run only in a private local terminal under the key owner's account. The signing
key must not be readable by the MCP process. Never paste approval files in chat.
"""
import argparse
import base64
import json
import os
import secrets
import stat
import sys
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_guard import REQUIRED_SCOPE, action_digest, canonical


def load_action(path, service_uid):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != service_uid or info.st_mode & 0o077 or
                info.st_nlink != 1 or info.st_size > 8_000_000):
            raise ValueError('Unsafe action file')
        raw = stream.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError('Action is too large')
    return json.loads(raw)


def load_private_key(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError('Private key must be owner-only and owned by the current user')
        contents = stream.read(4097)
    if len(contents) > 4096:
        raise ValueError('Invalid private key')
    key = serialization.load_pem_private_key(contents, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Expected an Ed25519 private key')
    return key


def issue(action, owner, key, *, now=None, nonce=None):
    if type(action) is not dict or action.get('type') not in REQUIRED_SCOPE:
        raise ValueError('Unsupported action')
    if not isinstance(owner, str) or not owner or len(owner) > 256 or not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Invalid owner or signing key')
    timestamp = int(time.time()) if now is None else now
    if type(timestamp) is not int:
        raise ValueError('Invalid time')
    statement = {'version': 1, 'action_hash': action_digest(action), 'owner': owner,
                 'scope': REQUIRED_SCOPE[action['type']], 'issued_at': timestamp,
                 'expires_at': timestamp + 300, 'nonce': nonce or secrets.token_urlsafe(32)}
    signature = base64.urlsafe_b64encode(key.sign(canonical(statement))).decode('ascii')
    return {'statement': statement, 'signature': signature}


def main():
    parser = argparse.ArgumentParser(description='Review and sign an experimental one-time action approval')
    parser.add_argument('--action', required=True, help='JSON file containing the exact action')
    parser.add_argument('--key', required=True, help='Owner-only Ed25519 PEM private key')
    parser.add_argument('--owner', required=True, help='OAuth owner subject')
    parser.add_argument('--output', required=True, help='New private output file')
    parser.add_argument('--service-gid', type=int, help='Optional group allowed to read the completed approval')
    parser.add_argument('--service-uid', type=int, required=True, help='Expected owner UID of the pending action')
    args = parser.parse_args()
    if os.name != 'posix' or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit('Use a private interactive POSIX terminal.')
    try:
        action = load_action(args.action, args.service_uid)
        key = load_private_key(args.key)
        digest = action_digest(action)
        if type(action) is not dict or action.get('type') not in REQUIRED_SCOPE:
            raise ValueError('Unsupported action')
        if args.service_gid is not None and (args.service_gid < 1 or os.geteuid() != 0):
            raise ValueError('Setting the service group requires a privileged owner')
    except (ValueError, OSError, TypeError):
        raise SystemExit('Cannot read the action or private key.') from None
    print('Review the complete action below. Escapes are shown literally.')
    print(json.dumps(action, ensure_ascii=True, indent=2))
    print('Action SHA-256:', digest)
    if input('Type APPROVE to authorize this exact action once: ') != 'APPROVE':
        raise SystemExit('Not approved.')
    approval = issue(action, args.owner, key)
    output = Path(args.output)
    temporary = output.with_name('.approval-' + secrets.token_hex(16))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            if args.service_gid is not None:
                os.fchown(stream.fileno(), -1, args.service_gid)
                os.fchmod(stream.fileno(), 0o640)
            json.dump(approval, stream, separators=(',', ':'))
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-linking publishes a complete file atomically and never overwrites.
        os.link(temporary, output, follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)
    print('Approval saved privately; do not share it in chat.')


if __name__ == '__main__':
    main()
