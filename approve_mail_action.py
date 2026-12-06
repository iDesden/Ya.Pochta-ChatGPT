"""Experimental root-only terminal entry point for one owner approval.

This does not itself execute a mail action. The service and signer must be
separate operating-system identities and the private key must stay root-only.
"""
import argparse
import os
import re
import stat
import sys
from pathlib import Path
import approval_issue


def load_owner(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or
                info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError('Unsafe service environment file')
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Service environment file is too large')
    values = []
    for line in raw.decode('utf-8').splitlines():
        if line.startswith('OAUTH_ALLOWED_SUBJECT='):
            values.append(line.split('=', 1)[1])
    if len(values) != 1 or not re.fullmatch(r'[\x21-\x7e]{1,256}', values[0]):
        raise ValueError('Owner subject is missing or ambiguous')
    return values[0]


def validate_storage(root):
    if os.name != 'posix' or os.geteuid() != 0:
        raise PermissionError('A privileged POSIX owner terminal is required')
    base = Path(root)
    if not base.is_absolute() or base.resolve() != base:
        raise ValueError('Approval root must be a real absolute path')
    base_info = base.lstat()
    pending = (base / 'pending').lstat()
    approved = (base / 'approved').lstat()
    if (not stat.S_ISDIR(base_info.st_mode) or base_info.st_uid != 0 or base_info.st_mode & 0o027 or
            not stat.S_ISDIR(pending.st_mode) or pending.st_uid == 0 or pending.st_mode & 0o077 or
            not stat.S_ISDIR(approved.st_mode) or approved.st_uid != 0 or approved.st_mode & 0o027 or
            pending.st_gid != approved.st_gid or base_info.st_gid != approved.st_gid or approved.st_gid == 0):
        raise ValueError('Unsafe approval directory ownership or permissions')
    return base, pending, approved


def approval_arguments(root, env_path, request_id):
    if not isinstance(request_id, str) or not re.fullmatch(r'[0-9a-f]{64}', request_id):
        raise ValueError('Invalid request ID')
    base, pending, approved = validate_storage(root)
    owner = load_owner(env_path)
    return ['approval_issue.py', '--action', str(base / 'pending' / (request_id + '.json')),
            '--key', str(base / 'owner-private.pem'), '--owner', owner,
            '--output', str(base / 'approved' / (request_id + '.json')),
            '--service-uid', str(pending.st_uid), '--service-gid', str(approved.st_gid)]


def main():
    parser = argparse.ArgumentParser(description='Review a single pending mail action in the owner terminal')
    parser.add_argument('--root', required=True, help='Approval storage root')
    parser.add_argument('--server-env', required=True, help='Root-only MCP environment file')
    parser.add_argument('--request-id', required=True, help='Exact pending request identifier')
    args = parser.parse_args()
    try:
        delegated_args = approval_arguments(args.root, args.server_env, args.request_id)
    except (ValueError, PermissionError, OSError, UnicodeError):
        raise SystemExit('Cannot open this request safely; check installation and permissions.') from None
    original = sys.argv
    try:
        sys.argv = delegated_args
        approval_issue.main()
    finally:
        sys.argv = original


if __name__ == '__main__':
    main()
