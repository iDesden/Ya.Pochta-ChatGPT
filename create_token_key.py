"""Create a new key outside the source tree; never display its contents."""
import argparse
import os
import secrets
import stat
from pathlib import Path


def create_key(path):
    if os.name != 'posix':
        raise ValueError('POSIX permissions are required')
    target = Path(path)
    if not target.is_absolute() or target.parent.resolve() != target.parent:
        raise ValueError('Use an absolute path in a real directory')
    if target.resolve().is_relative_to(Path(__file__).resolve().parent):
        raise ValueError('Key must be outside the source tree')
    info = target.parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Key directory must be private and owned by this user')
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(secrets.token_bytes(32))
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description='Create a new private token encryption key')
    parser.add_argument('--path', required=True)
    args = parser.parse_args()
    try:
        create_key(args.path)
    except (ValueError, OSError):
        raise SystemExit('Cannot create a private key; verify the new path and permissions.') from None
    print('Key created; keep it private and back it up separately from the token database.')


if __name__ == '__main__':
    main()
