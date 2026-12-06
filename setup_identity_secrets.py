"""Create new root-only Keycloak and PostgreSQL environment files offline."""
import argparse
import os
import secrets
from pathlib import Path


def create(destination):
    if os.name != 'posix' or os.geteuid() != 0:
        raise PermissionError('A privileged POSIX terminal is required')
    root = Path(destination)
    if not root.is_absolute() or root.exists() or root.is_symlink() or root.parent.resolve() != root.parent:
        raise ValueError('Destination must be a new absolute directory')
    info = root.parent.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('Parent directory must not be writable by other users')
    root.mkdir(mode=0o700)
    database_password = secrets.token_urlsafe(32)
    admin_password = secrets.token_urlsafe(32)
    for name, contents in (
        ('database.env', 'POSTGRES_PASSWORD='+database_password+'\n'),
        ('identity.env', 'KC_DB_PASSWORD='+database_password+'\n'
                         'KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin\n'
                         'KC_BOOTSTRAP_ADMIN_PASSWORD='+admin_password+'\n')):
        fd = os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    return {'created':True}


def main():
    parser = argparse.ArgumentParser(description='Create identity secrets in a new private directory')
    parser.add_argument('--destination', required=True)
    args = parser.parse_args()
    try:
        create(args.destination)
        print('Identity secret files created; do not share or commit them.')
    except (ValueError, PermissionError, OSError):
        raise SystemExit('Cannot create secret files; inspect any partial directory before retrying.') from None


if __name__ == '__main__':
    main()
