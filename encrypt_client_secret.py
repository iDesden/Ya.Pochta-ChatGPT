"""Create an encrypted copy of a Yandex OAuth client secret; do not switch config."""
import argparse
import os
import secrets
import stat
from pathlib import Path

from yandex_token import create_encrypted_client_secret, load_encrypted_client_secret


def encrypt_copy(source, destination, key_file):
    if os.name != 'posix':
        raise ValueError('Encrypted copy requires POSIX file permissions')
    source, destination = Path(source), Path(destination)
    if not source.is_absolute() or not destination.is_absolute() or not Path(key_file).is_absolute():
        raise ValueError('Paths must be absolute')
    parent = source.parent
    info = parent.lstat()
    if (parent != destination.parent or parent.resolve() != parent or not stat.S_ISDIR(info.st_mode) or
            info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError('Use one private source directory owned by the service user')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(source, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_mode & 0o027 or info.st_nlink != 1 or info.st_size > 4098):
            raise ValueError('Unsafe source client secret')
        secret = stream.read(4099).decode('ascii').rstrip('\r\n')
    create_encrypted_client_secret(destination, secret, key_file=key_file)
    recovered = load_encrypted_client_secret(destination, key_file=key_file)
    if not secrets.compare_digest(secret, recovered):
        raise ValueError('Encrypted copy verification failed')


def main():
    parser = argparse.ArgumentParser(description='Create a new encrypted copy of an OAuth client secret')
    parser.add_argument('--source', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--key-file', required=True)
    args = parser.parse_args()
    try:
        encrypt_copy(args.source, args.destination, args.key_file)
    except (ValueError, OSError, UnicodeError):
        raise SystemExit('Encrypted copy failed. Check paths, permissions and any partial destination.') from None
    print('Encrypted copy verified. Configuration and source were not changed.')


if __name__ == '__main__':
    main()
