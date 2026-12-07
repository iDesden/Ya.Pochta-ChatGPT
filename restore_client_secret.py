"""Explicitly restore an encrypted client secret to a new plaintext file."""
import argparse
import os
import stat
from pathlib import Path
from yandex_token import load_encrypted_client_secret


def restore_copy(source, destination, key_file):
    if os.name != 'posix':
        raise ValueError('Restore requires POSIX file permissions')
    source, destination = Path(source), Path(destination)
    if not source.is_absolute() or not destination.is_absolute() or not Path(key_file).is_absolute():
        raise ValueError('Paths must be absolute')
    parent = source.parent
    info = parent.lstat()
    if (parent != destination.parent or parent.resolve() != parent or not stat.S_ISDIR(info.st_mode) or
            info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError('Use one private source directory owned by the service user')
    secret = load_encrypted_client_secret(source, key_file=key_file)
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as stream:
            stream.write(secret + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description='Explicitly restore an OAuth secret as plaintext')
    parser.add_argument('--source', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--key-file', required=True)
    parser.add_argument('--acknowledge-plaintext', action='store_true', required=True,
                        help='Confirm the restored file will contain an unencrypted secret')
    args = parser.parse_args()
    try:
        restore_copy(args.source, args.destination, args.key_file)
    except (ValueError, OSError, UnicodeError):
        raise SystemExit('Restore failed. Check paths, permissions and the encryption key.') from None
    print('Plaintext copy created privately. Remove it after the recovery need ends.')


if __name__ == '__main__':
    main()
