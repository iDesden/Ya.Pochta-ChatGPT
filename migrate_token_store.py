"""Copy a stopped plaintext token store to a new encrypted store without overwriting it."""
import argparse
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from yandex_token import initialize_store, load_encryption_key


def migrate(source, destination, key_file):
    if os.name != 'posix':
        raise ValueError('POSIX permissions required')
    source, destination = Path(source), Path(destination)
    if not source.is_absolute() or not destination.is_absolute() or source == destination:
        raise ValueError('Use distinct absolute paths')
    for parent in (source.parent, destination.parent):
        info = parent.stat()
        if (parent.resolve() != parent or not stat.S_ISDIR(info.st_mode) or
                info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError('Token directories must be private and owned by this user')
    info = source.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_mode & 0o077 or info.st_nlink != 1):
        raise ValueError('Unsafe source token store')
    if destination.exists() or destination.is_symlink():
        raise ValueError('Destination already exists')
    load_encryption_key(key_file)
    uri = source.as_uri() + '?mode=rw'
    with closing(sqlite3.connect(uri, uri=True, timeout=1, isolation_level=None)) as db:
        db.execute('BEGIN EXCLUSIVE')
        if db.execute('PRAGMA user_version').fetchone()[0] != 0:
            raise ValueError('Source is not a plaintext token store')
        row = db.execute('SELECT access, refresh, expires FROM token WHERE id=1').fetchone()
        if row is None:
            raise ValueError('Token store is empty')
        initialize_store(destination, {'access_token':row[0], 'refresh_token':row[1], 'expires_at':row[2]},
                         key_file=key_file)
        db.commit()


def main():
    parser = argparse.ArgumentParser(description='Copy a stopped token store into a new encrypted database')
    parser.add_argument('--source', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--key-file', required=True)
    args = parser.parse_args()
    try:
        migrate(args.source, args.destination, args.key_file)
    except (ValueError, OSError, sqlite3.Error):
        raise SystemExit('Migration failed; original data was not replaced. Check paths, permissions and stopped services.') from None
    print('Encrypted copy created. The old database remains unchanged; do not restart with both stores active.')


if __name__ == '__main__':
    main()
