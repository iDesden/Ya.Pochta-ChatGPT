"""Create a private multi-account config from independently configured mailboxes.

Run as the service user on POSIX. Source configuration and credentials remain
in their own private account directories; no tokens are copied into the output.
"""
import argparse
import json
import os
import re
import stat
from pathlib import Path
from mail_backend import validate_accounts
from yandex_token import load_encryption_key

MAX_CONFIG_BYTES = 1_000_000
MAX_ACCOUNTS = 16


def _private_directory(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('Account directory must be an absolute real path')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Account directory must be private and owned by the service user')


def _private_file(path, *, read=False):
    if not path.is_absolute():
        raise ValueError('Account path must be absolute')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_mode & 0o077 or info.st_nlink != 1 or (read and info.st_size > MAX_CONFIG_BYTES)):
            raise ValueError('Unsafe account file')
        if not read:
            return None
        data = stream.read(MAX_CONFIG_BYTES + 1)
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError('Account configuration is too large')
    return data


def combine(entries, output):
    if os.name != 'posix':
        raise RuntimeError('Multi-account setup requires POSIX file permissions')
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ACCOUNTS:
        raise ValueError('Expected between 1 and 16 account configurations')
    output = Path(output)
    _private_directory(output.parent)
    result = {}
    seen_sources = set()
    for alias, source in entries:
        if not isinstance(alias, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', alias) or alias in result:
            raise ValueError('Invalid or duplicate account alias')
        source = Path(source)
        _private_directory(source.parent)
        if source in seen_sources:
            raise ValueError('A source account cannot be added twice')
        seen_sources.add(source)
        config = validate_accounts(json.loads(_private_file(source, read=True)))
        if len(config) != 1:
            raise ValueError('Each source must contain exactly one account')
        account = next(iter(config.values()))
        method = account.get('auth_type', 'password')
        secret_fields = {'password':('password_file',), 'oauth':('oauth_token_file',),
                         'oauth_refresh':('token_store_file','client_secret_file')}[method]
        for field in secret_fields:
            secret_path = Path(account[field])
            if not secret_path.is_absolute() or secret_path.parent != source.parent:
                raise ValueError('Credential files must be in the account directory')
            _private_file(secret_path)
        if 'token_encryption_key_file' in account:
            load_encryption_key(account['token_encryption_key_file'])
        result[alias] = account
    validate_accounts(result)
    raw = (json.dumps(result, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(output, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return len(result)


def main():
    parser = argparse.ArgumentParser(description='Combine private one-account configurations without copying secrets')
    parser.add_argument('--account', action='append', required=True, metavar='ALIAS=/ABSOLUTE/PATH/accounts.json')
    parser.add_argument('--output', required=True, help='New configuration file in a private directory')
    args = parser.parse_args()
    try:
        entries = []
        for item in args.account:
            if '=' not in item:
                raise ValueError('Expected alias=path')
            entries.append(tuple(item.split('=', 1)))
        count = combine(entries, args.output)
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError):
        raise SystemExit('Cannot combine accounts. Check private directories, paths and unique aliases.') from None
    print('Private configuration created for ' + str(count) + ' account(s). Restart the service to load it.')


if __name__ == '__main__':
    main()
