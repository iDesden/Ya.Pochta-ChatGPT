"""Interactive administrator-only Yandex setup. Run in a private Linux terminal, not in chat."""
import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path
from yandex_token import (new_authorization, exchange_code, initialize_store, load_encryption_key,
                          create_encrypted_client_secret)

REDIRECT_URI = 'https://oauth.yandex.ru/verification_code'


def _write_private(path: Path, text: str):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def configure_mailbox(*, destination, username, client_id, client_secret, code_reader,
                      access='read', display=print, exchange=exchange_code, token_encryption_key_file=None):
    """Set up one owner-initiated mailbox. Credentials are never printed."""
    if os.name != 'posix':
        raise RuntimeError('Setup currently requires Linux with a private terminal')
    dest = Path(destination).expanduser().absolute()
    if dest.exists() or dest.is_symlink():
        raise ValueError('Target directory already exists; choose a new one')
    if dest.resolve().is_relative_to(Path(__file__).resolve().parent):
        raise ValueError('Credential directory must be outside the project directory')
    if not re.fullmatch(r'[!-~]+', username) or not re.fullmatch(r'[A-Za-z0-9_-]+', client_id):
        raise ValueError('Invalid account address or OAuth app identifier')
    if not client_secret or any(ord(c) < 33 or ord(c) > 126 for c in client_secret):
        raise ValueError('Invalid OAuth application secret')
    scopes = {'read': 'mail:imap_ro', 'full': 'mail:imap_full mail:smtp'}
    if access not in scopes:
        raise ValueError('Invalid mailbox access mode')
    if token_encryption_key_file is not None:
        if not Path(token_encryption_key_file).is_absolute():
            raise ValueError('Token encryption key path must be absolute')
        load_encryption_key(token_encryption_key_file)
    url, _state, verifier = new_authorization(client_id, REDIRECT_URI, scope=scopes[access])
    display('Откройте ссылку ниже в браузере, войдите в Яндекс ID и разрешите доступ к почте:')
    display(url)
    display('Код с сайта введите только в этом терминале; в чат его отправлять не нужно.')
    code = code_reader('Код подтверждения: ').strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,2048}', code):
        raise ValueError('Invalid confirmation code')
    token = exchange(client_id, client_secret, code, verifier)
    dest.mkdir(mode=0o700)
    secret_path = dest / ('client-secret.enc' if token_encryption_key_file is not None else 'client-secret')
    store_path = dest / 'tokens.sqlite'
    if token_encryption_key_file is None:
        _write_private(secret_path, client_secret + '\n')
    else:
        create_encrypted_client_secret(secret_path, client_secret, key_file=token_encryption_key_file)
    initialize_store(store_path, token, key_file=token_encryption_key_file)
    config = {'personal': {'email': username, 'auth_type': 'oauth_refresh',
                           'token_store_file': str(store_path), 'client_id': client_id,
                           'client_secret_file': str(secret_path)}}
    if token_encryption_key_file is not None:
        config['personal']['token_encryption_key_file'] = str(token_encryption_key_file)
        config['personal']['client_secret_encrypted'] = True
    _write_private(dest / 'accounts.json', json.dumps(config, ensure_ascii=False, indent=2) + '\n')
    display('Учётные данные сохранены в отдельной закрытой папке. Не загружайте её на GitHub.')
    return dest / 'accounts.json'


def main():
    parser=argparse.ArgumentParser(description='Локальное подключение одного почтового ящика Яндекса')
    parser.add_argument('--destination', required=True, help='Новая закрытая папка для учётных данных')
    parser.add_argument('--access', choices=('read', 'full'), default='read', help='Права к Яндекс Почте: только чтение или полный IMAP и отправка SMTP')
    parser.add_argument('--token-encryption-key-file', help='Абсолютный путь к отдельному файлу ключа шифрования токенов')
    args=parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit('Запустите команду в собственном интерактивном терминале, не в чате и не через общий журнал.')
    print('Пароль почты и токены не вводятся в чат. Код подтверждения вводится скрытно в терминале.')
    if args.access == 'full':
        print('Будет запрошено право на чтение и удаление писем через IMAP и отправку через SMTP. Изменение писем и отправка включаются отдельно и остаются экспериментальными.')
    try:
        username=input('Адрес Яндекс Почты: ').strip()
        client_id=input('Client ID приложения Яндекс OAuth: ').strip()
        client_secret=getpass.getpass('Секрет приложения Яндекс OAuth: ').strip()
        configure_mailbox(destination=args.destination, username=username, client_id=client_id,
                          client_secret=client_secret, code_reader=getpass.getpass, access=args.access,
                          token_encryption_key_file=args.token_encryption_key_file)
    except (ValueError, RuntimeError, OSError) as exc:
        # Avoid displaying values or provider responses: these can contain sensitive data.
        raise SystemExit('Подключение не завершено. Проверьте настройки, права доступа и возможность создать новую папку.') from None

if __name__ == '__main__':
    main()
