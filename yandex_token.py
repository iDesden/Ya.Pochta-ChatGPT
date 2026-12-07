"""Yandex OAuth token exchange and refresh. Experimental; use one store per account."""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode
import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

AUTHORIZE_URL = 'https://oauth.yandex.ru/authorize'
TOKEN_URL = 'https://oauth.yandex.ru/token'
TOKEN_AAD = b'ya-pochta-token-store-v1'
SECRET_AAD = b'ya-pochta-oauth-client-secret-v1'
REFRESH_INTERVAL_SECONDS = 90 * 86400


def _client_secret_key(key):
    # Keep nonce domains separate from the token database even when one
    # separately stored master key protects both files.
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=SECRET_AAD).derive(key)


def load_encryption_key(path):
    """Read a separately provisioned 256-bit key, rejecting unsafe files."""
    if os.name != 'posix':
        raise ValueError('Encrypted token storage requires POSIX file permissions')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_mode & 0o027 or info.st_nlink != 1 or info.st_size != 32):
            raise ValueError('Unsafe token encryption key')
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError('Invalid token encryption key')
    return key


def _seal_token(token, key):
    nonce = secrets.token_bytes(12)
    raw = json.dumps(_validated_token(token), separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return nonce, AESGCM(key).encrypt(nonce, raw, TOKEN_AAD)


def _open_token(nonce, ciphertext, key):
    try:
        raw = AESGCM(key).decrypt(nonce, ciphertext, TOKEN_AAD)
        return _validated_token(json.loads(raw))
    except (InvalidTag, ValueError, TypeError, UnicodeError) as exc:
        raise ValueError('Cannot decrypt token store; check the encryption key') from exc


def create_encrypted_client_secret(path, secret, *, key_file):
    """Create a new encrypted client-secret file without overwriting existing data."""
    if (not isinstance(secret, str) or not secret or len(secret) > 4096 or
            any(ord(c) < 33 or ord(c) > 126 for c in secret)):
        raise ValueError('Invalid OAuth application secret')
    key = load_encryption_key(key_file)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_client_secret_key(key)).encrypt(nonce, secret.encode('ascii'), SECRET_AAD)
    payload = json.dumps({'version': 1, 'nonce': base64.b64encode(nonce).decode('ascii'),
                          'ciphertext': base64.b64encode(ciphertext).decode('ascii')},
                         separators=(',', ':')).encode('ascii')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def load_encrypted_client_secret(path, *, key_file):
    """Decrypt an authenticated secret file, failing closed on errors."""
    key = load_encryption_key(key_file)
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_mode & 0o027 or info.st_nlink != 1 or info.st_size > 8192):
            raise ValueError('Unsafe encrypted client secret')
        raw = stream.read(8193)
    try:
        value = json.loads(raw)
        if type(value) is not dict or set(value) != {'version', 'nonce', 'ciphertext'} or type(value['version']) is not int or value['version'] != 1:
            raise ValueError('Invalid encrypted client secret')
        nonce = base64.b64decode(value['nonce'], validate=True)
        ciphertext = base64.b64decode(value['ciphertext'], validate=True)
        if len(nonce) != 12 or not 17 <= len(ciphertext) <= 4112:
            raise ValueError('Invalid encrypted client secret')
        secret = AESGCM(_client_secret_key(key)).decrypt(nonce, ciphertext, SECRET_AAD).decode('ascii')
        if not secret or any(ord(c) < 33 or ord(c) > 126 for c in secret):
            raise ValueError('Invalid encrypted client secret')
        return secret
    except (ValueError, TypeError, UnicodeError, InvalidTag) as exc:
        raise ValueError('Cannot decrypt client secret; check the encryption key and file') from exc


def new_authorization(client_id: str, redirect_uri: str, scope: str = 'mail:imap_ro') -> tuple[str, str, str]:
    if not client_id or not redirect_uri:
        raise ValueError('Client ID and redirect URI are required')
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
    state = secrets.token_urlsafe(32)
    query = {'response_type':'code', 'client_id':client_id, 'redirect_uri':redirect_uri,
             'scope':scope, 'state':state, 'code_challenge':challenge, 'code_challenge_method':'S256'}
    return AUTHORIZE_URL + '?' + urlencode(query), state, verifier


def validate_callback(expected_state: str, returned_state: str, code: str) -> str:
    if not expected_state or not returned_state or not secrets.compare_digest(expected_state, returned_state) or not code:
        raise ValueError('OAuth callback state or code is invalid')
    return code


def parse_token_response(data, now=None):
    if not isinstance(data, dict):
        raise ValueError('Invalid token response')
    access, refresh, kind, duration = (data.get(k) for k in ('access_token','refresh_token','token_type','expires_in'))
    if not isinstance(access, str) or not access or not isinstance(refresh, str) or not refresh:
        raise ValueError('Invalid token response')
    if not isinstance(kind, str) or kind.lower() != 'bearer' or type(duration) is not int or duration < 1:
        raise ValueError('Invalid token response')
    return {'access_token':access, 'refresh_token':refresh, 'expires_at':int(time.time() if now is None else now)+duration}


def exchange_code(client_id, client_secret, code, verifier, *, transport=None):
    if not all((client_id, client_secret, code, verifier)):
        raise ValueError('Incomplete OAuth exchange parameters')
    try:
        with httpx.Client(timeout=10, follow_redirects=False, transport=transport) as client:
            r=client.post(TOKEN_URL, auth=(client_id, client_secret), data={'grant_type':'authorization_code', 'code':code, 'code_verifier':verifier}, headers={'Accept':'application/json'})
            if r.status_code != 200: raise ValueError('Yandex OAuth code exchange failed')
            return parse_token_response(r.json())
    except httpx.HTTPError as e:
        raise ValueError('Yandex OAuth code exchange failed') from e


def initialize_store(path, token, *, key_file=None):
    """Create a new private SQLite store; never overwrite existing credentials."""
    token = _validated_token(token)
    key = load_encryption_key(key_file) if key_file is not None else None
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(path)) as db:
            if key is None:
                db.execute('CREATE TABLE token (id INTEGER PRIMARY KEY CHECK(id=1), access TEXT NOT NULL, refresh TEXT NOT NULL, expires INTEGER NOT NULL)')
                db.execute('INSERT INTO token VALUES (1, ?, ?, ?)', (token['access_token'],token['refresh_token'],token['expires_at']))
            else:
                nonce, encrypted = _seal_token(token, key)
                db.execute('CREATE TABLE encrypted_token (id INTEGER PRIMARY KEY CHECK(id=1), nonce BLOB NOT NULL, ciphertext BLOB NOT NULL)')
                db.execute('INSERT INTO encrypted_token VALUES (1, ?, ?)', (nonce, encrypted))
                db.execute('PRAGMA user_version=1')
            db.commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _validated_token(token):
    if not isinstance(token, dict) or not isinstance(token.get('access_token'), str) or not token['access_token'] or not isinstance(token.get('refresh_token'), str) or not token['refresh_token'] or type(token.get('expires_at')) is not int:
        raise ValueError('Invalid stored token')
    return token


def get_access_token(path, client_id, client_secret_file, *, key_file=None, encrypted_client_secret=False, transport=None, now=None):
    """Serialize concurrent refreshes; never emit access/refresh tokens in errors."""
    path = Path(path)
    if not path.is_file(): raise ValueError('Token store is not configured')
    if type(encrypted_client_secret) is not bool or (encrypted_client_secret and key_file is None):
        raise ValueError('Invalid client secret encryption configuration')
    secret = (load_encrypted_client_secret(client_secret_file, key_file=key_file) if encrypted_client_secret
              else Path(client_secret_file).read_text(encoding='utf-8').rstrip('\r\n'))
    key = load_encryption_key(key_file) if key_file is not None else None
    if not client_id or not secret: raise ValueError('OAuth client credentials are not configured')
    now = int(time.time() if now is None else now)
    with closing(sqlite3.connect(path, timeout=30, isolation_level=None)) as db:
        db.execute('BEGIN IMMEDIATE')
        version = db.execute('PRAGMA user_version').fetchone()[0]
        if version == 0 and key is None:
            row = db.execute('SELECT access, refresh, expires FROM token WHERE id=1').fetchone()
            if not row: raise ValueError('Token store is empty')
            access, refresh, expiry = row
        elif version == 1 and key is not None:
            row = db.execute('SELECT nonce, ciphertext FROM encrypted_token WHERE id=1').fetchone()
            if not row: raise ValueError('Token store is empty')
            stored = _open_token(*row, key)
            access, refresh, expiry = stored['access_token'], stored['refresh_token'], stored['expires_at']
        else:
            raise ValueError('Token storage format and encryption configuration do not match')
        # Record the baseline for existing stores without changing their token
        # format. The same SQLite transaction serializes concurrent refreshes.
        db.execute('CREATE TABLE IF NOT EXISTS refresh_schedule (id INTEGER PRIMARY KEY CHECK(id=1), last_refresh INTEGER NOT NULL)')
        schedule = db.execute('SELECT last_refresh FROM refresh_schedule WHERE id=1').fetchone()
        if schedule is None:
            db.execute('INSERT INTO refresh_schedule VALUES (1, ?)', (now,))
            last_refresh = now
        else:
            last_refresh = schedule[0]
            if type(last_refresh) is not int or last_refresh < 0:
                raise ValueError('Invalid refresh schedule')
        # A backwards clock does not trigger a refresh storm; expiry is still
        # checked and the watermark is replaced after a successful refresh.
        refresh_due = now >= last_refresh and now - last_refresh >= REFRESH_INTERVAL_SECONDS
        if expiry > now + 60 and not refresh_due:
            db.commit()
            return access
        try:
            with httpx.Client(timeout=10, follow_redirects=False, transport=transport) as client:
                r=client.post(TOKEN_URL, auth=(client_id, secret), data={'grant_type':'refresh_token', 'refresh_token':refresh}, headers={'Accept':'application/json'})
                if r.status_code != 200: raise ValueError('Yandex OAuth refresh failed')
                token = parse_token_response(r.json(), now=now)
        except (httpx.HTTPError, ValueError, TypeError) as e:
            raise ValueError('Yandex OAuth refresh failed; reconnect if necessary') from e
        if key is None:
            db.execute('UPDATE token SET access=?, refresh=?, expires=? WHERE id=1', (token['access_token'],token['refresh_token'],token['expires_at']))
        else:
            nonce, encrypted = _seal_token(token, key)
            db.execute('UPDATE encrypted_token SET nonce=?, ciphertext=? WHERE id=1', (nonce, encrypted))
        db.execute('UPDATE refresh_schedule SET last_refresh=? WHERE id=1', (now,))
        db.commit()
        return token['access_token']
