"""Yandex OAuth token exchange and refresh. Experimental; use one store per account."""
import base64
import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode
import httpx

AUTHORIZE_URL = 'https://oauth.yandex.ru/authorize'
TOKEN_URL = 'https://oauth.yandex.ru/token'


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


def initialize_store(path, token):
    """Create a new private SQLite store; never overwrite existing credentials."""
    token = _validated_token(token)
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(path)) as db:
            db.execute('CREATE TABLE token (id INTEGER PRIMARY KEY CHECK(id=1), access TEXT NOT NULL, refresh TEXT NOT NULL, expires INTEGER NOT NULL)')
            db.execute('INSERT INTO token VALUES (1, ?, ?, ?)', (token['access_token'],token['refresh_token'],token['expires_at']))
            db.commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _validated_token(token):
    if not isinstance(token, dict) or not isinstance(token.get('access_token'), str) or not token['access_token'] or not isinstance(token.get('refresh_token'), str) or not token['refresh_token'] or type(token.get('expires_at')) is not int:
        raise ValueError('Invalid stored token')
    return token


def get_access_token(path, client_id, client_secret_file, *, transport=None, now=None):
    """Serialize concurrent refreshes; never emit access/refresh tokens in errors."""
    path = Path(path)
    if not path.is_file(): raise ValueError('Token store is not configured')
    secret = Path(client_secret_file).read_text(encoding='utf-8').rstrip('\r\n')
    if not client_id or not secret: raise ValueError('OAuth client credentials are not configured')
    now = int(time.time() if now is None else now)
    with closing(sqlite3.connect(path, timeout=30, isolation_level=None)) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT access, refresh, expires FROM token WHERE id=1').fetchone()
        if not row: raise ValueError('Token store is empty')
        access, refresh, expiry = row
        if expiry > now + 60:
            db.commit()
            return access
        try:
            with httpx.Client(timeout=10, follow_redirects=False, transport=transport) as client:
                r=client.post(TOKEN_URL, auth=(client_id, secret), data={'grant_type':'refresh_token', 'refresh_token':refresh}, headers={'Accept':'application/json'})
                if r.status_code != 200: raise ValueError('Yandex OAuth refresh failed')
                token = parse_token_response(r.json(), now=now)
        except (httpx.HTTPError, ValueError, TypeError) as e:
            raise ValueError('Yandex OAuth refresh failed; reconnect if necessary') from e
        db.execute('UPDATE token SET access=?, refresh=?, expires=? WHERE id=1', (token['access_token'],token['refresh_token'],token['expires_at']))
        db.commit()
        return token['access_token']
