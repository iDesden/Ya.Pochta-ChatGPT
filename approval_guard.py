"""Experimental action-bound approvals for opt-in MCP write tools.

Approval signing must occur in an independent trusted owner-controlled process;
the MCP service must never have access to the signing private key. Replay
storage must be local, durable, private, and shared by all service instances.
"""
import base64
import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REQUIRED_SCOPE = {
    'set_flag': 'mail:modify',
    'move': 'mail:modify',
    'trash': 'mail:modify',
    'create_folder': 'mail:modify',
    'rename_folder': 'mail:modify',
    'save_draft': 'mail:modify',
    'save_reply_draft': 'mail:modify',
    'save_forward_draft': 'mail:modify',
    'send': 'mail:send',
    'reply': 'mail:send',
    'forward': 'mail:send',
}
MAX_APPROVAL_AGE = 300


class ApprovalClockRollback(ValueError):
    """The server clock is earlier than a previously verified approval."""


def initialize_replay_db(path):
    """Create new replay state once; never replace existing state."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.execute('CREATE TABLE used_approvals (nonce_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)')
        db.execute('CREATE TABLE approval_clock (id INTEGER PRIMARY KEY CHECK(id=1), last_seen INTEGER NOT NULL)')
        db.commit()


def _validate_json(value, depth=0):
    if depth > 16:
        raise ValueError('Action is too deeply nested')
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is list:
        for item in value:
            _validate_json(item, depth + 1)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            _validate_json(item, depth + 1)
        return
    raise ValueError('Invalid action data')


def canonical(value):
    _validate_json(value)
    result = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    if len(result) > 8_000_000:
        raise ValueError('Action is too large')
    return result


def action_digest(action):
    return hashlib.sha256(canonical(action)).hexdigest()


def require_scope(token, action_name):
    required = REQUIRED_SCOPE.get(action_name)
    if not required or token is None or required not in token.scopes:
        raise PermissionError('Missing permission for this action')
    return required


def verify_approval(public_key: Ed25519PublicKey, statement, signature, *, action, owner, scope, now=None):
    """Verify the signed statement without consuming it or changing state."""
    if not isinstance(public_key, Ed25519PublicKey) or type(statement) is not dict:
        raise ValueError('Invalid approval')
    fields = {'version', 'action_hash', 'owner', 'scope', 'issued_at', 'expires_at', 'nonce'}
    if set(statement) != fields or type(statement['version']) is not int or statement['version'] != 1:
        raise ValueError('Invalid approval')
    if (type(action) is not dict or type(action.get('type')) is not str or
            REQUIRED_SCOPE.get(action['type']) != scope or not isinstance(owner, str) or not owner):
        raise ValueError('Invalid action authorization context')
    current = int(time.time()) if now is None else now
    issued, expiry = statement['issued_at'], statement['expires_at']
    if (type(current) is not int or current < 0 or type(issued) is not int or type(expiry) is not int or
            expiry <= issued or expiry - issued > MAX_APPROVAL_AGE):
        raise ValueError('Approval expired or invalid')
    nonce = statement['nonce']
    if (not isinstance(nonce, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', nonce) or
            statement['owner'] != owner or statement['scope'] != scope or
            statement['action_hash'] != action_digest(action)):
        raise ValueError('Approval does not match action')
    try:
        if not isinstance(signature, str) or len(signature) > 128:
            raise ValueError('Invalid approval')
        sig = base64.b64decode(signature, altchars=b'-_', validate=True)
        public_key.verify(sig, canonical(statement))
    except (ValueError, InvalidSignature) as exc:
        raise ValueError('Invalid approval signature') from exc
    nonce_hash = hashlib.sha256(nonce.encode('ascii')).hexdigest()
    return current, issued, expiry, nonce_hash


def consume_approval(public_key: Ed25519PublicKey, statement, signature, *, action, owner, scope, db_path, now=None):
    """Verify and consume exactly once, before the operation starts.

    A consumed approval is never restored, including on errors or uncertain
    delivery. It is not safe to retry an operation without separate review.
    """
    current, issued, expiry, nonce_hash = verify_approval(
        public_key, statement, signature, action=action, owner=owner, scope=scope, now=now)
    # Never silently create a fresh database after loss of replay history.
    uri = Path(db_path).absolute().as_uri() + '?mode=rw'
    with closing(sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT last_seen FROM approval_clock WHERE id=1').fetchone()
        if row is not None and current < row[0]:
            db.rollback()
            raise ApprovalClockRollback('Approval clock moved backwards; check server time')
        db.execute('INSERT OR REPLACE INTO approval_clock VALUES (1, ?)', (current,))
        if issued > current or expiry <= current:
            # Remember verified expired approvals too: if time later goes
            # backwards they must not silently become valid again.
            db.commit()
            raise ValueError('Approval expired or invalid')
        # Never purge consumed nonces based on wall time. If the clock later
        # moves backwards, an old signed approval may appear valid again.
        try:
            db.execute('INSERT INTO used_approvals VALUES (?, ?)', (nonce_hash, expiry))
        except sqlite3.IntegrityError as exc:
            # A verified replay still observes the current time; retain the
            # watermark even though the duplicate nonce must be rejected.
            db.commit()
            raise ValueError('Approval already used') from exc
        db.commit()
