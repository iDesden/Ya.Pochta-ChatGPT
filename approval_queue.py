"""Private file handoff for experimental action approvals.

The pending directory must be writable only by the MCP account. The separate
approved directory must be writable only by the trusted approver, while the
MCP account may read its files. The private signing key must be inaccessible to
the MCP account. Protect and back up the replay database as durable state.
"""
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from approval_guard import REQUIRED_SCOPE, canonical, require_scope, verify_approval

MAX_BYTES = 8_000_000
MAX_PENDING = 1000


class ApprovalQueueFull(ValueError):
    """The request was not created because the local queue is at capacity."""


class ApprovalQueue:
    def __init__(self, pending_dir, approved_dir, executor):
        if os.name != 'posix':
            raise ValueError('File handoff requires POSIX permissions')
        self.pending_dir = Path(pending_dir)
        self.approved_dir = Path(approved_dir)
        self.executor = executor
        pending = self.pending_dir.lstat()
        approved = self.approved_dir.lstat()
        if (not stat.S_ISDIR(pending.st_mode) or pending.st_uid != os.geteuid() or pending.st_mode & 0o077 or
                not stat.S_ISDIR(approved.st_mode) or approved.st_uid == os.geteuid() or approved.st_mode & 0o027):
            raise ValueError('Approval directory ownership or permissions are unsafe')
        self.pending_owner, self.approver_owner = pending.st_uid, approved.st_uid

    @staticmethod
    def _path(directory, request_id):
        if not isinstance(request_id, str) or not re.fullmatch(r'[0-9a-f]{64}', request_id):
            raise ValueError('Invalid request ID')
        return directory / (request_id + '.json')

    @staticmethod
    def _read(path, owner, forbidden_mode):
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES or info.st_nlink != 1 or
                    info.st_uid != owner or info.st_mode & forbidden_mode):
                raise ValueError('Invalid approval file')
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError('Approval file is too large')
        return json.loads(raw)

    def submit(self, action):
        if type(action) is not dict or type(action.get('type')) is not str or action['type'] not in REQUIRED_SCOPE:
            raise ValueError('Invalid action')
        raw = canonical(action)
        if len(raw) > MAX_BYTES:
            raise ValueError('Action is too large')
        # A directory lock serializes the capacity check and creation across
        # threads and local processes. Use the same opened directory for both
        # operations so a path replacement cannot redirect the created file.
        import fcntl
        directory_fd = os.open(self.pending_dir, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0))
        try:
            info = os.fstat(directory_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.pending_owner or info.st_mode & 0o077:
                raise ValueError('Approval directory ownership or permissions are unsafe')
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            if len(os.listdir(directory_fd)) >= MAX_PENDING:
                raise ApprovalQueueFull('Too many pending requests')
            request_id = secrets.token_hex(32)
            name = request_id + '.json'
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600, dir_fd=directory_fd)
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                try:
                    os.unlink(name, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
                raise
            return request_id
        finally:
            os.close(directory_fd)

    def execute(self, token, request_id, *, expected_scope, now=None):
        action = self._read(self._path(self.pending_dir, request_id), self.pending_owner, 0o077)
        if (type(action) is not dict or type(action.get('type')) is not str or
                REQUIRED_SCOPE.get(action['type']) != expected_scope):
            raise ValueError('Approval is not for this action type')
        approval = self._read(self._path(self.approved_dir, request_id), self.approver_owner, 0o027)
        if type(approval) is not dict or set(approval) != {'statement', 'signature'}:
            raise ValueError('Invalid approval file')
        return self.executor.execute(token, action, approval['statement'], approval['signature'], now=now)

    def status(self, token, request_id, *, expected_scope, now=None):
        """Report checked approval state without consuming or executing it.

        This result is advisory: execution always repeats every security check.
        """
        action = self._read(self._path(self.pending_dir, request_id), self.pending_owner, 0o077)
        if type(action) is not dict or type(action.get('type')) is not str:
            raise ValueError('Invalid action')
        scope = require_scope(token, action['type'])
        if scope != expected_scope:
            raise PermissionError('Wrong action permission')
        if getattr(token, 'subject', None) != self.executor.owner:
            raise PermissionError('Unauthorized owner')
        try:
            approval = self._read(self._path(self.approved_dir, request_id), self.approver_owner, 0o027)
        except FileNotFoundError:
            return {'status': 'awaiting_owner_approval'}
        if type(approval) is not dict or set(approval) != {'statement', 'signature'}:
            raise ValueError('Invalid approval file')
        current, issued, expiry, nonce_hash = verify_approval(
            self.executor.public_key, approval['statement'], approval['signature'],
            action=action, owner=self.executor.owner, scope=scope, now=now)
        uri = Path(self.executor.replay_db).absolute().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as db:
            clock = db.execute('SELECT last_seen FROM approval_clock WHERE id=1').fetchone()
            used = db.execute('SELECT 1 FROM used_approvals WHERE nonce_hash=?', (nonce_hash,)).fetchone()
        if used:
            result = 'consumed'
        elif clock is not None and current < clock[0]:
            result = 'clock_blocked'
        elif issued > current or expiry <= current:
            result = 'expired_or_not_yet_valid'
        else:
            result = 'approved'
        return {'status': result, 'note': 'Advisory only; execution rechecks authorization, signature, time and replay state.'}
