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
import stat
from pathlib import Path
from approval_guard import REQUIRED_SCOPE, canonical

MAX_BYTES = 8_000_000
MAX_PENDING = 1000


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
        if sum(1 for _ in self.pending_dir.iterdir()) >= MAX_PENDING:
            raise ValueError('Too many pending requests')
        request_id = secrets.token_hex(32)
        path = self._path(self.pending_dir, request_id)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return request_id

    def execute(self, token, request_id, *, expected_scope, now=None):
        action = self._read(self._path(self.pending_dir, request_id), self.pending_owner, 0o077)
        if (type(action) is not dict or type(action.get('type')) is not str or
                REQUIRED_SCOPE.get(action['type']) != expected_scope):
            raise ValueError('Approval is not for this action type')
        approval = self._read(self._path(self.approved_dir, request_id), self.approver_owner, 0o027)
        if type(approval) is not dict or set(approval) != {'statement', 'signature'}:
            raise ValueError('Invalid approval file')
        return self.executor.execute(token, action, approval['statement'], approval['signature'], now=now)
