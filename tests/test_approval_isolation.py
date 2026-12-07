"""Root-only test in an isolated container with synthetic keys and data."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_issue import issue, load_action
from approval_queue import ApprovalQueue
from approved_actions import ApprovedActions


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated root test container')
class IsolationTests(unittest.TestCase):
    def test_owner_signer_and_mcp_process_are_separate(self):
        uid = gid = 10001
        key = Ed25519PrivateKey.generate()
        public_key = key.public_key()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            pending, approved = root / 'pending', root / 'approved'
            pending.mkdir(mode=0o700)
            os.chown(pending, uid, gid)
            from approval_guard import initialize_replay_db
            initialize_replay_db(pending / 'used.sqlite')
            os.chown(pending / 'used.sqlite', uid, gid)
            approved.mkdir(mode=0o750)
            os.chown(approved, 0, gid)
            private = root / 'owner-private.pem'
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            private.chmod(0o600)
            action = {'type': 'send', 'account': 'personal', 'to': ['to@example.test'],
                      'cc': [], 'bcc': [], 'subject': 'Test', 'body': 'Test', 'attachments': []}
            request_r, request_w = os.pipe()
            ready_r, ready_w = os.pipe()
            child = os.fork()
            if child == 0:
                try:
                    # The child uses only the public key. Production must use a
                    # separate process, not fork a signer with private key memory.
                    del key
                    os.close(request_r); os.close(ready_w)
                    os.setgroups([]); os.setgid(gid); os.setuid(uid)
                    try:
                        private.read_bytes()
                        raise AssertionError('MCP can read owner private key')
                    except PermissionError:
                        pass
                    calls = []
                    def fake_delivery(_account, _message, _envelope):
                        calls.append(1)
                        return {'accepted_count': 1}
                    mail = SimpleNamespace(accounts={'personal': {'email': 'sender@example.test'}})
                    executor = ApprovedActions(mail, owner='owner', public_key=public_key,
                                               replay_db=str(pending / 'used.sqlite'), delivery=fake_delivery)
                    queue = ApprovalQueue(pending, approved, executor)
                    request_id = queue.submit(action)
                    os.write(request_w, request_id.encode('ascii'))
                    if os.read(ready_r, 1) != b'1': raise AssertionError('Owner did not approve')
                    token = SimpleNamespace(subject='owner', scopes=['mail:send'])
                    if queue.execute(token, request_id, expected_scope='mail:send', now=1050) != {'accepted_count': 1}: raise AssertionError('Action failed')
                    try: queue.execute(token, request_id, expected_scope='mail:send', now=1050)
                    except ValueError: pass
                    else: raise AssertionError('Approval replay succeeded')
                    if len(calls) != 1: raise AssertionError('Action was not exactly once')
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            os.close(request_w); os.close(ready_r)
            try:
                request_id = os.read(request_r, 64).decode('ascii')
                if len(request_id) != 64: raise AssertionError('MCP did not submit')
                reviewed = load_action(pending / (request_id + '.json'), uid)
                approval = issue(reviewed, 'owner', key, now=1000)
                result = approved / (request_id + '.json')
                result.write_text(json.dumps(approval), encoding='utf-8')
                os.chown(result, 0, gid)
                result.chmod(0o640)
                os.write(ready_w, b'1')
            finally:
                os.close(request_r); os.close(ready_w)
                _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)


if __name__ == '__main__': unittest.main()
