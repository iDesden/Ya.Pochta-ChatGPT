"""Root-only offline test of the actual terminal approval handoff."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from cryptography.hazmat.primitives import serialization
from approval_queue import ApprovalQueue
from approved_actions import ApprovedActions
from setup_approval import initialize


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated root test container')
class EndToEndApprovalTests(unittest.TestCase):
    def test_terminal_approval_for_unprivileged_mcp(self):
        uid = gid = 10001
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp); parent.chmod(0o755)
            root = initialize(parent / 'approval', uid, gid)
            env = parent / 'server.env'
            env.write_text('OAUTH_ALLOWED_SUBJECT=owner\n')
            env.chmod(0o600)
            public = serialization.load_pem_public_key((root / 'owner-public.pem').read_bytes())
            action = {'type': 'send', 'account': 'personal', 'to': ['to@example.test'],
                      'cc': [], 'bcc': [], 'subject': 'Test', 'body': 'Test', 'attachments': []}
            read_fd, write_fd = os.pipe()
            child = os.fork()
            if child == 0:
                try:
                    os.close(read_fd); os.setgroups([]); os.setgid(gid); os.setuid(uid)
                    queue = ApprovalQueue(root / 'pending', root / 'approved', None)
                    os.write(write_fd, queue.submit(action).encode('ascii'))
                    os._exit(0)
                except BaseException: os._exit(1)
            os.close(write_fd)
            request_id = os.read(read_fd, 64).decode('ascii'); os.close(read_fd)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(len(request_id), 64)
            def review(answer):
                master, slave = os.openpty()
                try:
                    proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve().parents[1] / 'approve_mail_action.py'),
                        '--root', str(root), '--server-env', str(env), '--request-id', request_id],
                        stdin=slave, stdout=slave, stderr=slave, close_fds=True)
                    os.close(slave); slave = None
                    os.write(master, answer + b'\n')
                    return proc.wait(timeout=10)
                finally:
                    if slave is not None: os.close(slave)
                    os.close(master)
            approval_file = root / 'approved' / (request_id + '.json')
            self.assertNotEqual(review(b'DENY'), 0)
            self.assertFalse(approval_file.exists())
            self.assertEqual(review(b'APPROVE'), 0)
            contents = approval_file.read_bytes()
            self.assertNotEqual(review(b'APPROVE'), 0)
            self.assertEqual(approval_file.read_bytes(), contents)
            child = os.fork()
            if child == 0:
                try:
                    os.setgroups([]); os.setgid(gid); os.setuid(uid)
                    deliveries = []
                    def send(_account, _message, _envelope):
                        deliveries.append(1)
                        return {'accepted_count': 1}
                    mail = SimpleNamespace(accounts={'personal': {'email': 'sender@example.test'}})
                    executor = ApprovedActions(mail, owner='owner', public_key=public,
                                               replay_db=str(root / 'replay' / 'used.sqlite'), delivery=send)
                    queue = ApprovalQueue(root / 'pending', root / 'approved', executor)
                    token = SimpleNamespace(subject='owner', scopes=['mail:send'])
                    queue.execute(token, request_id, expected_scope='mail:send')
                    try: queue.execute(token, request_id, expected_scope='mail:send')
                    except ValueError: pass
                    else: raise AssertionError('Replay succeeded')
                    if len(deliveries) != 1: raise AssertionError('Wrong number of deliveries')
                    os._exit(0)
                except BaseException: os._exit(1)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)


if __name__ == '__main__': unittest.main()
