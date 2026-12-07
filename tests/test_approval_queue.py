import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_issue import issue, load_action
from approval_queue import ApprovalQueue, ApprovalQueueFull
from approved_actions import ApprovedActions


@unittest.skipUnless(os.name == 'posix', 'POSIX ownership required')
class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.pending, self.approved = root / 'pending', root / 'approved'
        self.pending.mkdir(mode=0o700)
        self.approved.mkdir(mode=0o750)
        self.key = Ed25519PrivateKey.generate()
        self.deliver = MagicMock(return_value={'accepted_count': 1})
        from approval_guard import initialize_replay_db
        initialize_replay_db(root / 'used.sqlite')
        mail = SimpleNamespace(accounts={'personal': {'email': 'sender@example.test'}})
        executor = ApprovedActions(mail, owner='owner', public_key=self.key.public_key(),
                                   replay_db=str(root / 'used.sqlite'), delivery=self.deliver)
        original_lstat = Path.lstat
        def fake_lstat(path):
            info = original_lstat(path)
            if path == self.approved:
                # Simulate the independently owned approver directory; non-root
                # test runners cannot create files with another owner's UID.
                return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1)
            return info
        with patch.object(Path, 'lstat', fake_lstat):
            self.queue = ApprovalQueue(self.pending, self.approved, executor)
        self.queue.approver_owner = os.geteuid()  # simulated owner for test files
        self.action = {'type': 'send', 'account': 'personal', 'to': ['to@example.test'],
                       'cc': [], 'bcc': [], 'subject': 'Test', 'body': 'text', 'attachments': []}
        self.token = SimpleNamespace(subject='owner', scopes=['mail:send'])

    def approve(self, request_id):
        approval = issue(self.action, 'owner', self.key, now=1000)
        path = self.approved / (request_id + '.json')
        path.write_text(json.dumps(approval), encoding='utf-8')
        path.chmod(0o640)

    def test_full_queue_does_not_create_another_request(self):
        with patch('approval_queue.MAX_PENDING', 1):
            request_id = self.queue.submit(self.action)
            with self.assertRaises(ApprovalQueueFull):
                self.queue.submit(self.action)
        self.assertEqual([p.name for p in self.pending.iterdir()], [request_id + '.json'])
        self.deliver.assert_not_called()

    def test_capacity_is_enforced_across_concurrent_requests(self):
        import concurrent.futures
        import time
        import secrets
        real_token_hex = secrets.token_hex
        def delayed_token(size):
            time.sleep(0.05)
            return real_token_hex(size)
        def submit():
            try:
                self.queue.submit(self.action)
                return 'created'
            except ApprovalQueueFull:
                return 'full'
        with patch('approval_queue.MAX_PENDING', 2), patch('approval_queue.secrets.token_hex', side_effect=delayed_token):
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(lambda _: submit(), range(12)))
        self.assertEqual(results.count('created'), 2)
        self.assertEqual(results.count('full'), 10)
        self.assertEqual(len(list(self.pending.iterdir())), 2)
        self.deliver.assert_not_called()

    def test_capacity_is_enforced_across_processes(self):
        import multiprocessing
        import time
        import secrets
        ctx = multiprocessing.get_context('fork')
        results = ctx.Queue()
        gate = ctx.Event()
        real_token_hex = secrets.token_hex
        def delayed_token(size):
            time.sleep(0.05)
            return real_token_hex(size)
        def submit():
            if not gate.wait(5):
                results.put('timeout')
                return
            try:
                self.queue.submit(self.action)
                results.put('created')
            except ApprovalQueueFull:
                results.put('full')
        with patch('approval_queue.MAX_PENDING', 2), patch('approval_queue.secrets.token_hex', side_effect=delayed_token):
            processes = [ctx.Process(target=submit) for _ in range(8)]
            for process in processes:
                process.start()
            gate.set()
            outcomes = [results.get(timeout=10) for _ in processes]
            for process in processes:
                process.join(timeout=10)
                self.assertEqual(process.exitcode, 0)
        results.close()
        self.assertEqual(outcomes.count('created'), 2)
        self.assertEqual(outcomes.count('full'), 6)
        self.assertEqual(len(list(self.pending.iterdir())), 2)
        self.deliver.assert_not_called()

    def test_file_handoff_and_replay(self):
        request_id = self.queue.submit(self.action)
        self.approve(request_id)
        self.assertEqual(self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050), {'accepted_count': 1})
        with self.assertRaises(ValueError): self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050)
        self.deliver.assert_called_once()

    def test_status_checks_approval_without_consuming_it(self):
        request_id = self.queue.submit(self.action)
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)['status'], 'awaiting_owner_approval')
        self.approve(request_id)
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)['status'], 'approved')
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)['status'], 'approved')
        self.assertEqual(self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050), {'accepted_count':1})
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)['status'], 'consumed')
        self.deliver.assert_called_once()

    def test_status_denies_wrong_owner_scope_and_changed_action(self):
        request_id = self.queue.submit(self.action)
        self.approve(request_id)
        with self.assertRaises(PermissionError):
            self.queue.status(SimpleNamespace(subject='other',scopes=['mail:send']), request_id, expected_scope='mail:send', now=1050)
        with self.assertRaises(PermissionError):
            self.queue.status(SimpleNamespace(subject='owner',scopes=['mail:read']), request_id, expected_scope='mail:send', now=1050)
        with self.assertRaises(PermissionError):
            self.queue.status(self.token, request_id, expected_scope='mail:modify', now=1050)
        path = self.pending / (request_id + '.json')
        path.write_text(json.dumps(self.action | {'subject':'changed'}),encoding='utf-8')
        with self.assertRaises(ValueError):
            self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)
        self.deliver.assert_not_called()

    def test_status_denies_invalid_signature_and_reports_expired_or_clock_blocked(self):
        import sqlite3
        request_id = self.queue.submit(self.action)
        self.approve(request_id)
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1400)['status'], 'expired_or_not_yet_valid')
        with sqlite3.connect(self.queue.executor.replay_db) as db:
            db.execute('INSERT INTO approval_clock VALUES (1,1100)')
        self.assertEqual(self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)['status'], 'clock_blocked')
        path = self.approved / (request_id + '.json')
        data = json.loads(path.read_text()); data['signature'] = 'A' * 88
        path.write_text(json.dumps(data)); path.chmod(0o640)
        with self.assertRaises(ValueError):
            self.queue.status(self.token, request_id, expected_scope='mail:send', now=1050)
        self.deliver.assert_not_called()

    def test_modified_action_is_rejected(self):
        request_id = self.queue.submit(self.action)
        self.approve(request_id)
        path = self.pending / (request_id + '.json')
        path.write_text(json.dumps(self.action | {'to': ['other@example.test']}), encoding='utf-8')
        with self.assertRaises(ValueError): self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050)
        self.deliver.assert_not_called()

    def test_action_cannot_use_another_scope_endpoint(self):
        request_id = self.queue.submit(self.action)
        self.approve(request_id)
        with self.assertRaises(ValueError):
            self.queue.execute(self.token, request_id, expected_scope='mail:modify', now=1050)
        self.deliver.assert_not_called()
        self.assertEqual(self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050), {'accepted_count': 1})

    def test_rejects_bad_ids_and_unsafe_ownership(self):
        with self.assertRaises(ValueError): self.queue.execute(self.token, '../bad', expected_scope='mail:send', now=1050)
        # Both directories belong to the same user, so real isolation fails.
        with self.assertRaises(ValueError): ApprovalQueue(self.pending, self.approved, self.queue.executor)

    def test_symlink_approval_is_rejected(self):
        request_id = self.queue.submit(self.action)
        target = self.approved / 'target'
        target.write_text('{}')
        (self.approved / (request_id + '.json')).symlink_to(target)
        with self.assertRaises(OSError): self.queue.execute(self.token, request_id, expected_scope='mail:send', now=1050)
        self.deliver.assert_not_called()

    def test_owner_reads_only_private_regular_action_file(self):
        request_id = self.queue.submit(self.action)
        path = self.pending / (request_id + '.json')
        self.assertEqual(load_action(path, os.geteuid()), self.action)
        with self.assertRaises(ValueError): load_action(path, os.geteuid() + 1)
        path.chmod(0o644)
        with self.assertRaises(ValueError): load_action(path, os.geteuid())
        link = self.pending / 'link'
        link.symlink_to(path)
        with self.assertRaises(OSError): load_action(link, os.geteuid())
