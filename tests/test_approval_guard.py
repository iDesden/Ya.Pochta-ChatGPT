import base64
import sqlite3
import tempfile
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_guard import action_digest, canonical, consume_approval, require_scope, initialize_replay_db
from approval_issue import issue


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db = str(Path(self.dir.name) / 'used.sqlite')
        initialize_replay_db(self.db)
        self.key = Ed25519PrivateKey.generate()
        self.action = {'type': 'send', 'account': 'example', 'to': ['recipient@example.test'], 'body': 'hello'}
        self.statement = {'version': 1, 'action_hash': action_digest(self.action), 'owner': 'owner',
                          'scope': 'mail:send', 'issued_at': 1000, 'expires_at': 1100, 'nonce': 'A' * 40}

    def sign(self, statement=None):
        return base64.urlsafe_b64encode(self.key.sign(canonical(statement or self.statement))).decode('ascii')

    def consume(self, *, action=None, statement=None, signature=None, owner='owner', scope='mail:send', now=1050):
        return consume_approval(self.key.public_key(), statement or self.statement, signature or self.sign(),
                                action=action or self.action, owner=owner, scope=scope, db_path=self.db, now=now)

    def test_scopes_are_action_specific(self):
        read_only = SimpleNamespace(scopes=['mail:read'])
        for action in ('send', 'move', 'unknown'):
            with self.assertRaises(PermissionError): require_scope(read_only, action)
        self.assertEqual(require_scope(SimpleNamespace(scopes=['mail:send']), 'send'), 'mail:send')

    def test_signed_approval_is_single_use(self):
        self.consume()
        with self.assertRaisesRegex(ValueError, 'already used'): self.consume()

    def test_missing_or_uninitialized_replay_state_fails_closed(self):
        self.consume()
        Path(self.db).unlink()
        with self.assertRaises(sqlite3.OperationalError): self.consume()
        self.assertFalse(Path(self.db).exists())
        Path(self.db).touch()
        with self.assertRaises(sqlite3.OperationalError): self.consume()

    def test_used_approval_stays_consumed_after_later_action_and_clock_rollback(self):
        self.consume(now=1050)
        later = issue(self.action, 'owner', self.key, now=1200)
        self.consume(statement=later['statement'], signature=later['signature'], now=1201)
        with self.assertRaisesRegex(ValueError, 'already used|clock'):
            self.consume(now=1050)

    def test_expired_unused_approval_is_not_revived_by_clock_rollback(self):
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.consume(now=1100)
        with self.assertRaisesRegex(ValueError, 'clock'):
            self.consume(now=1050)

    def test_seen_later_time_blocks_unused_approval_after_clock_rollback(self):
        later = issue(self.action, 'owner', self.key, now=1200)
        self.consume(statement=later['statement'], signature=later['signature'], now=1201)
        with self.assertRaisesRegex(ValueError, 'clock'):
            self.consume(now=1050)

    def test_bad_signature_cannot_advance_clock_watermark(self):
        bad = base64.urlsafe_b64encode(b'0' * 64).decode('ascii')
        with self.assertRaises(ValueError):
            self.consume(signature=bad, now=1100)
        self.consume(now=1050)

    def test_replay_attempt_at_later_time_still_advances_watermark(self):
        later = issue(self.action, 'owner', self.key, now=1000)
        self.consume(statement=later['statement'], signature=later['signature'], now=1001)
        with self.assertRaisesRegex(ValueError, 'already used'):
            self.consume(statement=later['statement'], signature=later['signature'], now=1200)
        with self.assertRaisesRegex(ValueError, 'clock'):
            self.consume(now=1050)

    def test_owner_issued_approval_verifies_and_is_single_use(self):
        approved = issue(self.action, 'owner', self.key, now=1000)
        self.consume(statement=approved['statement'], signature=approved['signature'])
        with self.assertRaisesRegex(ValueError, 'already used'):
            self.consume(statement=approved['statement'], signature=approved['signature'])

    def test_modification_wrong_user_wrong_scope_expiration_or_signature_rejected(self):
        altered = self.action | {'to': ['other@example.test']}
        for args in ({'action': altered}, {'owner': 'other'}, {'scope': 'mail:modify'},
                     {'signature': base64.urlsafe_b64encode(b'0' * 64).decode('ascii')}):
            with self.subTest(args=args), self.assertRaises(ValueError): self.consume(**args)
        self.consume()
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.consume(now=1100)

    def test_simultaneous_replay_only_one_succeeds(self):
        def attempt(_):
            try:
                self.consume()
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))
        self.assertEqual(sum(results), 1)

    def test_concurrent_verified_actions_do_not_lower_clock_watermark(self):
        approvals = [issue(self.action, 'owner', self.key, now=1000) for _ in range(2)]
        def attempt(item):
            approval, timestamp = item
            try:
                self.consume(statement=approval['statement'], signature=approval['signature'], now=timestamp)
            except ValueError as exc:
                self.assertIn('clock', str(exc))
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(attempt, zip(approvals, (1050, 1051))))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT last_seen FROM approval_clock WHERE id=1').fetchone()[0], 1051)

    def test_rejects_noncanonical_data(self):
        with self.assertRaises(ValueError): action_digest({'x': 1.5})
        with self.assertRaises(ValueError): action_digest({'x': {1: 'bad'}})


if __name__ == '__main__': unittest.main()
