import base64
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_guard import action_digest, canonical, consume_approval, require_scope
from approval_issue import issue


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db = str(Path(self.dir.name) / 'used.sqlite')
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

    def test_used_approval_stays_consumed_after_later_action_and_clock_rollback(self):
        self.consume(now=1050)
        later = issue(self.action, 'owner', self.key, now=1200)
        self.consume(statement=later['statement'], signature=later['signature'], now=1201)
        with self.assertRaisesRegex(ValueError, 'already used'):
            self.consume(now=1050)

    def test_owner_issued_approval_verifies_and_is_single_use(self):
        approved = issue(self.action, 'owner', self.key, now=1000)
        self.consume(statement=approved['statement'], signature=approved['signature'])
        with self.assertRaisesRegex(ValueError, 'already used'):
            self.consume(statement=approved['statement'], signature=approved['signature'])

    def test_modification_wrong_user_wrong_scope_expiration_or_signature_rejected(self):
        altered = self.action | {'to': ['other@example.test']}
        for args in ({'action': altered}, {'owner': 'other'}, {'scope': 'mail:modify'}, {'now': 1100},
                     {'signature': base64.urlsafe_b64encode(b'0' * 64).decode('ascii')}):
            with self.subTest(args=args), self.assertRaises(ValueError): self.consume(**args)
        self.consume()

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

    def test_rejects_noncanonical_data(self):
        with self.assertRaises(ValueError): action_digest({'x': 1.5})
        with self.assertRaises(ValueError): action_digest({'x': {1: 'bad'}})


if __name__ == '__main__': unittest.main()
