import os
import base64
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
from create_token_key import create_key
from setup_yandex import configure_mailbox
from migrate_token_store import migrate
from mail_backend import Mail
from compose_mail import compose_message
from smtp_backend import deliver
from yandex_token import get_access_token, initialize_store


@unittest.skipUnless(os.name == 'posix', 'Requires POSIX file permissions')
class EncryptedTokenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = self.root / 'key'
        self.secret = self.root / 'client-secret'
        self.secret.write_text('client-secret')
        create_key(self.key)

    def test_encrypted_refresh_and_mode_fail_closed(self):
        db = self.root / 'token.sqlite'
        initialize_store(db, {'access_token':'old-access-sensitive', 'refresh_token':'old-refresh-sensitive',
                              'expires_at':1}, key_file=self.key)
        def handler(request):
            self.assertIn(b'refresh_token=old-refresh-sensitive', request.content)
            return httpx.Response(200, json={'access_token':'new-access-sensitive',
                                            'refresh_token':'new-refresh-sensitive',
                                            'token_type':'bearer', 'expires_in':500})
        result = get_access_token(db, 'client', self.secret, key_file=self.key,
                                  transport=httpx.MockTransport(handler), now=100)
        self.assertEqual(result, 'new-access-sensitive')
        self.assertEqual(get_access_token(db, 'client', self.secret, key_file=self.key, now=101), result)
        stored = db.read_bytes()
        for token in (b'old-access-sensitive', b'old-refresh-sensitive', b'new-access-sensitive', b'new-refresh-sensitive'):
            self.assertNotIn(token, stored)
        with self.assertRaises(ValueError):
            get_access_token(db, 'client', self.secret, now=101)
        wrong = self.root / 'wrong-key'
        create_key(wrong)
        with self.assertRaises(ValueError):
            get_access_token(db, 'client', self.secret, key_file=wrong, now=101)
        with sqlite3.connect(db) as connection:
            connection.execute("UPDATE encrypted_token SET ciphertext = x'00' WHERE id = 1")
        with self.assertRaises(ValueError):
            get_access_token(db, 'client', self.secret, key_file=self.key, now=101)

    def test_concurrent_encrypted_refresh_is_serialized(self):
        db = self.root / 'token.sqlite'
        initialize_store(db, {'access_token':'old', 'refresh_token':'refresh', 'expires_at':1}, key_file=self.key)
        calls = []
        lock = threading.Lock()
        def handler(request):
            with lock: calls.append(1)
            time.sleep(.05)
            return httpx.Response(200, json={'access_token':'fresh', 'refresh_token':'rotated',
                                            'token_type':'bearer', 'expires_in':500})
        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(lambda _: get_access_token(db, 'client', self.secret, key_file=self.key,
                                        transport=httpx.MockTransport(handler), now=100), range(5)))
        self.assertEqual(results, ['fresh'] * 5)
        self.assertEqual(len(calls), 1)

    def test_key_permissions_symlink_and_existing_file_are_rejected(self):
        with self.assertRaises(FileExistsError): create_key(self.key)
        link = self.root / 'link'
        link.symlink_to(self.key)
        db = self.root / 'token.sqlite'
        token = {'access_token':'a', 'refresh_token':'b', 'expires_at':100}
        with self.assertRaises(OSError): initialize_store(db, token, key_file=link)
        self.key.chmod(0o644)
        with self.assertRaises(ValueError): initialize_store(db, token, key_file=self.key)
        self.assertFalse(db.exists())
        self.key.chmod(0o600)
        initialize_store(db, token)
        with self.assertRaises(ValueError):
            get_access_token(db, 'client', self.secret, key_file=self.key, now=1)

    def test_setup_writes_encrypted_account_configuration(self):
        account = self.root / 'account'
        config_path = configure_mailbox(
            destination=account, username='owner@example.test', client_id='test-client',
            client_secret='synthetic-secret', code_reader=lambda _: 'synthetic-code',
            display=lambda _: None, token_encryption_key_file=self.key,
            exchange=lambda *args: {'access_token':'sensitive-access', 'refresh_token':'sensitive-refresh',
                                    'expires_at':100})
        import json
        config = json.loads(config_path.read_text())['personal']
        self.assertEqual(config['token_encryption_key_file'], str(self.key))
        self.assertNotIn(b'sensitive-refresh', (account / 'tokens.sqlite').read_bytes())
        self.assertEqual(get_access_token(account / 'tokens.sqlite', 'test-client', account / 'client-secret',
                                          key_file=self.key, now=1), 'sensitive-access')

    def test_migration_creates_encrypted_copy_without_modifying_original(self):
        original = self.root / 'original.sqlite'
        encrypted = self.root / 'encrypted.sqlite'
        initialize_store(original, {'access_token':'migration-sensitive-access',
                                    'refresh_token':'migration-sensitive-refresh', 'expires_at':500})
        before = original.read_bytes()
        migrate(original, encrypted, self.key)
        self.assertEqual(original.read_bytes(), before)
        self.assertNotIn(b'migration-sensitive-access', encrypted.read_bytes())
        self.assertNotIn(b'migration-sensitive-refresh', encrypted.read_bytes())
        self.assertEqual(get_access_token(encrypted, 'client', self.secret, key_file=self.key, now=1),
                         'migration-sensitive-access')
        with self.assertRaises(ValueError):
            migrate(original, encrypted, self.key)
        with self.assertRaises(ValueError):
            migrate(encrypted, self.root / 'twice.sqlite', self.key)

    def test_migration_refuses_busy_store_without_creating_copy(self):
        original = self.root / 'original.sqlite'
        destination = self.root / 'copy.sqlite'
        initialize_store(original, {'access_token':'a', 'refresh_token':'b', 'expires_at':500})
        with sqlite3.connect(original, isolation_level=None) as db:
            db.execute('BEGIN EXCLUSIVE')
            with self.assertRaises(sqlite3.OperationalError):
                migrate(original, destination, self.key)
            self.assertFalse(destination.exists())
            db.rollback()

    def test_encrypted_store_is_used_for_imap_and_smtp(self):
        db = self.root / 'token.sqlite'
        initialize_store(db, {'access_token':'synthetic-access', 'refresh_token':'synthetic-refresh',
                              'expires_at':int(time.time()) + 3600}, key_file=self.key)
        account = {'email':'owner@example.test', 'auth_type':'oauth_refresh', 'client_id':'client',
                   'token_store_file':str(db), 'client_secret_file':str(self.secret),
                   'token_encryption_key_file':str(self.key)}
        client = MagicMock()
        with patch('mail_backend.imaplib.IMAP4_SSL', return_value=client):
            with Mail({'personal':account}).connect('personal'):
                self.assertIn(b'Bearer synthetic-access', client.authenticate.call_args.args[1](None))
        smtp = MagicMock()
        smtp.docmd.return_value = (235, b'ok')
        smtp.sendmail.return_value = {}
        message, envelope = compose_message('owner@example.test', ['recipient@example.test'], 'Test', 'Text')
        result = deliver(account, message, envelope, smtp_factory=lambda *args, **kwargs: smtp)
        self.assertEqual(result['accepted_count'], 1)
        auth = smtp.docmd.call_args.args[1].split(' ', 1)[1]
        self.assertIn(b'Bearer synthetic-access', base64.b64decode(auth))


if __name__ == '__main__':
    unittest.main()
