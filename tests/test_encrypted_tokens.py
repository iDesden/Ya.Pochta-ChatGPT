import os
import base64
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from create_token_key import create_key
from setup_yandex import configure_mailbox
from migrate_token_store import migrate
from encrypt_client_secret import encrypt_copy
from restore_client_secret import restore_copy
from mail_backend import Mail
from compose_mail import compose_message
from smtp_backend import deliver
from yandex_token import (get_access_token, initialize_store, create_encrypted_client_secret,
                          load_encrypted_client_secret, REFRESH_INTERVAL_SECONDS)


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
        with closing(sqlite3.connect(db)) as connection, connection:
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

    def test_long_lived_encrypted_token_refreshes_on_later_use(self):
        db = self.root / 'token.sqlite'
        initialize_store(db, {'access_token':'old-private-access', 'refresh_token':'old-private-refresh',
                              'expires_at':100+2*REFRESH_INTERVAL_SECONDS}, key_file=self.key)
        calls=[]
        def handler(request):
            calls.append(1)
            return httpx.Response(200,json={'access_token':'new-private-access', 'refresh_token':'new-private-refresh',
                                           'token_type':'bearer','expires_in':2*REFRESH_INTERVAL_SECONDS})
        transport=httpx.MockTransport(handler)
        self.assertEqual(get_access_token(db,'client',self.secret,key_file=self.key,transport=transport,now=100),'old-private-access')
        self.assertEqual(get_access_token(db,'client',self.secret,key_file=self.key,transport=transport,
                                         now=100+REFRESH_INTERVAL_SECONDS),'new-private-access')
        self.assertEqual(len(calls),1)
        for token in (b'old-private-access',b'old-private-refresh',b'new-private-access',b'new-private-refresh'):
            self.assertNotIn(token,db.read_bytes())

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
        self.assertTrue(config['client_secret_encrypted'])
        self.assertFalse((account / 'client-secret').exists())
        secret_path = account / 'client-secret.enc'
        self.assertNotIn(b'synthetic-secret', secret_path.read_bytes())
        self.assertEqual(secret_path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b'sensitive-refresh', (account / 'tokens.sqlite').read_bytes())
        self.assertEqual(get_access_token(account / 'tokens.sqlite', 'test-client', secret_path,
                                          key_file=self.key, encrypted_client_secret=True, now=1), 'sensitive-access')

    def test_encrypted_client_secret_authenticates_and_fails_closed(self):
        encrypted = self.root / 'client-secret.enc'
        db = self.root / 'token.sqlite'
        create_encrypted_client_secret(encrypted, 'secret-for-test', key_file=self.key)
        import json
        record = json.loads(encrypted.read_text())
        with self.assertRaises(InvalidTag):
            AESGCM(self.key.read_bytes()).decrypt(base64.b64decode(record['nonce']),
                base64.b64decode(record['ciphertext']), b'ya-pochta-oauth-client-secret-v1')
        initialize_store(db, {'access_token':'old', 'refresh_token':'refresh', 'expires_at':1}, key_file=self.key)
        def handler(request):
            self.assertEqual(request.headers['authorization'], 'Basic ' + base64.b64encode(b'client:secret-for-test').decode())
            return httpx.Response(200, json={'access_token':'new','refresh_token':'rotated','token_type':'bearer','expires_in':500})
        self.assertEqual(get_access_token(db, 'client', encrypted, key_file=self.key, encrypted_client_secret=True,
                                          transport=httpx.MockTransport(handler), now=100), 'new')
        wrong = self.root / 'wrong-key'
        create_key(wrong)
        with self.assertRaises(ValueError):
            load_encrypted_client_secret(encrypted, key_file=wrong)
        with self.assertRaises(FileExistsError):
            create_encrypted_client_secret(encrypted, 'another', key_file=self.key)
        with self.assertRaises(ValueError):
            get_access_token(db, 'client', encrypted, encrypted_client_secret=True, now=100)
        data = bytearray(encrypted.read_bytes())
        data[len(data) // 2] ^= 1
        encrypted.write_bytes(data)
        with self.assertRaises(ValueError):
            load_encrypted_client_secret(encrypted, key_file=self.key)

    def test_existing_client_secret_can_be_copied_without_plaintext_or_overwrite(self):
        encrypted = self.root / 'client-secret.enc'
        self.secret.chmod(0o600)
        before = self.secret.read_bytes()
        encrypt_copy(self.secret, encrypted, self.key)
        self.assertEqual(self.secret.read_bytes(), before)
        self.assertNotIn(before, encrypted.read_bytes())
        self.assertEqual(load_encrypted_client_secret(encrypted, key_file=self.key), before.decode())
        with self.assertRaises(FileExistsError):
            encrypt_copy(self.secret, encrypted, self.key)
        link = self.root / 'secret-link'
        link.symlink_to(self.secret)
        with self.assertRaises(OSError):
            encrypt_copy(link, self.root / 'another.enc', self.key)

    def test_explicit_plaintext_recovery_requires_valid_key_and_never_overwrites(self):
        encrypted = self.root / 'client-secret.enc'
        create_encrypted_client_secret(encrypted, 'secret-for-recovery', key_file=self.key)
        self.secret.unlink()
        wrong = self.root / 'wrong-key'
        create_key(wrong)
        with self.assertRaises(ValueError):
            restore_copy(encrypted, self.secret, wrong)
        self.assertFalse(self.secret.exists())
        restore_copy(encrypted, self.secret, self.key)
        self.assertEqual(self.secret.read_text(), 'secret-for-recovery\n')
        self.assertEqual(self.secret.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            restore_copy(encrypted, self.secret, self.key)
        self.assertEqual(self.secret.read_text(), 'secret-for-recovery\n')

    def test_recovery_cli_requires_explicit_plaintext_acknowledgement(self):
        encrypted = self.root / 'client-secret.enc'
        self.secret.unlink()
        create_encrypted_client_secret(encrypted, 'secret-for-cli-test', key_file=self.key)
        cli = Path(__file__).resolve().parents[1] / 'restore_client_secret.py'
        command = [sys.executable, str(cli), '--source', str(encrypted), '--destination', str(self.secret),
                   '--key-file', str(self.key)]
        denied = subprocess.run(command, capture_output=True, check=False)
        self.assertNotEqual(denied.returncode, 0)
        self.assertFalse(self.secret.exists())
        accepted = subprocess.run(command + ['--acknowledge-plaintext'], capture_output=True, check=False)
        self.assertEqual(accepted.returncode, 0)
        self.assertNotIn(b'secret-for-cli-test', accepted.stdout + accepted.stderr)
        self.assertEqual(self.secret.read_text(), 'secret-for-cli-test\n')

    def test_imap_and_smtp_use_encrypted_client_secret_for_refresh(self):
        db = self.root / 'token.sqlite'
        encrypted = self.root / 'client-secret.enc'
        create_encrypted_client_secret(encrypted, 'synthetic-secret', key_file=self.key)
        initialize_store(db, {'access_token':'valid', 'refresh_token':'refresh',
                              'expires_at':int(time.time()) + 3600}, key_file=self.key)
        account = {'email':'owner@example.test', 'auth_type':'oauth_refresh', 'client_id':'client',
                   'token_store_file':str(db), 'client_secret_file':str(encrypted),
                   'token_encryption_key_file':str(self.key), 'client_secret_encrypted':True}
        client = MagicMock()
        with patch('mail_backend.imaplib.IMAP4_SSL', return_value=client):
            with Mail({'personal':account}).connect('personal'):
                self.assertIn(b'Bearer valid', client.authenticate.call_args.args[1](None))
        smtp = MagicMock()
        smtp.docmd.return_value = (235, b'ok')
        smtp.sendmail.return_value = {}
        message, envelope = compose_message('owner@example.test', ['recipient@example.test'], 'Test', 'Text')
        self.assertEqual(deliver(account, message, envelope, smtp_factory=lambda *a, **k: smtp)['accepted_count'], 1)

    def test_encrypted_secret_and_token_restore_then_refresh(self):
        db = self.root / 'token.sqlite'
        encrypted = self.root / 'client-secret.enc'
        create_encrypted_client_secret(encrypted, 'secret-for-restore', key_file=self.key)
        initialize_store(db, {'access_token':'expired', 'refresh_token':'refresh-for-restore',
                              'expires_at':1}, key_file=self.key)
        restored = self.root / 'restored'
        restored.mkdir(mode=0o700)
        for source in (db, encrypted, self.key):
            shutil.copyfile(source, restored / source.name)
            (restored / source.name).chmod(0o600)
        def handler(request):
            expected = base64.b64encode(b'client:secret-for-restore').decode()
            self.assertEqual(request.headers['authorization'], 'Basic ' + expected)
            self.assertIn(b'refresh_token=refresh-for-restore', request.content)
            return httpx.Response(200, json={'access_token':'restored-access', 'refresh_token':'rotated',
                                            'token_type':'bearer', 'expires_in':500})
        result = get_access_token(restored / db.name, 'client', restored / encrypted.name,
                                  key_file=restored / self.key.name, encrypted_client_secret=True,
                                  transport=httpx.MockTransport(handler), now=100)
        self.assertEqual(result, 'restored-access')
        self.assertNotIn(b'secret-for-restore', (restored / encrypted.name).read_bytes())
        self.assertNotIn(b'restored-access', (restored / db.name).read_bytes())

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
        with closing(sqlite3.connect(original, isolation_level=None)) as db:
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
