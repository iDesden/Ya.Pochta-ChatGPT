import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from combine_accounts import combine
from mail_backend import load_accounts
from create_token_key import create_key
from yandex_token import create_encrypted_client_secret, load_encrypted_client_secret


@unittest.skipUnless(os.name == 'posix', 'Private POSIX permissions required')
class CombineAccountsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.first = self.create_account('first')
        self.second = self.create_account('second')
        self.output_dir = self.root / 'combined'; self.output_dir.mkdir(mode=0o700)
        self.output = self.output_dir / 'accounts.json'

    def create_account(self, name):
        root = self.root / name; root.mkdir(mode=0o700)
        for filename, secret in [('tokens.sqlite','fake-token-value'),('client-secret','fake-secret-value')]:
            path = root / filename; path.write_text(secret); path.chmod(0o600)
        config = {'personal':{'email':name+'@example.test','auth_type':'oauth_refresh',
                              'token_store_file':str(root/'tokens.sqlite'), 'client_id':'fake-client',
                              'client_secret_file':str(root/'client-secret')}}
        path = root / 'accounts.json'; path.write_text(json.dumps(config)); path.chmod(0o600)
        return path

    def test_two_accounts_produce_private_config_without_secrets(self):
        self.assertEqual(combine([('work',self.first),('private',self.second)],self.output),2)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode),0o600)
        self.assertEqual(set(load_accounts(self.output)),{'work','private'})
        text = self.output.read_text()
        self.assertNotIn('fake-token-value',text)
        self.assertNotIn('fake-secret-value',text)

    def test_does_not_overwrite_or_duplicate(self):
        self.output.write_text('leave intact'); self.output.chmod(0o600)
        with self.assertRaises(FileExistsError): combine([('a',self.first)],self.output)
        self.assertEqual(self.output.read_text(),'leave intact')
        other = self.output_dir / 'other.json'
        with self.assertRaises(ValueError): combine([('a',self.first),('a',self.second)],other)
        with self.assertRaises(ValueError): combine([('a',self.first),('b',self.first)],other)
        self.assertFalse(other.exists())

    def test_encrypted_account_preserves_key_reference_and_requires_key(self):
        key = self.root / 'key'
        create_key(key)
        config = json.loads(self.first.read_text())
        config['personal']['token_encryption_key_file'] = str(key)
        self.first.write_text(json.dumps(config))
        self.first.chmod(0o600)
        self.assertEqual(combine([('work',self.first),('private',self.second)],self.output),2)
        self.assertEqual(load_accounts(self.output)['work']['token_encryption_key_file'], str(key))
        key.unlink()
        other = self.output_dir / 'other.json'
        with self.assertRaises(OSError): combine([('work',self.first)],other)
        self.assertFalse(other.exists())

    def test_two_encrypted_client_secrets_stay_separate(self):
        for source, value in ((self.first, 'first-synthetic-secret'), (self.second, 'second-synthetic-secret')):
            key = self.root / (source.parent.name + '-key')
            create_key(key)
            encrypted = source.parent / 'client-secret.enc'
            create_encrypted_client_secret(encrypted, value, key_file=key)
            config = json.loads(source.read_text())
            config['personal'].update({'client_secret_file': str(encrypted),
                                       'client_secret_encrypted': True,
                                       'token_encryption_key_file': str(key)})
            source.write_text(json.dumps(config))
            source.chmod(0o600)
        self.assertEqual(combine([('work',self.first),('private',self.second)],self.output),2)
        accounts = load_accounts(self.output)
        for alias, expected in (('work','first-synthetic-secret'), ('private','second-synthetic-secret')):
            entry = accounts[alias]
            self.assertTrue(entry['client_secret_encrypted'])
            self.assertEqual(load_encrypted_client_secret(entry['client_secret_file'],
                             key_file=entry['token_encryption_key_file']), expected)
        with self.assertRaises(ValueError):
            load_encrypted_client_secret(accounts['work']['client_secret_file'],
                                         key_file=accounts['private']['token_encryption_key_file'])

    def test_rejects_unsafe_permissions_symlink_and_outside_credentials(self):
        config = json.loads(self.first.read_text())
        config['personal']['client_secret_file'] = str(self.second.parent/'client-secret')
        self.first.write_text(json.dumps(config)); self.first.chmod(0o600)
        with self.assertRaises(ValueError): combine([('a',self.first)],self.output)
        self.first.chmod(0o644)
        with self.assertRaises(ValueError): combine([('a',self.first)],self.output)
        link = self.second.parent/'link.json'; link.symlink_to(self.second)
        with self.assertRaises(OSError): combine([('a',link)],self.output)
        self.assertFalse(self.output.exists())
