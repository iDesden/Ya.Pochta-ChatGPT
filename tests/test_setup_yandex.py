import json
import os
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from setup_yandex import configure_mailbox

@unittest.skipUnless(os.name == 'posix', 'Private-file setup is supported on POSIX only')
class SetupWizardTests(unittest.TestCase):
    def test_interactive_flow_creates_private_files_without_printing_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'account'; output=[]; calls=[]
            def fake_exchange(client_id, secret, code, verifier):
                calls.append((client_id,secret,code,verifier))
                return {'access_token':'ACCESS_PRIVATE','refresh_token':'REFRESH_PRIVATE','expires_at':100}
            config=configure_mailbox(destination=dest,username='test@example.test',client_id='test-client',
                client_secret='CLIENT_PRIVATE',code_reader=lambda prompt:'CODE_PRIVATE',display=output.append,exchange=fake_exchange)
            self.assertEqual(config, dest/'accounts.json')
            record=json.loads(config.read_text(encoding='utf-8'))['personal']
            self.assertEqual(record['auth_type'],'oauth_refresh')
            self.assertEqual(record['email'],'test@example.test')
            for path in (dest/'client-secret', dest/'tokens.sqlite', dest/'accounts.json'):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
            text='\n'.join(output)
            for secret in ('CLIENT_PRIVATE','CODE_PRIVATE','ACCESS_PRIVATE','REFRESH_PRIVATE',calls[0][3]): self.assertNotIn(secret,text)
            self.assertIn('oauth.yandex.ru/authorize',text)

    def test_existing_directory_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'existing'; dest.mkdir(); marker=dest/'keep'; marker.write_text('keep')
            with self.assertRaises(ValueError):
                configure_mailbox(destination=dest,username='test@example.test',client_id='client',client_secret='secret',code_reader=lambda p:'code',display=lambda x:None)
            self.assertEqual(marker.read_text(),'keep')

    def test_invalid_confirmation_does_not_create_directory(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'new'
            with self.assertRaises(ValueError):
                configure_mailbox(destination=dest,username='test@example.test',client_id='client',client_secret='secret',code_reader=lambda p:'bad code!',display=lambda x:None)
            self.assertFalse(dest.exists())

    def test_refuses_credentials_inside_source_tree(self):
        dest=Path(__file__).resolve().parent.parent/'test-credentials-must-not-be-created'
        with self.assertRaises(ValueError):
            configure_mailbox(destination=dest,username='test@example.test',client_id='client',client_secret='secret',code_reader=lambda p:'code',display=lambda x:None)
        self.assertFalse(dest.exists())

    def test_explicit_full_mode_requests_imap_and_smtp(self):
        with tempfile.TemporaryDirectory() as d:
            output=[]
            def fake_exchange(*args):
                return {'access_token':'a','refresh_token':'r','expires_at':100}
            configure_mailbox(destination=Path(d)/'account', username='test@example.test',
                              client_id='client', client_secret='secret', access='full',
                              code_reader=lambda prompt:'code', display=output.append, exchange=fake_exchange)
            url=next(x for x in output if x.startswith('https://oauth.yandex.ru/authorize?'))
            scopes=parse_qs(urlparse(url).query)['scope'][0].split()
            self.assertEqual(scopes,['mail:imap_full','mail:smtp'])

if __name__ == '__main__': unittest.main()
