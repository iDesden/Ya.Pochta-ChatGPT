import json
import os
import tempfile
import unittest
from pathlib import Path

import httpx
from setup_identity import provision, read_identity_env


class IdentitySetupTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'requires root on Linux')
    def test_identity_env_requires_private_regular_file_without_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'identity.env'
            path.write_text('USER=synthetic\nPASSWORD=example\n')
            path.chmod(0o600)
            self.assertEqual(read_identity_env(path)['USER'], 'synthetic')
            path.chmod(0o640)
            with self.assertRaises(ValueError):
                read_identity_env(path)
            path.chmod(0o600)
            path.write_text('USER=one\nUSER=two\n')
            with self.assertRaises(ValueError):
                read_identity_env(path)
            link = Path(d) / 'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                read_identity_env(link)

    def test_fresh_realm_creates_restricted_clients_and_private_secret(self):
        calls = []
        def handler(request):
            calls.append(request)
            path = request.url.path
            if path.endswith('/realms/master/protocol/openid-connect/token'):
                return httpx.Response(200, json={'access_token':'synthetic-admin-token'})
            if path.endswith('/admin/realms/mail') and request.method == 'GET':
                return httpx.Response(404)
            if path.endswith('/admin/realms/mail/client-scopes') and request.method == 'GET':
                return httpx.Response(200, json=[{'name':'mail:read', 'id':'read-scope'}])
            if path.endswith('/admin/realms/mail/clients') and request.method == 'GET':
                return httpx.Response(200, json=[{'clientId':'chatgpt-mail', 'id':'client-id'}])
            return httpx.Response(201 if request.method == 'POST' else 204)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'secret'
            result = provision(admin_url='http://127.0.0.1:18080/auth', public_url='https://mail.example.test',
                               admin_user='admin', admin_password='synthetic', secret_file=str(path),
                               transport=httpx.MockTransport(handler))
            self.assertTrue(result['configured'])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertGreater(len(path.read_text().strip()), 30)
            payloads = [json.loads(c.content) for c in calls if c.method == 'POST' and c.headers.get('content-type') == 'application/json']
            realm = next(x for x in payloads if x.get('realm') == 'mail')
            self.assertFalse(realm['registrationAllowed'])
            self.assertTrue(realm['bruteForceProtected'])
            chat = next(x for x in payloads if x.get('clientId') == 'chatgpt-mail')
            self.assertTrue(chat['consentRequired'])
            self.assertFalse(chat['directAccessGrantsEnabled'])
            self.assertEqual(chat['attributes']['pkce.code.challenge.method'], 'S256')
            self.assertIn('https://chatgpt.com/connector_platform_oauth_redirect', chat['redirectUris'])
            resource = next(x for x in payloads if x.get('clientId') == 'mcp-resource')
            self.assertEqual(resource['secret'], path.read_text().strip())
            with self.assertRaises(ValueError):
                provision(admin_url='http://127.0.0.1:18080/auth', public_url='https://mail.example.test',
                          admin_user='admin', admin_password='synthetic', secret_file=str(path),
                          transport=httpx.MockTransport(handler))

    def test_refuses_remote_admin_and_insecure_public_url_before_creating_secret(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / 'secret')
            for local, public in [('http://example.test/auth', 'https://mail.example.test'),
                                  ('http://127.0.0.1:18080/auth', 'http://mail.example.test')]:
                with self.assertRaises(ValueError):
                    provision(admin_url=local, public_url=public, admin_user='admin',
                              admin_password='synthetic', secret_file=path)
            self.assertFalse(Path(path).exists())


if __name__ == '__main__':
    unittest.main()
