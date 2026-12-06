"""Opt-in test: disposable Keycloak in an isolated loopback namespace only."""
import os
import tempfile
import unittest
from pathlib import Path
import httpx
from setup_identity import provision

URL = os.environ.get('MCP_TEST_SETUP_IDENTITY_URL', '')
ENABLED = URL == 'http://127.0.0.1:19091/auth' and os.environ.get('MCP_TEST_SETUP_IDENTITY_ISOLATED') == '1'


@unittest.skipUnless(ENABLED, 'Requires disposable isolated Keycloak with /auth')
class LiveIdentitySetupTests(unittest.TestCase):
    def test_setup_creates_restricted_realm_without_overwriting_existing_data(self):
        with tempfile.TemporaryDirectory() as root:
            secret = Path(root) / 'resource-secret'
            result = provision(admin_url=URL, public_url='https://mail.example.test', admin_user='test-admin',
                               admin_password='temporary-test-password', secret_file=str(secret), write_scopes=True)
            self.assertTrue(result['configured'])
            with httpx.Client(base_url=URL, trust_env=False, timeout=15) as client:
                response = client.post('/realms/master/protocol/openid-connect/token', data={
                    'grant_type':'password', 'client_id':'admin-cli', 'username':'test-admin',
                    'password':'temporary-test-password'})
                response.raise_for_status()
                client.headers['Authorization'] = 'Bearer ' + response.json()['access_token']
                realm = client.get('/admin/realms/mail').json()
                self.assertFalse(realm['registrationAllowed'])
                self.assertFalse(realm['resetPasswordAllowed'])
                self.assertTrue(realm['bruteForceProtected'])
                clients = client.get('/admin/realms/mail/clients', params={'clientId':'chatgpt-mail'}).json()
                chat = next(x for x in clients if x['clientId'] == 'chatgpt-mail')
                self.assertTrue(chat['consentRequired'])
                self.assertEqual(chat['attributes']['pkce.code.challenge.method'], 'S256')
                scopes = client.get('/admin/realms/mail/clients/'+chat['id']+'/optional-client-scopes').json()
                self.assertTrue({'mail:modify','mail:send'} <= {x['name'] for x in scopes})
            with self.assertRaises(ValueError):
                provision(admin_url=URL, public_url='https://mail.example.test', admin_user='test-admin',
                          admin_password='temporary-test-password', secret_file=str(Path(root) / 'other-secret'))
            self.assertFalse((Path(root) / 'other-secret').exists())


if __name__ == '__main__':
    unittest.main()
