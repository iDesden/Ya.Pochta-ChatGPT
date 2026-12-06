"""Opt-in test for a disposable local-only Keycloak, never a real realm."""
import base64
import hashlib
import os
import re
import secrets
import unittest
from html import unescape
from urllib.parse import parse_qs, urljoin, urlparse
import httpx
from keycloak_scopes import provision_write_scopes

URL = os.environ.get('MCP_TEST_KEYCLOAK_URL', '')
ENABLED = URL == 'http://127.0.0.1:19091' and os.environ.get('MCP_TEST_KEYCLOAK_ISOLATED') == '1'


@unittest.skipUnless(ENABLED, 'Requires disposable isolated Keycloak on port 19091')
class LiveScopeTests(unittest.TestCase):
    def test_write_scopes_are_optional_and_present_only_when_requested(self):
        realm = 'test-' + secrets.token_hex(8)
        with httpx.Client(base_url=URL, timeout=15, trust_env=False) as admin:
            admin_token = admin.post('/realms/master/protocol/openid-connect/token', data={
                'grant_type':'password', 'client_id':'admin-cli', 'username':'test-admin',
                'password':'temporary-test-password'}).json()['access_token']
            admin.headers['Authorization'] = 'Bearer ' + admin_token
            def expect(response, statuses=(200,201,204)):
                if response.status_code not in statuses:
                    raise AssertionError('Keycloak request failed with HTTP ' + str(response.status_code))
                return response
            expect(admin.post('/admin/realms', json={'realm':realm,'enabled':True,'sslRequired':'none'}))
            try:
                prefix = '/admin/realms/' + realm
                redirect = 'http://127.0.0.1:19092/callback'
                expect(admin.post(prefix + '/clients', json={'clientId':'test-client','publicClient':True,
                    'directAccessGrantsEnabled':False,'standardFlowEnabled':True,'consentRequired':True,
                    'redirectUris':[redirect], 'attributes':{'pkce.code.challenge.method':'S256'}}))
                expect(admin.post(prefix + '/users', json={'username':'fake-user','enabled':True,
                    'email':'fake-user@example.test','emailVerified':True,'firstName':'Fake','lastName':'User',
                    'credentials':[{'type':'password','value':'fake-password','temporary':False}]}))
                provision_write_scopes(admin, realm=realm, client_id='test-client')
                provision_write_scopes(admin, realm=realm, client_id='test-client')
                def token(scopes, wrong_verifier=False):
                    verifier = secrets.token_urlsafe(48)
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
                    state = secrets.token_urlsafe(24)
                    with httpx.Client(base_url=URL, timeout=15, trust_env=False, follow_redirects=False) as client:
                        def local_test_cookies():
                            # The isolated server uses loopback HTTP; production uses HTTPS.
                            # Keep Secure cookies within this test client only so HTTPX can
                            # exercise the OAuth flow without altering server settings.
                            for cookie in client.cookies.jar:
                                cookie.secure = False
                        response = expect(client.get('/realms/' + realm + '/protocol/openid-connect/auth', params={
                            'response_type':'code','client_id':'test-client','redirect_uri':redirect,'scope':scopes,
                            'state':state,'code_challenge':challenge,'code_challenge_method':'S256'}), (200,))
                        match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
                        if not match: raise AssertionError('Login form missing')
                        form_url = urljoin(URL, unescape(match.group(1)))
                        if not form_url.startswith(URL + '/realms/' + realm + '/'): raise AssertionError('Unexpected login URL')
                        local_test_cookies()
                        response = client.post(form_url, data={'username':'fake-user','password':'fake-password','credentialId':''})
                        for _ in range(8):
                            local_test_cookies()
                            if response.status_code in (302, 303):
                                target = urljoin(URL, response.headers['location'])
                                if target.startswith(redirect + '?'): break
                                if not target.startswith(URL + '/realms/' + realm + '/'): raise AssertionError('Unexpected redirect')
                                response = client.get(target)
                            elif response.status_code == 200:
                                match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
                                if not match: raise AssertionError('Consent form missing')
                                form_url = urljoin(URL, unescape(match.group(1)))
                                if not form_url.startswith(URL + '/realms/' + realm + '/'): raise AssertionError('Unexpected consent URL')
                                response = client.post(form_url, data={'accept':'Yes'})
                            else:
                                cookie_info = [(c.name, c.domain, c.secure) for c in client.cookies.jar]
                                raise AssertionError('Unexpected authorization response: HTTP ' + str(response.status_code) + '; cookies=' + repr(cookie_info))
                        else: raise AssertionError('Too many authorization steps')
                        params = parse_qs(urlparse(response.headers['location']).query)
                        if params.get('state') != [state] or len(params.get('code', [])) != 1:
                            raise AssertionError('Authorization callback failed')
                        response = client.post('/realms/' + realm + '/protocol/openid-connect/token', data={
                            'grant_type':'authorization_code','client_id':'test-client','code':params['code'][0],
                            'redirect_uri':redirect,'code_verifier':secrets.token_urlsafe(48) if wrong_verifier else verifier})
                        if wrong_verifier:
                            self.assertEqual(response.status_code, 400)
                            return set()
                        expect(response)
                        return set(response.json()['scope'].split())
                default = token('openid')
                modify = token('openid mail:modify')
                send = token('openid mail:send')
                self.assertNotIn('mail:modify', default)
                self.assertNotIn('mail:send', default)
                self.assertIn('mail:modify', modify)
                self.assertNotIn('mail:send', modify)
                self.assertIn('mail:send', send)
                self.assertNotIn('mail:modify', send)
                token('openid mail:send', wrong_verifier=True)
            finally:
                expect(admin.delete('/admin/realms/' + realm), (204,))
