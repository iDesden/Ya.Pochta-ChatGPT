"""Opt-in end-to-end test against disposable loopback-only HTTPS Keycloak."""
import base64
import hashlib
import json
import os
import re
import secrets
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from html import unescape
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urljoin, urlparse
import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from approval_queue import ApprovalQueue
from approved_actions import ApprovedActions
from keycloak_scopes import provision_write_scopes
from mail_backend import Mail
from server import create_server
from smtp_backend import deliver
from test_write_wire import SMTPHandler, fake_server

URL = os.environ.get('MCP_TEST_IDENTITY_HTTPS', '')
CA_FILE = os.environ.get('MCP_TEST_IDENTITY_CA', '')
ENABLED = URL == 'https://localhost:19443' and os.environ.get('MCP_TEST_IDENTITY_ISOLATED') == '1' and bool(CA_FILE)


@unittest.skipUnless(ENABLED, 'Requires disposable loopback-only HTTPS Keycloak')
class OAuthMCPIntegrationTests(unittest.TestCase):
    def test_scoped_tokens_are_enforced_by_mcp(self):
        realm = 'test-' + secrets.token_hex(8)
        issuer = URL + '/realms/' + realm
        resource = URL + '/mcp'
        redirect = 'https://client.example.test/callback'
        tls = ssl.create_default_context(cafile=CA_FILE)
        with httpx.Client(base_url=URL, timeout=15, verify=tls, follow_redirects=False, trust_env=False) as admin:
            response = admin.post('/realms/master/protocol/openid-connect/token', data={
                'grant_type':'password','client_id':'admin-cli','username':'test-admin','password':'temporary-test-password'})
            self.assertEqual(response.status_code, 200)
            admin.headers['Authorization'] = 'Bearer ' + response.json()['access_token']
            def expect(resp, statuses=(200,201,204)):
                if resp.status_code not in statuses: raise AssertionError('Identity response HTTP ' + str(resp.status_code))
                return resp
            expect(admin.post('/admin/realms', json={'realm':realm,'enabled':True,'sslRequired':'none'}))
            try:
                api = '/admin/realms/' + realm
                expect(admin.post(api+'/client-scopes', json={'name':'mail:read','protocol':'openid-connect',
                    'attributes':{'include.in.token.scope':'true','display.on.consent.screen':'true'}}))
                expect(admin.post(api+'/clients', json={'clientId':'resource-check','publicClient':False,
                    'secret':'temporary-resource-secret','standardFlowEnabled':False,'serviceAccountsEnabled':False}))
                expect(admin.post(api+'/clients', json={'clientId':'test-client','publicClient':True,
                    'standardFlowEnabled':True,'directAccessGrantsEnabled':False,'consentRequired':True,
                    'redirectUris':[redirect], 'attributes':{'pkce.code.challenge.method':'S256'},
                    'protocolMappers':[{'name':'mcp-audience','protocol':'openid-connect','protocolMapper':'oidc-audience-mapper',
                        'config':{'included.custom.audience':resource,'access.token.claim':'true','id.token.claim':'false'}},
                       {'name':'resource-client','protocol':'openid-connect','protocolMapper':'oidc-audience-mapper',
                        'config':{'included.client.audience':'resource-check','access.token.claim':'true','id.token.claim':'false'}}]}))
                clients = expect(admin.get(api+'/clients',params={'clientId':'test-client'})).json()
                client_id = next(x['id'] for x in clients if x['clientId'] == 'test-client')
                scopes = expect(admin.get(api+'/client-scopes')).json()
                read_id = next(x['id'] for x in scopes if x['name'] == 'mail:read')
                expect(admin.put(api+'/clients/'+client_id+'/default-client-scopes/'+read_id))
                provision_write_scopes(admin, realm=realm, client_id='test-client')
                created = expect(admin.post(api+'/users', json={'username':'fake-user','enabled':True,
                    'email':'fake-user@example.test','emailVerified':True,'firstName':'Fake','lastName':'User',
                    'credentials':[{'type':'password','value':'fake-password','temporary':False}]}))
                owner = created.headers['location'].rstrip('/').split('/')[-1]

                def obtain(scopes):
                    verifier = secrets.token_urlsafe(48)
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
                    state = secrets.token_urlsafe(24)
                    with httpx.Client(base_url=URL, timeout=15, verify=tls, trust_env=False, follow_redirects=False) as client:
                        response = expect(client.get('/realms/'+realm+'/protocol/openid-connect/auth',params={
                            'response_type':'code','client_id':'test-client','redirect_uri':redirect,'scope':scopes,
                            'state':state,'code_challenge':challenge,'code_challenge_method':'S256','resource':resource}),(200,))
                        match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
                        if not match: raise AssertionError('Login form missing')
                        form = urljoin(URL, unescape(match.group(1)))
                        if not form.startswith(URL+'/realms/'+realm+'/'): raise AssertionError('Unexpected login URL')
                        response = client.post(form, data={'username':'fake-user','password':'fake-password','credentialId':''})
                        for _ in range(8):
                            if response.status_code in (302,303):
                                target = urljoin(URL,response.headers['location'])
                                if target.startswith(redirect+'?'): break
                                if not target.startswith(URL+'/realms/'+realm+'/'): raise AssertionError('Unexpected redirect')
                                response = client.get(target)
                            elif response.status_code == 200:
                                match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
                                if not match: raise AssertionError('Consent form missing')
                                form = urljoin(URL,unescape(match.group(1)))
                                if not form.startswith(URL+'/realms/'+realm+'/'): raise AssertionError('Unexpected consent URL')
                                response = client.post(form,data={'accept':'Yes'})
                            else: raise AssertionError('OAuth flow failed')
                        else: raise AssertionError('Too many redirects')
                        query = parse_qs(urlparse(response.headers['location']).query)
                        if query.get('state') != [state] or len(query.get('code',[])) != 1:
                            raise AssertionError('Invalid callback')
                        result = expect(client.post('/realms/'+realm+'/protocol/openid-connect/token',data={
                            'grant_type':'authorization_code','client_id':'test-client','code':query['code'][0],
                            'redirect_uri':redirect,'code_verifier':verifier,'resource':resource}))
                        return result.json()['access_token']

                read_token = obtain('openid mail:read')
                send_token = obtain('openid mail:read mail:send')
                modify_token = obtain('openid mail:read mail:modify')
                with tempfile.TemporaryDirectory() as temp:
                    path = Path(temp)
                    (path/'secret').write_text('temporary-resource-secret')
                    (path/'accounts.json').write_text(json.dumps({'test':{'email':'fake@example.test','password_file':'/nonexistent'}}))
                    env = {'OAUTH_ISSUER':issuer,'MCP_RESOURCE_URL':resource,
                           'OAUTH_INTROSPECTION_URL':issuer+'/protocol/openid-connect/token/introspect',
                           'OAUTH_INTROSPECTION_CLIENT_ID':'resource-check','OAUTH_INTROSPECTION_SECRET_FILE':str(path/'secret'),
                           'OAUTH_ALLOWED_SUBJECT':owner,'YANDEX_MCP_CONFIG':str(path/'accounts.json'),
                           'MCP_ENABLE_WRITE':'true','MCP_APPROVAL_ROOT':str(path),'SSL_CERT_FILE':CA_FILE}
                    queue = MagicMock(); queue.submit.return_value = 'a'*64
                    with patch.dict(os.environ,env,clear=True), patch('write_tools.build_queue',return_value=queue):
                        with TestClient(create_server().streamable_http_app(),base_url='http://127.0.0.1:8765') as mcp:
                            headers = {'Accept':'application/json, text/event-stream','Authorization':'Bearer '+read_token}
                            send_action = {'type':'send', 'account':'test', 'to':['to@example.test'],
                                           'cc':[], 'bcc':[], 'subject':'Test', 'body':'Text', 'attachments':[]}
                            call = {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'request_mail_send','arguments':{'action':send_action}}}
                            result = mcp.post('/mcp',json=call,headers=headers)
                            self.assertEqual(result.status_code,200)
                            self.assertTrue(result.json()['result']['isError'])
                            queue.submit.assert_not_called()
                            headers['Authorization'] = 'Bearer '+send_token
                            result = mcp.post('/mcp',json=call,headers=headers)
                            self.assertEqual(result.status_code,200)
                            self.assertFalse(result.json()['result'].get('isError',False))
                            queue.submit.assert_called_once()
                            flag_action = {'type':'set_flag', 'account':'test', 'folder':'INBOX', 'uid':'1',
                                           'uidvalidity':1, 'flag':'flagged', 'enabled':True}
                            change = {'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'request_mail_change','arguments':{'action':flag_action}}}
                            result = mcp.post('/mcp',json=change,headers=headers)
                            self.assertTrue(result.json()['result']['isError'])
                            self.assertEqual(queue.submit.call_count, 1)
                            headers['Authorization'] = 'Bearer '+modify_token
                            result = mcp.post('/mcp',json=change,headers=headers)
                            self.assertFalse(result.json()['result'].get('isError',False))
                            self.assertEqual(queue.submit.call_count, 2)
                            headers['Authorization'] = 'Bearer invalid-test-token'
                            result = mcp.post('/mcp',json=call,headers=headers)
                            self.assertEqual(result.status_code, 401)
                            self.assertEqual(queue.submit.call_count, 2)

                    # Full path with real test OAuth and a fake SMTP server.
                    # File ownership is simulated here; separate tests exercise real UIDs.
                    with fake_server(SMTPHandler) as smtp:
                        pending, approved = path/'pending', path/'approved'
                        pending.mkdir(mode=0o700); approved.mkdir(mode=0o750)
                        key = Ed25519PrivateKey.generate()
                        private = path/'owner-private.pem'
                        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
                        private.chmod(0o600)
                        mail_token = path/'mail-token'; mail_token.write_text('fake-mail-token')
                        accounts = {'test':{'email':'fake@example.test','auth_type':'oauth','oauth_token_file':str(mail_token)}}
                        (path/'accounts.json').write_text(json.dumps(accounts))
                        def fake_delivery(account, message, envelope):
                            def factory(_host, _port, *, timeout, context):
                                return smtplib.SMTP('127.0.0.1',smtp.server_address[1],timeout=timeout)
                            return deliver(account,message,envelope,smtp_factory=factory)
                        from approval_guard import initialize_replay_db
                        initialize_replay_db(path / 'used.sqlite')
                        executor = ApprovedActions(Mail(accounts), owner=owner, public_key=key.public_key(),
                                                   replay_db=str(path/'used.sqlite'), delivery=fake_delivery)
                        original_lstat = Path.lstat
                        def test_lstat(item):
                            info = original_lstat(item)
                            if item == approved: return SimpleNamespace(st_mode=info.st_mode,st_uid=info.st_uid+1)
                            return info
                        with patch.object(Path,'lstat',test_lstat):
                            real_queue = ApprovalQueue(pending,approved,executor)
                        real_queue.approver_owner = os.geteuid()
                        action = {'type':'send','account':'test','to':['to@example.test'],'cc':[],
                                  'bcc':['hidden@example.test'],'subject':'Test','body':'Text','attachments':[]}
                        def rpc(name,args,identifier):
                            return {'jsonrpc':'2.0','id':identifier,'method':'tools/call','params':{'name':name,'arguments':args}}
                        with patch.dict(os.environ,env,clear=True), patch('write_tools.build_queue',return_value=real_queue):
                            with TestClient(create_server().streamable_http_app(),base_url='http://127.0.0.1:8765') as mcp:
                                headers = {'Accept':'application/json, text/event-stream','Authorization':'Bearer '+send_token}
                                prepared = mcp.post('/mcp',json=rpc('request_mail_send',{'action':action},3),headers=headers).json()['result']
                                self.assertFalse(prepared.get('isError',False))
                                request_id = json.loads(prepared['content'][0]['text'])['request_id']
                                denied = mcp.post('/mcp',json=rpc('execute_mail_send',{'request_id':request_id},4),headers=headers).json()['result']
                                self.assertTrue(denied['isError'])
                                self.assertEqual(smtp.recipients,[])
                                master, slave = os.openpty()
                                try:
                                    process = subprocess.Popen([sys.executable,str(Path(__file__).resolve().parents[1]/'approval_issue.py'),
                                        '--action',str(pending/(request_id+'.json')),'--key',str(private),'--owner',owner,
                                        '--output',str(approved/(request_id+'.json')),'--service-uid',str(os.geteuid())],
                                        stdin=slave,stdout=slave,stderr=slave,close_fds=True)
                                    os.close(slave); slave = None
                                    os.write(master,b'APPROVE\n')
                                    self.assertEqual(process.wait(timeout=10),0)
                                finally:
                                    if slave is not None: os.close(slave)
                                    os.close(master)
                                headers['Authorization'] = 'Bearer '+read_token
                                denied = mcp.post('/mcp',json=rpc('execute_mail_send',{'request_id':request_id},5),headers=headers).json()['result']
                                self.assertTrue(denied['isError'])
                                self.assertEqual(smtp.recipients,[])
                                headers['Authorization'] = 'Bearer '+send_token
                                delivered = mcp.post('/mcp',json=rpc('execute_mail_send',{'request_id':request_id},6),headers=headers).json()['result']
                                self.assertFalse(delivered.get('isError',False))
                                replay = mcp.post('/mcp',json=rpc('execute_mail_send',{'request_id':request_id},7),headers=headers).json()['result']
                                self.assertTrue(replay['isError'])
                                self.assertEqual(len(smtp.recipients),2)
                                self.assertNotIn(b'hidden@example.test',smtp.message)
                    if os.environ.get('MCP_STAGE_ISOLATED') == '1':
                        from staged_deployment import run_staged_check
                        run_staged_check(issuer=issuer, resource=resource, owner=owner,
                                         read_token=read_token, send_token=send_token, ca_file=CA_FILE)
            finally:
                expect(admin.delete('/admin/realms/'+realm),(204,))
