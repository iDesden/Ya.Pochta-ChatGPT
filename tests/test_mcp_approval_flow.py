"""Offline MCP -> terminal approval -> fake SMTP integration test."""
import json
import os
import smtplib
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server.auth.provider import AccessToken
from starlette.testclient import TestClient
from approval_queue import ApprovalQueue
from approved_actions import ApprovedActions
from mail_backend import Mail
from server import create_server
from smtp_backend import deliver
from test_write_wire import SMTPHandler, fake_server


@unittest.skipUnless(os.name == 'posix', 'Requires POSIX terminal and file permissions')
class MCPApprovalFlowTests(unittest.TestCase):
    def test_request_review_send_and_replay_denial(self):
        with tempfile.TemporaryDirectory() as tmp, fake_server(SMTPHandler) as smtp:
            root = Path(tmp)
            pending, approved = root / 'pending', root / 'approved'
            pending.mkdir(mode=0o700); approved.mkdir(mode=0o750)
            key = Ed25519PrivateKey.generate()
            private = root / 'owner-private.pem'
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            private.chmod(0o600)
            secret = root / 'introspection-secret'; secret.write_text('fake-secret')
            mail_token = root / 'mail-token'; mail_token.write_text('fake-token')
            accounts = {'personal': {'email':'sender@example.test','auth_type':'oauth','oauth_token_file':str(mail_token)}}
            (root / 'accounts.json').write_text(json.dumps(accounts))
            env = {'OAUTH_ISSUER':'https://identity.example.test/', 'MCP_RESOURCE_URL':'https://mcp.example.test/mcp',
                   'OAUTH_INTROSPECTION_URL':'https://identity.example.test/introspect', 'OAUTH_INTROSPECTION_CLIENT_ID':'test-client',
                   'OAUTH_INTROSPECTION_SECRET_FILE':str(secret), 'OAUTH_ALLOWED_SUBJECT':'owner',
                   'YANDEX_MCP_CONFIG':str(root / 'accounts.json'), 'MCP_ENABLE_WRITE':'true', 'MCP_APPROVAL_ROOT':str(root)}
            class Verifier:
                async def verify_token(self, token):
                    scopes = ['mail:read'] + (['mail:send'] if token == 'sender' else []) + (['mail:modify'] if token == 'editor' else [])
                    return AccessToken(token=token, client_id='test', scopes=scopes, expires_at=int(time.time())+600,
                                       resource=env['MCP_RESOURCE_URL'], subject='owner')
            def fake_delivery(account, message, envelope):
                def factory(_host, _port, *, timeout, context):
                    return smtplib.SMTP('127.0.0.1', smtp.server_address[1], timeout=timeout)
                return deliver(account, message, envelope, smtp_factory=factory)
            from approval_guard import initialize_replay_db
            initialize_replay_db(root / 'used.sqlite')
            executor = ApprovedActions(Mail(accounts), owner='owner', public_key=key.public_key(),
                                       replay_db=str(root / 'used.sqlite'), delivery=fake_delivery)
            original_lstat = Path.lstat
            def fake_lstat(path):
                info = original_lstat(path)
                if path == approved:
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1)
                return info
            # File ownership is simulated here; another test exercises separate UIDs.
            with patch.object(Path, 'lstat', fake_lstat):
                queue = ApprovalQueue(pending, approved, executor)
            queue.approver_owner = os.geteuid()
            action = {'type':'send','account':'personal','to':['to@example.test'],'cc':[],
                      'bcc':['hidden@example.test'],'subject':'Test','body':'Text','attachments':[]}
            headers = {'Accept':'application/json, text/event-stream','Authorization':'Bearer sender'}
            def rpc(name, args, request_id):
                return {'jsonrpc':'2.0','id':request_id,'method':'tools/call','params':{'name':name,'arguments':args}}
            with patch.dict(os.environ, env, clear=True), patch('server.IntrospectionVerifier', return_value=Verifier()), patch('write_tools.build_queue', return_value=queue):
                with TestClient(create_server().streamable_http_app(), base_url='http://127.0.0.1:8765') as client:
                    invalid = {'type':'save_reply_draft','account':'personal','folder':'Drafts',
                               'to':['to@example.test'],'cc':[],'bcc':[],'original_subject':'Test',
                               'original_message_id':'<test@example.test>','references':'',
                               'body':'synthetic-private-body','attachments':[]}
                    editor_headers = headers | {'Authorization':'Bearer editor'}
                    response = client.post('/mcp', json=rpc('request_mail_change', {'action':invalid}, 0), headers=editor_headers)
                    result = response.json()['result']
                    self.assertTrue(result.get('isError', False))
                    self.assertIn('reference fields must be lists', result['content'][0]['text'])
                    self.assertNotIn('synthetic-private-body', response.text)
                    self.assertEqual(list(pending.iterdir()), [])
                    result = client.post('/mcp', json=rpc('request_mail_send', {'action':action}, 1), headers=headers).json()['result']
                    self.assertFalse(result.get('isError', False))
                    request_id = json.loads(result['content'][0]['text'])['request_id']
                    result = client.post('/mcp', json=rpc('get_mail_send_approval_status', {'request_id':request_id}, 10), headers=headers).json()['result']
                    self.assertEqual(json.loads(result['content'][0]['text'])['status'],'awaiting_owner_approval')
                    result = client.post('/mcp', json=rpc('get_mail_send_approval_status', {'request_id':request_id}, 13), headers=editor_headers).json()['result']
                    self.assertTrue(result.get('isError', False))
                    result = client.post('/mcp', json=rpc('execute_mail_send', {'request_id':request_id}, 2), headers=headers).json()['result']
                    self.assertTrue(result.get('isError', False))
                    self.assertEqual(smtp.recipients, [])
                    master, slave = os.openpty()
                    try:
                        process = subprocess.Popen([sys.executable, str(Path(__file__).resolve().parents[1] / 'approval_issue.py'),
                            '--action', str(pending / (request_id + '.json')), '--key', str(private), '--owner', 'owner',
                            '--output', str(approved / (request_id + '.json')), '--service-uid', str(os.geteuid())],
                            stdin=slave, stdout=slave, stderr=slave, close_fds=True)
                        os.close(slave); slave = None
                        os.write(master, b'APPROVE\n')
                        self.assertEqual(process.wait(timeout=10), 0)
                    finally:
                        if slave is not None: os.close(slave)
                        os.close(master)
                    result = client.post('/mcp', json=rpc('get_mail_send_approval_status', {'request_id':request_id}, 11), headers=headers).json()['result']
                    self.assertEqual(json.loads(result['content'][0]['text'])['status'],'approved')
                    self.assertNotIn('hidden@example.test', str(result))
                    result = client.post('/mcp', json=rpc('execute_mail_send', {'request_id':request_id}, 3), headers=headers).json()['result']
                    self.assertFalse(result.get('isError', False))
                    result = client.post('/mcp', json=rpc('get_mail_send_approval_status', {'request_id':request_id}, 12), headers=headers).json()['result']
                    self.assertEqual(json.loads(result['content'][0]['text'])['status'],'consumed')
                    result = client.post('/mcp', json=rpc('execute_mail_send', {'request_id':request_id}, 4), headers=headers).json()['result']
                    self.assertTrue(result.get('isError', False))
                    self.assertEqual(len(smtp.recipients), 2)
                    self.assertNotIn(b'hidden@example.test', smtp.message)


if __name__ == '__main__': unittest.main()
