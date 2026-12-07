import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from starlette.testclient import TestClient
from mcp.server.auth.provider import AccessToken
from server import create_server, PrivateFastMCP


class ValidationPrivacyTests(unittest.IsolatedAsyncioTestCase):
    async def test_output_validation_failure_does_not_claim_action_was_not_executed(self):
        server = PrivateFastMCP('validation-test')
        calls = []
        @server.tool()
        def action() -> int:
            calls.append(1)
            return 'SYNTHETIC_PRIVATE_RESULT'
        with self.assertRaisesRegex(ValueError, 'check action status before retrying') as error:
            await server.call_tool('action', {})
        self.assertEqual(calls, [1])
        self.assertNotIn('SYNTHETIC_PRIVATE_RESULT', str(error.exception))

class HTTPTests(unittest.TestCase):
    def test_read_tools_hide_provider_details_but_keep_safe_validation_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / 'secret').write_text('test-secret')
            (p / 'accounts.json').write_text(json.dumps({'owner': {'email':'test@example.test', 'password_file':'/fake'}}))
            env = {'OAUTH_ISSUER':'https://identity.example.test/', 'MCP_RESOURCE_URL':'https://mcp.example.test/mcp',
                   'OAUTH_INTROSPECTION_URL':'https://identity.example.test/introspect', 'OAUTH_INTROSPECTION_CLIENT_ID':'test-client',
                   'OAUTH_INTROSPECTION_SECRET_FILE':str(p/'secret'), 'OAUTH_ALLOWED_SUBJECT':'owner',
                   'YANDEX_MCP_CONFIG':str(p/'accounts.json')}
            class FakeVerifier:
                async def verify_token(self, token):
                    return AccessToken(token=token,client_id='test',scopes=['mail:read'],expires_at=int(time.time())+600,
                                       resource=env['MCP_RESOURCE_URL'],subject='owner')
            with patch.dict(os.environ,env,clear=True), patch('server.IntrospectionVerifier',return_value=FakeVerifier()):
                with TestClient(create_server().streamable_http_app(),base_url='http://127.0.0.1:8765') as client:
                    headers={'Accept':'application/json, text/event-stream','Authorization':'Bearer test-token'}
                    call={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'list_folders','arguments':{'account':'owner'}}}
                    for error in (OSError('private-provider-data'), ValueError('private-value-error')):
                        with self.subTest(error=type(error).__name__), patch('server.Mail.folders',side_effect=error):
                            result=client.post('/mcp',json=call,headers=headers).json()['result']
                            self.assertTrue(result['isError'])
                            self.assertNotIn('private-',json.dumps(result))
                    with patch('server.Mail.folders',side_effect=ValueError('Mailbox UIDVALIDITY changed; search again')):
                        result=client.post('/mcp',json=call,headers=headers).json()['result']
                        self.assertTrue(result['isError'])
                        self.assertIn('UIDVALIDITY changed',json.dumps(result))
                    message_args={'account':'owner','folder':'INBOX','uid':'1','uidvalidity':1}
                    for tool, method, args in (
                        ('search_messages','search',{'account':'owner'}),
                        ('read_message','read',message_args),
                        ('get_message_metadata','metadata',message_args),
                        ('get_forward_reference','forward_reference',message_args),
                        ('get_attachment','attachment',dict(message_args,index=0)),
                    ):
                        with self.subTest(tool=tool), patch('server.Mail.'+method,side_effect=OSError('private-provider-data')):
                            call['params']={'name':tool,'arguments':args}
                            result=client.post('/mcp',json=call,headers=headers).json()['result']
                            self.assertTrue(result['isError'])
                            self.assertNotIn('private-provider-data',json.dumps(result))

    def test_two_accounts_are_listed_through_authenticated_mcp(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p/'secret').write_text('test-secret')
            (p/'accounts.json').write_text(json.dumps({
                'first': {'email':'first@example.test','password_file':'/fake/first'},
                'second': {'email':'second@example.test','password_file':'/fake/second'}}))
            env = {'OAUTH_ISSUER':'https://identity.example.test/', 'MCP_RESOURCE_URL':'https://mcp.example.test/mcp',
                   'OAUTH_INTROSPECTION_URL':'https://identity.example.test/introspect', 'OAUTH_INTROSPECTION_CLIENT_ID':'test-client',
                   'OAUTH_INTROSPECTION_SECRET_FILE':str(p/'secret'), 'OAUTH_ALLOWED_SUBJECT':'owner',
                   'YANDEX_MCP_CONFIG':str(p/'accounts.json')}
            class FakeVerifier:
                async def verify_token(self, token):
                    return AccessToken(token=token,client_id='test',scopes=['mail:read'],expires_at=int(time.time())+600,
                                       resource=env['MCP_RESOURCE_URL'],subject='owner')
            with patch.dict(os.environ,env,clear=True), patch('server.IntrospectionVerifier',return_value=FakeVerifier()):
                with TestClient(create_server().streamable_http_app(),base_url='http://127.0.0.1:8765') as client:
                    headers={'Accept':'application/json, text/event-stream','Authorization':'Bearer test-token'}
                    call={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'list_accounts','arguments':{}}}
                    result=client.post('/mcp',json=call,headers=headers).json()['result']
                    self.assertFalse(result.get('isError',False))
                    self.assertEqual({item['text'] for item in result['content'] if item['type']=='text'}, {'first','second'})

    def test_auth_gate_metadata_and_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / 'secret').write_text('test-secret', encoding='utf-8')
            (p / 'password').write_text('test-mail-password', encoding='utf-8')
            (p / 'accounts.json').write_text(json.dumps({'owner': {'email':'test@example.test', 'password_file':str(p / 'password')}}), encoding='utf-8')
            env = {'OAUTH_ISSUER':'https://identity.example.test/', 'MCP_RESOURCE_URL':'https://mcp.example.test/mcp', 'OAUTH_INTROSPECTION_URL':'https://identity.example.test/introspect', 'OAUTH_INTROSPECTION_CLIENT_ID':'test-client', 'OAUTH_INTROSPECTION_SECRET_FILE':str(p / 'secret'), 'OAUTH_ALLOWED_SUBJECT':'owner', 'YANDEX_MCP_CONFIG':str(p / 'accounts.json')}
            class FakeVerifier:
                async def verify_token(self, token):
                    if token != 'valid': return None
                    return AccessToken(token=token, client_id='test', scopes=['mail:read'], expires_at=int(time.time())+600, resource=env['MCP_RESOURCE_URL'], subject='owner')
            with patch.dict(os.environ, env, clear=True), patch('server.IntrospectionVerifier', return_value=FakeVerifier()):
                app = create_server().streamable_http_app()
                with TestClient(app, base_url='http://127.0.0.1:8765') as client:
                    payload = {'jsonrpc':'2.0','id':1,'method':'tools/list'}
                    headers = {'Accept':'application/json, text/event-stream'}
                    response = client.post('/mcp', json=payload, headers=headers)
                    self.assertEqual(response.status_code, 401)
                    self.assertIn('resource_metadata=', response.headers['www-authenticate'])
                    metadata = client.get('/.well-known/oauth-protected-resource/mcp')
                    self.assertEqual(metadata.status_code, 200)
                    self.assertEqual(metadata.json()['resource'], env['MCP_RESOURCE_URL'])
                    self.assertEqual(metadata.json()['authorization_servers'], [env['OAUTH_ISSUER']])
                    headers['Authorization'] = 'Bearer valid'
                    response = client.post('/mcp', json=payload, headers=headers)
                    self.assertEqual(response.status_code, 200, response.text)
                    tools = response.json()['result']['tools']
                    self.assertEqual(len(tools), 7)
                    self.assertTrue(all(tool.get('_meta', {}).get('securitySchemes') for tool in tools))
                    with self.assertLogs('mail.audit', level='INFO') as captured:
                        response = client.post('/mcp', json={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'list_accounts','arguments':{}}}, headers=headers)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(json.loads(captured.records[0].getMessage())['tool'], 'list_accounts')

    def test_write_tools_are_opt_in_and_enforce_separate_scopes(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / 'secret').write_text('test-secret')
            (p / 'accounts.json').write_text(json.dumps({'owner': {'email':'test@example.test', 'password_file':'/fake'}}))
            env = {'OAUTH_ISSUER':'https://identity.example.test/', 'MCP_RESOURCE_URL':'https://mcp.example.test/mcp',
                   'OAUTH_INTROSPECTION_URL':'https://identity.example.test/introspect', 'OAUTH_INTROSPECTION_CLIENT_ID':'test-client',
                   'OAUTH_INTROSPECTION_SECRET_FILE':str(p / 'secret'), 'OAUTH_ALLOWED_SUBJECT':'owner',
                   'YANDEX_MCP_CONFIG':str(p / 'accounts.json'), 'MCP_ENABLE_WRITE':'true', 'MCP_APPROVAL_ROOT':str(p)}
            class FakeVerifier:
                async def verify_token(self, token):
                    scopes = ['mail:read'] + (['mail:send'] if token == 'sender' else [])
                    return AccessToken(token=token, client_id='test', scopes=scopes, expires_at=int(time.time())+600,
                                       resource=env['MCP_RESOURCE_URL'], subject='owner')
            queue = MagicMock()
            queue.submit.return_value = 'a' * 64
            with patch.dict(os.environ, env, clear=True), patch('server.IntrospectionVerifier', return_value=FakeVerifier()), patch('write_tools.build_queue', return_value=queue):
                with TestClient(create_server().streamable_http_app(), base_url='http://127.0.0.1:8765') as client:
                    headers = {'Accept':'application/json, text/event-stream', 'Authorization':'Bearer reader'}
                    payload = {'jsonrpc':'2.0','id':1,'method':'tools/list'}
                    tools = client.post('/mcp', json=payload, headers=headers).json()['result']['tools']
                    names = {tool['name'] for tool in tools}
                    self.assertIn('request_mail_send', names)
                    self.assertIn('execute_mail_change', names)
                    send_tool = next(tool for tool in tools if tool['name'] == 'request_mail_send')
                    self.assertFalse(send_tool['annotations']['readOnlyHint'])
                    self.assertIn('mail:send', send_tool['_meta']['securitySchemes'][0]['scopes'])
                    action = {'type':'send', 'account':'owner', 'to':['recipient@example.test'],
                              'cc':[], 'bcc':[], 'subject':'Test', 'body':'Test', 'attachments':[]}
                    call = {'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'request_mail_send','arguments':{'action':action}}}
                    self.assertTrue(client.post('/mcp', json=call, headers=headers).json()['result']['isError'])
                    queue.submit.assert_not_called()
                    headers['Authorization'] = 'Bearer sender'
                    invalid_type = {'jsonrpc':'2.0','id':5,'method':'tools/call','params':{'name':'request_mail_send',
                                    'arguments':{'action':'SYNTHETIC_PRIVATE_INPUT'}}}
                    with self.assertLogs(level='INFO') as captured:
                        malformed_result = client.post('/mcp', json=invalid_type, headers=headers).json()['result']
                    self.assertTrue(malformed_result['isError'])
                    self.assertNotIn('SYNTHETIC_PRIVATE_INPUT', json.dumps(malformed_result))
                    self.assertNotIn('SYNTHETIC_PRIVATE_INPUT', '\n'.join(captured.output))
                    queue.submit.assert_not_called()
                    invalid = {'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'request_mail_send',
                               'arguments':{'action':action | {'cc':False}}}}
                    self.assertTrue(client.post('/mcp', json=invalid, headers=headers).json()['result']['isError'])
                    queue.submit.assert_not_called()
                    with self.assertLogs('mail.audit', level='INFO') as captured:
                        result = client.post('/mcp', json=call, headers=headers).json()['result']
                        self.assertFalse(result.get('isError', False))
                        queue.submit.assert_called_once_with(action)
                        queue.execute.side_effect = OSError('private-value-from-provider')
                        run = {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'execute_mail_send','arguments':{'request_id':'a'*64}}}
                        result = client.post('/mcp', json=run, headers=headers).json()['result']
                    events = [json.loads(record.getMessage()) for record in captured.records]
                    self.assertEqual(len(events), 2)
                    self.assertEqual(events[0]['request_ref'], events[1]['request_ref'])
                    self.assertNotIn('a'*64, str(events))
                    self.assertTrue(result['isError'])
                    self.assertNotIn('private-value-from-provider', json.dumps(result))
                    from approval_queue import ApprovalQueueFull
                    queue.submit.side_effect = ApprovalQueueFull('SYNTHETIC_PRIVATE_INTERNAL_DETAIL')
                    result = client.post('/mcp', json=call, headers=headers).json()['result']
                    self.assertTrue(result['isError'])
                    self.assertIn('Approval queue is full', json.dumps(result))
                    self.assertNotIn('SYNTHETIC_PRIVATE_INTERNAL_DETAIL', json.dumps(result))
                    queue.submit.side_effect = None
                    from approval_guard import ApprovalClockRollback
                    queue.execute.side_effect = ApprovalClockRollback('private internal detail')
                    result = client.post('/mcp', json=run, headers=headers).json()['result']
                    self.assertTrue(result['isError'])
                    self.assertIn('Server clock moved backwards', json.dumps(result))
                    self.assertNotIn('private internal detail', json.dumps(result))

if __name__ == '__main__': unittest.main()
