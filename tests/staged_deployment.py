"""Disposable localhost staging with a real MCP process and a fake TLS SMTP."""
import json
import os
import smtplib
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
import httpx
from setup_approval import initialize
from test_write_wire import SMTPHandler


def run_staged_check(*, issuer, resource, owner, read_token, send_token, ca_file):
    if (os.name != 'posix' or os.geteuid() != 0 or os.environ.get('MCP_STAGE_ISOLATED') != '1' or
            issuer.split('/realms/',1)[0] != 'https://localhost:19443' or
            resource != 'https://localhost:19443/mcp' or socket.gethostbyname('smtp.yandex.ru') != '127.0.0.1'):
        raise RuntimeError('Staging isolation requirements not met')
    cert, key = '/testcert/cert.pem', '/testcert/key.pem'
    if ca_file != cert or not Path(key).is_file():
        raise RuntimeError('Missing disposable test TLS files')
    tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_server.load_cert_chain(cert, key)
    class FakeSMTP(socketserver.TCPServer):
        allow_reuse_address = True
        def get_request(self):
            conn, address = super().get_request()
            return tls_server.wrap_socket(conn, server_side=True), address
    with tempfile.TemporaryDirectory() as temp, FakeSMTP(('127.0.0.1',465),SMTPHandler) as smtp:
        root = Path(temp); root.chmod(0o755)
        uid = gid = 10001
        smtp.recipients = []
        thread = threading.Thread(target=smtp.serve_forever,daemon=True); thread.start()
        process = None
        try:
            data = root/'data'; data.mkdir(mode=0o700); os.chown(data,uid,gid)
            account = {'test':{'email':'fake@example.test','auth_type':'oauth','oauth_token_file':str(data/'token')}}
            for name, content in [('accounts.json',json.dumps(account)),('token','fake-token'),('secret','temporary-resource-secret')]:
                path = data/name; path.write_text(content); os.chown(path,uid,gid); path.chmod(0o600)
            approval = initialize(root/'approval',uid,gid)
            env_file = root/'server.env'; env_file.write_text('OAUTH_ALLOWED_SUBJECT='+owner+'\n'); env_file.chmod(0o600)
            env = {'PATH':os.environ.get('PATH','/usr/bin:/bin'),'PYTHONPATH':'/test','SSL_CERT_FILE':ca_file,
                   'OAUTH_ISSUER':issuer,'MCP_RESOURCE_URL':resource,
                   'OAUTH_INTROSPECTION_URL':issuer+'/protocol/openid-connect/token/introspect',
                   'OAUTH_INTROSPECTION_CLIENT_ID':'resource-check','OAUTH_INTROSPECTION_SECRET_FILE':str(data/'secret'),
                   'OAUTH_ALLOWED_SUBJECT':owner,'YANDEX_MCP_CONFIG':str(data/'accounts.json'),
                   'MCP_ENABLE_WRITE':'true','MCP_APPROVAL_ROOT':str(approval),'MCP_PORT':'18765',
                   'PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1'}
            process = subprocess.Popen([sys.executable,'/test/server.py'],cwd='/test',env=env,
                user=uid,group=gid,extra_groups=[],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            tls_client = ssl.create_default_context(cafile=ca_file)
            with httpx.Client(base_url='https://localhost:19443',verify=tls_client,timeout=10,trust_env=False) as mcp:
                for _ in range(50):
                    if process.poll() is not None: raise RuntimeError('Staged MCP failed to start')
                    try:
                        if mcp.get('/mcp').status_code == 401: break
                    except httpx.HTTPError: pass
                    time.sleep(.1)
                else: raise RuntimeError('Staged MCP is not ready')
                action = {'type':'send','account':'test','to':['to@example.test'],'cc':[],
                          'bcc':['hidden@example.test'],'subject':'Test','body':'Text','attachments':[]}
                def rpc(name,args,identifier):
                    return {'jsonrpc':'2.0','id':identifier,'method':'tools/call','params':{'name':name,'arguments':args}}
                headers = {'Accept':'application/json, text/event-stream','Authorization':'Bearer '+send_token}
                def call(name,args,identifier):
                    response = mcp.post('/mcp',json=rpc(name,args,identifier),headers=headers)
                    if response.status_code != 200: raise AssertionError('MCP status '+str(response.status_code))
                    return response.json()['result']
                prepared = call('request_mail_send',{'action':action},1)
                if prepared.get('isError'): raise AssertionError('Could not prepare staged action')
                request_id = json.loads(prepared['content'][0]['text'])['request_id']
                if not call('execute_mail_send',{'request_id':request_id},2).get('isError'):
                    raise AssertionError('Action succeeded before approval')
                if smtp.recipients: raise AssertionError('Mail was sent before approval')
                master, slave = os.openpty()
                try:
                    signer = subprocess.Popen([sys.executable,'/test/approve_mail_action.py','--root',str(approval),
                        '--server-env',str(env_file),'--request-id',request_id],stdin=slave,stdout=slave,stderr=slave,close_fds=True)
                    os.close(slave); slave = None
                    os.write(master,b'APPROVE\n')
                    if signer.wait(timeout=10) != 0: raise AssertionError('Owner approval failed')
                finally:
                    if slave is not None: os.close(slave)
                    os.close(master)
                headers['Authorization'] = 'Bearer '+read_token
                if not call('execute_mail_send',{'request_id':request_id},3).get('isError'):
                    raise AssertionError('Read token executed a write')
                if smtp.recipients: raise AssertionError('Read token sent mail')
                headers['Authorization'] = 'Bearer '+send_token
                if call('execute_mail_send',{'request_id':request_id},4).get('isError'):
                    raise AssertionError('Approved action failed')
                if not call('execute_mail_send',{'request_id':request_id},5).get('isError'):
                    raise AssertionError('Approval replay succeeded')
                if len(smtp.recipients) != 2 or b'hidden@example.test' in smtp.message:
                    raise AssertionError('Fake SMTP envelope or Bcc is incorrect')
        finally:
            if process is not None:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
            smtp.shutdown(); thread.join(timeout=5)
