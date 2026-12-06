"""Opt-in test of two accounts against a loopback-only fake TLS IMAP server."""
import base64
import os
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mail_backend import Mail

ENABLED = os.environ.get('MCP_TEST_MULTI_IMAP_ISOLATED') == '1' and os.name == 'posix' and os.geteuid() == 0


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        account = None
        self.wfile.write(b'* OK fake IMAP ready\r\n'); self.wfile.flush()
        while line := self.rfile.readline():
            tag, command = line.split(b' ',1)
            upper = command.upper()
            if upper.startswith(b'CAPABILITY'):
                reply = b'* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n'+tag+b' OK capability\r\n'
            elif upper.startswith(b'AUTHENTICATE XOAUTH2'):
                self.wfile.write(b'+ \r\n'); self.wfile.flush()
                raw = base64.b64decode(self.rfile.readline().strip(), validate=True)
                if raw == b'user=first@example.test\x01auth=Bearer fake-token-first\x01\x01': account='first'
                elif raw == b'user=second@example.test\x01auth=Bearer fake-token-second\x01\x01': account='second'
                else:
                    self.wfile.write(tag+b' NO invalid fake credentials\r\n'); self.wfile.flush(); return
                reply = tag+b' OK authenticated\r\n'
            elif upper.startswith(b'LIST') and account:
                name = b'FirstFolder' if account == 'first' else b'SecondFolder'
                reply = b'* LIST (\\HasNoChildren) "/" "'+name+b'"\r\n'+tag+b' OK list\r\n'
            elif upper.startswith(b'EXAMINE') and account:
                expected = b'FIRSTFOLDER' if account == 'first' else b'SECONDFOLDER'
                if expected not in upper:
                    reply = tag+b' NO wrong account folder\r\n'
                else:
                    reply = b'* 1 EXISTS\r\n* OK [UIDVALIDITY 42] validity\r\n'+tag+b' OK [READ-ONLY] selected\r\n'
            elif upper.startswith(b'UID SEARCH') and account:
                uid = b'11' if account == 'first' else b'22'
                reply = b'* SEARCH '+uid+b'\r\n'+tag+b' OK search\r\n'
            elif upper.startswith(b'LOGOUT'):
                self.wfile.write(b'* BYE closing\r\n'+tag+b' OK logout\r\n'); self.wfile.flush(); return
            else:
                reply = tag+b' BAD unsupported\r\n'
            self.wfile.write(reply); self.wfile.flush()


@unittest.skipUnless(ENABLED, 'Requires isolated loopback TLS IMAP staging')
class MultiAccountTLSIntegrationTests(unittest.TestCase):
    def test_account_credentials_and_results_do_not_cross(self):
        addresses = {entry[4][0] for entry in socket.getaddrinfo('imap.yandex.ru',993,type=socket.SOCK_STREAM)}
        if addresses != {'127.0.0.1'}:
            self.fail('Test hostname does not resolve exclusively to loopback')
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'imap.yandex.ru')])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('imap.yandex.ru')]),critical=False)
            .sign(key,hashes.SHA256()))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); cert=root/'cert.pem'; private=root/'key.pem'
            cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            first=root/'first-token'; first.write_text('fake-token-first')
            second=root/'second-token'; second.write_text('fake-token-second')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(cert,private)
            class Server(socketserver.TCPServer):
                allow_reuse_address=True
                def get_request(self):
                    conn,addr=super().get_request()
                    return context.wrap_socket(conn,server_side=True),addr
            with Server(('127.0.0.1',993),Handler) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
                try:
                    accounts={'first':{'email':'first@example.test','auth_type':'oauth','oauth_token_file':str(first)},
                              'second':{'email':'second@example.test','auth_type':'oauth','oauth_token_file':str(second)}}
                    with patch.dict(os.environ,{'SSL_CERT_FILE':str(cert)}):
                        mail=Mail(accounts)
                        self.assertEqual(mail.folders('first')[0]['name'],'FirstFolder')
                        self.assertEqual(mail.folders('second')[0]['name'],'SecondFolder')
                        self.assertEqual(mail.search('first','FirstFolder')['uids'],['11'])
                        self.assertEqual(mail.search('second','SecondFolder')['uids'],['22'])
                        with self.assertRaises(ValueError): mail.search('first','SecondFolder')
                finally:
                    server.shutdown(); thread.join(timeout=5)
