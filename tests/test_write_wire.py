"""Protocol tests using local fake servers and test-only credentials."""
import base64
import imaplib
import smtplib
import socketserver
import tempfile
import threading
import unittest
from contextlib import contextmanager, nullcontext
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from compose_mail import compose_forward, compose_message, compose_reply
from mail_backend import Mail, payload
from mail_mutations import MailMutations
from smtp_backend import deliver


class IMAPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'* OK fake IMAP ready\r\n'); self.wfile.flush()
        while line := self.rfile.readline():
            tag, command = line.split(b' ', 1)
            self.server.commands.append(command.strip())
            upper = command.upper()
            if upper.startswith(b'CAPABILITY'):
                reply = b'* CAPABILITY IMAP4rev1 MOVE\r\n' + tag + b' OK capability\r\n'
            elif upper.startswith(b'LOGIN'):
                reply = tag + b' OK login\r\n'
            elif upper.startswith(b'SELECT'):
                reply = b'* 1 EXISTS\r\n* OK [UIDVALIDITY 42] validity\r\n' + tag + b' OK [READ-WRITE] select\r\n'
            elif upper.startswith(b'UID SEARCH'):
                reply = b'* SEARCH 7\r\n' + tag + b' OK search\r\n'
            elif upper.startswith(b'UID FETCH 7 '):
                reply = b'* 1 FETCH (UID 7 FLAGS (\\Seen))\r\n' + tag + b' OK fetch\r\n'
            elif upper.startswith((b'UID STORE', b'UID MOVE', b'CREATE', b'RENAME')):
                reply = tag + b' OK done\r\n'
            elif upper.startswith(b'APPEND'):
                size = int(command.rsplit(b'{', 1)[1].split(b'}', 1)[0])
                self.wfile.write(b'+ continue\r\n'); self.wfile.flush()
                self.server.draft = self.rfile.read(size)
                if self.rfile.read(2) != b'\r\n': raise AssertionError('Missing literal terminator')
                reply = tag + b' OK append\r\n'
            elif upper.startswith(b'LOGOUT'):
                self.wfile.write(b'* BYE closing\r\n' + tag + b' OK logout\r\n'); self.wfile.flush(); return
            else:
                reply = tag + b' BAD unsupported\r\n'
            self.wfile.write(reply); self.wfile.flush()


class SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 localhost fake SMTP\r\n'); self.wfile.flush()
        while line := self.rfile.readline():
            upper = line.upper()
            if upper.startswith(b'EHLO'):
                reply = b'250-localhost\r\n250 AUTH XOAUTH2\r\n'
            elif upper.startswith(b'AUTH XOAUTH2 '):
                reply = b'235 authenticated\r\n'
            elif upper.startswith(b'MAIL FROM:'):
                reply = b'250 sender ok\r\n'
            elif upper.startswith(b'RCPT TO:'):
                self.server.recipients.append(line.strip())
                reply = (b'550 private fake rejection\r\n' if getattr(self.server, 'refuse_hidden', False) and
                         b'HIDDEN@EXAMPLE.TEST' in upper else b'250 recipient ok\r\n')
            elif upper.startswith(b'DATA'):
                self.wfile.write(b'354 go ahead\r\n'); self.wfile.flush()
                data = []
                while True:
                    part = self.rfile.readline()
                    if not part: return
                    if part == b'.\r\n': break
                    data.append(part)
                self.server.message = b''.join(data)
                reply = b'250 queued\r\n'
            elif upper.startswith(b'QUIT'):
                self.wfile.write(b'221 bye\r\n'); self.wfile.flush(); return
            else:
                reply = b'500 unsupported\r\n'
            self.wfile.write(reply); self.wfile.flush()


@contextmanager
def fake_server(handler):
    with socketserver.TCPServer(('127.0.0.1', 0), handler) as server:
        server.commands = []
        server.recipients = []
        server.refuse_hidden = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try: yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


class WriteWireTests(unittest.TestCase):
    def test_imap_flags_move_folders_and_draft_on_wire(self):
        with fake_server(IMAPHandler) as server:
            client = imaplib.IMAP4('127.0.0.1', server.server_address[1], timeout=5)
            client.login('demo', 'fake-password')
            try:
                mail = Mail({})
                with patch.object(mail, 'connect', return_value=nullcontext(client)):
                    operations = MailMutations(mail)
                    operations.set_flag('a', 'INBOX', '7', 42, 'seen', True)
                    operations.move('a', 'INBOX', '7', 42, 'Archive')
                    operations.create_folder('a', 'New')
                    operations.rename_folder('a', 'New', 'Renamed')
                    msg, _ = compose_message('a@example.test', ['b@example.test'], 'Hello', 'Body')
                    operations.save_draft('a', 'Drafts', msg, bcc=['hidden@example.test'])
                    draft = payload(BytesParser(policy=policy.default).parsebytes(server.draft))
                    self.assertEqual(draft['bcc'], 'hidden@example.test')
                commands = b'\n'.join(server.commands)
                self.assertIn(b'UID STORE 7 +FLAGS.SILENT (\\Seen)', commands)
                self.assertIn(b'UID MOVE 7 "Archive"', commands)
                self.assertIn(b'Bcc: hidden@example.test', server.draft)
                with patch.object(mail, 'connect', return_value=nullcontext(client)):
                    operations.save_sent('a', 'Sent', msg, bcc=['hidden@example.test'])
                self.assertIn(b'APPEND "Sent" (\\Seen)', b'\n'.join(server.commands))
                self.assertIn(b'Bcc: hidden@example.test', server.draft)
            finally: client.logout()

    def test_smtp_xoauth2_envelope_and_bcc_on_wire(self):
        with fake_server(SMTPHandler) as server, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token'
            path.write_text('fake-token')
            account = {'email': 'sender@example.test', 'auth_type': 'oauth', 'oauth_token_file': str(path)}
            message, envelope = compose_message('sender@example.test', ['to@example.test'], 'Test', 'Body', bcc=['hidden@example.test'])
            def factory(_host, _port, *, timeout, context):
                # The fake server is local and receives only synthetic credentials.
                return smtplib.SMTP('127.0.0.1', server.server_address[1], timeout=timeout)
            result = deliver(account, message, envelope, smtp_factory=factory)
            self.assertEqual(result['accepted_count'], 2)
            self.assertTrue(any(b'hidden@example.test' in r for r in server.recipients))
            self.assertNotIn(b'hidden@example.test', server.message)

    def test_partial_refusal_on_smtp_wire_identifies_only_rejected_recipient(self):
        with fake_server(SMTPHandler) as server, tempfile.TemporaryDirectory() as tmp:
            server.refuse_hidden = True
            path = Path(tmp) / 'token'
            path.write_text('fake-token')
            account = {'email':'sender@example.test','auth_type':'oauth','oauth_token_file':str(path)}
            message, envelope = compose_message('sender@example.test', ['to@example.test'],
                                                'Test', 'Body', bcc=['hidden@example.test'])
            def factory(_host, _port, *, timeout, context):
                return smtplib.SMTP('127.0.0.1', server.server_address[1], timeout=timeout)
            result = deliver(account, message, envelope, smtp_factory=factory)
            self.assertEqual(result['accepted_recipients'], ['to@example.test'])
            self.assertEqual(result['refused_recipients'], ['hidden@example.test'])
            self.assertNotIn('private fake rejection', str(result))
            self.assertNotIn(b'hidden@example.test', server.message)

    def test_smtp_attachment_round_trip_preserves_bytes_and_private_recipients(self):
        with fake_server(SMTPHandler) as server, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token'
            path.write_text('fake-token')
            account = {'email': 'sender@example.test', 'auth_type': 'oauth', 'oauth_token_file': str(path)}
            binary = bytes(range(256)) + b'\x00\xff\r\n'
            message, envelope = compose_message(
                'sender@example.test', ['to@example.test'], 'Проверка вложения', 'Текст',
                cc=['copy@example.test'], bcc=['hidden@example.test'],
                attachments=[{'filename': 'проверка.bin', 'base64': base64.b64encode(binary).decode('ascii')}])
            def factory(_host, _port, *, timeout, context):
                return smtplib.SMTP('127.0.0.1', server.server_address[1], timeout=timeout)
            result = deliver(account, message, envelope, smtp_factory=factory)
            parsed = BytesParser(policy=policy.default).parsebytes(server.message)
            attachment = list(parsed.iter_attachments())[0]
            self.assertEqual(attachment.get_filename(), 'проверка.bin')
            self.assertEqual(attachment.get_payload(decode=True), binary)
            self.assertEqual(str(parsed['Cc']), 'copy@example.test')
            self.assertIsNone(parsed['Bcc'])
            self.assertIn('hidden@example.test', result['accepted_recipients'])

    def test_reply_and_forward_drafts_on_imap_wire(self):
        with fake_server(IMAPHandler) as server:
            client = imaplib.IMAP4('127.0.0.1', server.server_address[1], timeout=5)
            client.login('demo', 'fake-password')
            try:
                mail = Mail({})
                with patch.object(mail, 'connect', return_value=nullcontext(client)):
                    ops = MailMutations(mail)
                    reply, _ = compose_reply('a@example.test',['b@example.test'],'Hello','<source@example.test>','Reply')
                    ops.save_draft('a','Drafts',reply,bcc=['hidden@example.test'])
                    parsed = BytesParser(policy=policy.default).parsebytes(server.draft)
                    self.assertEqual(str(parsed['In-Reply-To']),'<source@example.test>')
                    self.assertEqual(str(parsed['Bcc']),'hidden@example.test')
                    forward, _ = compose_forward('a@example.test',['b@example.test'],'Hello',b'Subject: Hello\r\n\r\nOriginal','FYI')
                    ops.save_draft('a','Drafts',forward)
                    parsed = BytesParser(policy=policy.default).parsebytes(server.draft)
                    self.assertEqual(list(parsed.iter_attachments())[0].get_content_type(),'message/rfc822')
            finally: client.logout()


if __name__ == '__main__': unittest.main()
