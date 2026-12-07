"""Exercise actual imaplib wire format against a fake local IMAP server."""
import imaplib
import re
import socketserver
import threading
import unittest
from contextlib import nullcontext
from unittest.mock import patch
from mail_backend import Mail, encode_mailbox

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'* OK fake IMAP ready\r\n')
        self.wfile.flush()
        while line := self.rfile.readline():
            tag, command = line.split(b' ',1)
            if command.upper().startswith(b'CAPABILITY'):
                self.wfile.write(b'* CAPABILITY IMAP4rev1\r\n'+tag+b' OK capability\r\n')
            elif command.upper().startswith(b'LOGIN'):
                self.wfile.write(tag+b' OK login\r\n')
            elif command.upper().startswith(b'LIST'):
                encoded=encode_mailbox('Учёба & работа').encode('ascii')
                self.wfile.write(b'* LIST (\\HasNoChildren) "/" "'+encoded+b'"\r\n'+tag+b' OK list\r\n')
            elif command.upper().startswith(b'EXAMINE'):
                self.server.selected = command.strip()
                self.wfile.write(b'* 2 EXISTS\r\n* OK [UIDVALIDITY 42] validity\r\n'+tag+b' OK [READ-ONLY] selected\r\n')
            elif command.upper().startswith(b'UID SEARCH CHARSET UTF-8 ALL TEXT '):
                literal=re.search(rb'\{(\d+)\}\r\n$',line)
                if not literal: raise AssertionError('Expected IMAP literal')
                self.wfile.write(b'+ continue\r\n'); self.wfile.flush()
                self.server.received=self.rfile.read(int(literal.group(1)))
                if self.rfile.read(2) != b'\r\n': raise AssertionError('Missing literal terminator')
                self.wfile.write(b'* SEARCH 7 9\r\n'+tag+b' OK search\r\n')
            elif command.upper().startswith(b'UID FETCH 7 ') and b'RFC822.SIZE' in command.upper():
                self.wfile.write(b'* 1 FETCH (UID 7 RFC822.SIZE 64)\r\n'+tag+b' OK fetch\r\n')
            elif command.upper().startswith(b'UID FETCH 7 ') and b'BODY.PEEK[]' in command.upper():
                message=b'Subject: Synthetic\r\n\r\nTest body'
                uid = str(getattr(self.server, 'body_uid', 7)).encode('ascii')
                self.wfile.write(b'* 1 FETCH (BODY[] {'+str(len(message)).encode()+b'}\r\n'+message+b' UID '+uid+b')\r\n'+tag+b' OK fetch\r\n')
            elif command.upper().startswith(b'UID FETCH 9 '):
                if b'BODY.PEEK' not in command.upper(): raise AssertionError('Expected read-only fetch')
                if b' TO CC BCC ' not in command.upper(): raise AssertionError('Expected copy headers')
                header=b'From: a@example.test\r\nCc: cc@example.test\r\nBcc: hidden@example.test\r\nSubject: Test\r\n\r\n'
                response=b'* 2 FETCH (UID 9 FLAGS (\\Flagged) INTERNALDATE "01-Jan-2025 10:00:00 +0000" RFC822.SIZE 500 BODY[HEADER.FIELDS (DATE FROM TO SUBJECT MESSAGE-ID)]<0> {'+str(len(header)).encode()+b'}\r\n'
                self.wfile.write(response+header+b')\r\n'+tag+b' OK fetch\r\n')
            elif command.upper().startswith(b'LOGOUT'):
                self.wfile.write(b'* BYE closing\r\n'+tag+b' OK logout\r\n'); self.wfile.flush(); return
            else:
                self.wfile.write(tag+b' BAD unsupported\r\n')
            self.wfile.flush()

class WireTests(unittest.TestCase):
    def test_read_checks_uid_even_when_server_places_it_after_literal(self):
        with socketserver.TCPServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
            try:
                client=imaplib.IMAP4('127.0.0.1',server.server_address[1],timeout=5)
                client.login('demo','fake-password')
                try:
                    mail=Mail({})
                    with patch.object(mail,'connect',return_value=nullcontext(client)):
                        self.assertEqual(mail.read('demo','INBOX','7',42)['subject'], 'Synthetic')
                        server.body_uid = 8
                        with self.assertRaisesRegex(ValueError, 'identity could not be verified'):
                            mail.read('demo','INBOX','7',42)
                finally: client.logout()
            finally: server.shutdown(); worker.join(timeout=5)

    def test_list_and_select_unicode_folder(self):
        with socketserver.TCPServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
            try:
                client=imaplib.IMAP4('127.0.0.1',server.server_address[1],timeout=5)
                client.login('demo','fake-password')
                try:
                    mail=Mail({})
                    with patch.object(mail,'connect',return_value=nullcontext(client)):
                        folders=mail.folders('demo')
                        result=mail.search('demo', folder=folders[0]['name'], query='Письмо от банка')
                    self.assertEqual(folders[0]['name'],'Учёба & работа')
                    self.assertIn(encode_mailbox('Учёба & работа').encode('ascii'),server.selected)
                    self.assertEqual(result['uidvalidity'],42)
                finally: client.logout()
            finally: server.shutdown(); worker.join(timeout=5)

    def test_metadata_fetch_uses_peek_and_returns_flags(self):
        with socketserver.TCPServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
            try:
                client=imaplib.IMAP4('127.0.0.1',server.server_address[1],timeout=5)
                client.login('demo','fake-password')
                try:
                    mail=Mail({})
                    with patch.object(mail,'connect',return_value=nullcontext(client)):
                        result=mail.metadata('demo','INBOX','9',42)
                    self.assertEqual(result['subject'],'Test')
                    self.assertEqual(result['cc'],'cc@example.test')
                    self.assertEqual(result['bcc'],'hidden@example.test')
                    self.assertEqual(result['flags'],['\\Flagged'])
                finally: client.logout()
            finally: server.shutdown(); worker.join(timeout=5)

    def test_unicode_literal_is_sent_and_parsed(self):
        with socketserver.TCPServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
            try:
                client=imaplib.IMAP4('127.0.0.1',server.server_address[1],timeout=5)
                client.login('demo','fake-password')
                try:
                    mail=Mail({})
                    with patch.object(mail,'connect',return_value=nullcontext(client)):
                        result=mail.search('demo',query='Письмо от банка')
                    self.assertEqual(result['uidvalidity'],42)
                    self.assertEqual(result['uids'],['9','7'])
                    self.assertEqual(server.received,'Письмо от банка'.encode('utf-8'))
                finally: client.logout()
            finally: server.shutdown(); worker.join(timeout=5)

if __name__ == '__main__': unittest.main()
