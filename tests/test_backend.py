import email
import base64
import hashlib
import json
import ssl
import tempfile
import unittest
from pathlib import Path
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest.mock import patch, MagicMock
from mail_backend import checked_uid, load_accounts, validate_accounts, payload, quote_mailbox, encode_mailbox, decode_mailbox, parse_folder_record, xoauth2_response, Mail

class BackendTests(unittest.TestCase):
    def test_encrypted_secret_configuration_requires_a_key_and_boolean(self):
        account = {'email':'owner@example.test','auth_type':'oauth_refresh','token_store_file':'/store',
                   'client_id':'client','client_secret_file':'/secret'}
        with self.assertRaises(ValueError):
            validate_accounts({'a':account | {'client_secret_encrypted':True}})
        with self.assertRaises(ValueError):
            validate_accounts({'a':account | {'client_secret_encrypted':'true','token_encryption_key_file':'/key'}})
        valid = account | {'client_secret_encrypted':True, 'token_encryption_key_file':'/key'}
        self.assertEqual(validate_accounts({'a':valid})['a'], valid)
    def test_raw_fetch_requires_matching_uid_for_size_and_message(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'1'])
        client.response.return_value = ('UIDVALIDITY', [b'42'])
        mail = Mail({})
        body = b'Subject: Test\r\n\r\nUID 999 in message content'
        with patch.object(mail, 'connect') as connect:
            connect.return_value.__enter__.return_value = client
            client.uid.side_effect = [('OK', [b'1 (UID 7 RFC822.SIZE 50)']),
                                      ('OK', [(b'1 (BODY[] {50}', body), b' UID 7)'])]
            message = mail.raw('account', 'INBOX', '7', 42)
            self.assertEqual(str(message['Subject']), 'Test')
            self.assertEqual(client.uid.call_args_list[0].args, ('fetch', '7', '(UID RFC822.SIZE)'))
            self.assertEqual(client.uid.call_args_list[1].args, ('fetch', '7', '(UID BODY.PEEK[])'))
            for bad_size, bad_body in ((True, False), (False, True)):
                client.uid.reset_mock()
                size = b'1 (UID 8 RFC822.SIZE 50)' if bad_size else b'1 (UID 7 RFC822.SIZE 50)'
                trailer = b' UID 8)' if bad_body else b' UID 7)'
                client.uid.side_effect = [('OK', [size]), ('OK', [(b'1 (BODY[] {50}', body), trailer])]
                with self.assertRaisesRegex(ValueError, 'identity could not be verified'):
                    mail.raw('account', 'INBOX', '7', 42)

    def test_only_connection_creation_is_retried(self):
        with tempfile.TemporaryDirectory() as d:
            secret = Path(d) / 'secret'
            secret.write_text('synthetic-password', encoding='utf-8')
            mail = Mail({'test': {'email': 'test@example.test', 'password_file': str(secret)}})
            client = MagicMock()
            with patch('mail_backend.imaplib.IMAP4_SSL', side_effect=[OSError('connect'), client]) as connect:
                with self.assertRaisesRegex(OSError, 'operation'):
                    with mail.connect('test'):
                        raise OSError('operation')
                self.assertEqual(connect.call_count, 2)
                client.login.assert_called_once()
                client.logout.assert_called_once()
            with patch('mail_backend.imaplib.IMAP4_SSL', side_effect=ssl.SSLCertVerificationError('bad cert')) as connect:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    with mail.connect('test'):
                        pass
                self.assertEqual(connect.call_count, 1)

    def test_forward_reference_matches_serialized_original_and_does_not_return_body(self):
        source = email.message_from_bytes(b'Subject: Example\r\n\r\nPrivate body', policy=policy.default)
        mail = Mail({})
        with patch.object(mail, 'raw', return_value=source):
            reference = mail.forward_reference('test', 'INBOX', '7', 42)
        self.assertEqual(reference['sha256'], hashlib.sha256(source.as_bytes(policy=policy.SMTP)).hexdigest())
        self.assertEqual(reference['subject'], 'Example')
        self.assertNotIn('Private body', str(reference))

    def test_forward_reference_discloses_possible_reserialization(self):
        original = b'Subject: ' + b'long header ' * 20 + b'\r\n\r\nSynthetic body\r\n'
        source = email.message_from_bytes(original, policy=policy.default)
        mail = Mail({})
        with patch.object(mail, 'raw', return_value=source):
            reference = mail.forward_reference('test', 'INBOX', '7', 42)
        self.assertNotEqual(reference['sha256'], hashlib.sha256(original).hexdigest())
        self.assertIn('may differ', reference['warning'])
        self.assertIn('invalidate signatures', reference['warning'])

    def test_xoauth2_format_and_control_characters(self):
        self.assertEqual(xoauth2_response('mail@example.test', 'token'), b'user=mail@example.test\x01auth=Bearer token\x01\x01')
        for username, token in [('mail@example.test', 'token\x01extra'), ('name\r\n', 'token'), ('mail@example.test', '')]:
            with self.assertRaises(ValueError):
                xoauth2_response(username, token)

    def test_imap_oauth_does_not_use_password_login(self):
        with tempfile.TemporaryDirectory() as d:
            token_file = Path(d) / 'token'
            token_file.write_text('fake-token', encoding='utf-8')
            client = MagicMock()
            mail = Mail({'test': {'email': 'mail@example.test', 'auth_type': 'oauth', 'oauth_token_file': str(token_file)}})
            with patch('mail_backend.imaplib.IMAP4_SSL', return_value=client):
                with mail.connect('test'):
                    callback = client.authenticate.call_args.args[1]
                    self.assertEqual(client.authenticate.call_args.args[0], 'XOAUTH2')
                    self.assertEqual(callback(None), b'user=mail@example.test\x01auth=Bearer fake-token\x01\x01')
                    self.assertEqual(callback(b'error challenge'), b'')
                    client.login.assert_not_called()
                client.logout.assert_called_once()

    def test_imap_uses_refreshed_token(self):
        client = MagicMock()
        cfg = {'email': 'mail@example.test', 'auth_type': 'oauth_refresh',
               'token_store_file': '/test/store', 'client_id': 'example', 'client_secret_file': '/test/secret'}
        mail = Mail({'test': cfg})
        with patch('mail_backend.get_access_token', return_value='fresh-token') as refresh:
            with patch('mail_backend.imaplib.IMAP4_SSL', return_value=client):
                with mail.connect('test'):
                    response = client.authenticate.call_args.args[1](None)
                    self.assertIn(b'Bearer fresh-token', response)
                refresh.assert_called_once_with('/test/store', 'example', '/test/secret', key_file=None)

    def test_uid_validation(self):
        for bad in ("0", "1:*", "-1", "4294967296", "1 2"):
            with self.assertRaises(ValueError): checked_uid(bad)
        self.assertEqual(checked_uid("42"), "42")

    def test_folder_quoting(self):
        self.assertEqual(quote_mailbox('a"b'), '"a\\"b"')
        with self.assertRaises(ValueError): quote_mailbox("INBOX\r\nLOGOUT")
        self.assertEqual(quote_mailbox('Входящие'), '"' + encode_mailbox('Входящие') + '"')

    def test_mailbox_modified_utf7_roundtrip(self):
        for value in ('Входящие', 'Уроки/математика', 'A & B', '台北', 'Inbox'):
            self.assertEqual(decode_mailbox(encode_mailbox(value)), value)
        self.assertEqual(encode_mailbox('台北'), '&U,BTFw-')
        with self.assertRaises(ValueError): decode_mailbox('&unfinished')

    def test_folder_records_decode_names_and_flags(self):
        encoded=encode_mailbox('Важное & учёба').encode('ascii')
        result=parse_folder_record(b'(\\HasNoChildren \\Flagged) "/" "'+encoded+b'"')
        self.assertEqual(result['name'], 'Важное & учёба')
        self.assertEqual(result['flags'], ['\\HasNoChildren', '\\Flagged'])
        self.assertEqual(result['delimiter'], '/')
        literal=(b'(\\HasNoChildren) NIL {'+str(len(encoded)).encode()+b'}', encoded)
        self.assertEqual(parse_folder_record(literal)['name'],'Важное & учёба')
        with self.assertRaises(ValueError): parse_folder_record((b'() NIL {999}', encoded))

    def test_message_and_attachment_metadata(self):
        msg = email.message_from_string('Subject: Example\nFrom: a@example.com\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\nhello\n--x\nContent-Disposition: attachment; filename="a.txt"\nContent-Transfer-Encoding: base64\n\naGk=\n--x--\n')
        result = payload(msg)
        self.assertEqual(result["subject"], "Example")
        self.assertEqual(result["attachments"][0]["size"], 2)
        self.assertIn("hello", result["text"])

    def test_read_exposes_thread_headers_without_inventing_them(self):
        message = EmailMessage()
        message['References'] = '<first@example.test> <second@example.test>'
        message['In-Reply-To'] = '<second@example.test>'
        message.set_content('example')
        result = payload(message)
        self.assertEqual(result['references'], '<first@example.test> <second@example.test>')
        self.assertEqual(result['in_reply_to'], '<second@example.test>')
        self.assertEqual(payload(EmailMessage())['references'], '')

    def test_read_exposes_cc_and_bcc_from_private_draft(self):
        message = EmailMessage()
        message['To'] = 'to@example.test'
        message['Cc'] = 'cc@example.test'
        message['Bcc'] = 'hidden@example.test'
        message.set_content('example')
        result = payload(message)
        self.assertEqual(result['to'], 'to@example.test')
        self.assertEqual(result['cc'], 'cc@example.test')
        self.assertEqual(result['bcc'], 'hidden@example.test')
        empty = payload(EmailMessage())
        self.assertEqual((empty['cc'], empty['bcc']), ('', ''))

    def test_attached_message_is_one_attachment_not_main_body(self):
        nested = EmailMessage()
        nested['Subject'] = 'Nested'
        nested.set_content('Nested body should not become main text')
        nested.add_attachment(b'nested content', maintype='application', subtype='octet-stream', filename='nested.bin')
        outer = EmailMessage()
        outer['Subject'] = 'Outer'
        outer.set_content('Outer text')
        outer.add_attachment(nested, subtype='rfc822', filename='forwarded.eml')
        outer.add_attachment(b'other', maintype='application', subtype='octet-stream', filename='other.bin')
        parsed = BytesParser(policy=policy.default).parsebytes(outer.as_bytes())
        result = payload(parsed)
        self.assertIn('Outer text', result['text'])
        self.assertNotIn('Nested body', result['text'])
        self.assertEqual([x['name'] for x in result['attachments']], ['forwarded.eml','other.bin'])
        mail = Mail({})
        with patch.object(mail, 'raw', return_value=parsed):
            attached = mail.attachment('test','INBOX','7',42,0)
            second = mail.attachment('test','INBOX','7',42,1)
        nested_parsed = BytesParser(policy=policy.default).parsebytes(base64.b64decode(attached['base64']))
        self.assertEqual(str(nested_parsed['Subject']), 'Nested')
        self.assertEqual(base64.b64decode(second['base64']), b'other')

    def test_unknown_charset_does_not_break_message_reading(self):
        msg = email.message_from_bytes(b'Content-Type: text/plain; charset=unknown-charset\r\n\r\nHello', policy=policy.default)
        self.assertIn('Hello', payload(msg)['text'])

    def test_attachment_size_and_index_bounds(self):
        msg = EmailMessage()
        msg.set_content('text')
        msg.add_attachment(b'x' * (2 * 1024 * 1024 + 1), maintype='application', subtype='octet-stream', filename='large.bin')
        mail = Mail({})
        with patch.object(mail, 'raw', return_value=msg):
            with self.assertRaises(ValueError): mail.attachment('a','INBOX','7',42,0)
            with self.assertRaises(ValueError): mail.attachment('a','INBOX','7',42,-1)
            with self.assertRaises(ValueError): mail.attachment('a','INBOX','7',42,True)

    def test_config(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "accounts.json"
            path.write_text(json.dumps({"ok": {"email": "a", "password_file": "b"}}), encoding="utf-8")
            self.assertEqual(list(load_accounts(path)), ["ok"])
            path.write_text('{"bad/id": {"email":"a", "password_file":"b"}}', encoding="utf-8")
            with self.assertRaises(ValueError): load_accounts(path)
            path.write_text('{"ok": {"email":"a", "password_file":"b", "save_sent_copy":"false"}}', encoding="utf-8")
            with self.assertRaises(ValueError): load_accounts(path)

    def test_search_bounds_checked_before_network(self):
        mail = Mail({})
        with self.assertRaises(ValueError): mail.search("missing", limit=101)
        with self.assertRaises(ValueError): mail.search("missing", query="test\r\nBAD")

    def test_unicode_search_uses_utf8_literal(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'2'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        client.uid.return_value = ('OK', [b'3 5'])
        mail = Mail({})
        with patch.object(mail, 'connect') as connect:
            connect.return_value.__enter__.return_value = client
            result = mail.search('test', query='Письмо "от банка"')
        self.assertEqual(client.literal, 'Письмо "от банка"'.encode('utf-8'))
        client.uid.assert_called_once_with('search', 'CHARSET', 'UTF-8', 'ALL', 'TEXT')
        self.assertEqual(result['uids'], ['5', '3'])
        self.assertEqual(result['uidvalidity'], 7)

    def test_search_filters_unread_and_sorts_by_size(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'2'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        client.uid.return_value = ('OK', [b'3 5'])
        mail = Mail({})
        with patch.object(mail, 'connect') as connect, patch.object(mail, '_metadata_selected') as metadata:
            connect.return_value.__enter__.return_value = client
            metadata.side_effect = [{'uid': '3', 'size': 30}, {'uid': '5', 'size': 5}]
            result = mail.search('test', sort_by='size', flag_filter='unread', newest_first=False)
        client.uid.assert_called_once_with('search', None, 'UNSEEN')
        self.assertEqual(result['uids'], ['5', '3'])
        self.assertEqual(result['flag_filter'], 'unread')

    def test_search_refuses_oversized_sort_without_fetching_headers(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'101'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        client.uid.return_value = ('OK', [' '.join(str(i) for i in range(1, 102)).encode('ascii')])
        mail = Mail({})
        with patch.object(mail, 'connect') as connect, patch.object(mail, '_metadata_selected') as metadata:
            connect.return_value.__enter__.return_value = client
            with self.assertRaises(ValueError): mail.search('test', sort_by='date')
            metadata.assert_not_called()

    def test_date_sort_places_invalid_dates_last_in_both_directions(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'3'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        client.uid.return_value = ('OK', [b'1 2 3'])
        rows = [{'uid': '1', 'date': '01 Jan 2025 10:00:00 +0300'},
                {'uid': '2', 'date': '01 Jan 2025 08:00:00 +0000'},
                {'uid': '3', 'date': 'invalid'}]
        mail = Mail({})
        with patch.object(mail, 'connect') as connect, patch.object(mail, '_metadata_selected') as metadata:
            connect.return_value.__enter__.return_value = client
            metadata.side_effect = rows + rows
            self.assertEqual(mail.search('test', sort_by='date', newest_first=False)['uids'], ['1', '2', '3'])
            self.assertEqual(mail.search('test', sort_by='date', newest_first=True)['uids'], ['2', '1', '3'])

    def test_metadata_fetch_reads_flags_and_headers_without_marking_read(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'2'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        header = (b'Date: Wed, 01 Jan 2025 10:00:00 +0000\r\nFrom: a@example.test\r\nSubject: Hello\r\n'
                  b'Cc: cc@example.test\r\nBcc: hidden@example.test\r\n'
                  b'References: <first@example.test> <second@example.test>\r\nIn-Reply-To: <second@example.test>\r\n\r\n')
        client.uid.return_value = ('OK', [(b'1 (UID 5 FLAGS (\\Seen \\Flagged) INTERNALDATE "01-Jan-2025 10:00:00 +0000" RFC822.SIZE 500 BODY[HEADER.FIELDS (DATE FROM TO SUBJECT MESSAGE-ID)]<0> {88}', header), b')'])
        mail = Mail({})
        with patch.object(mail, 'connect') as connect:
            connect.return_value.__enter__.return_value = client
            result = mail.metadata('test', 'INBOX', '5', 7)
        self.assertEqual(result['subject'], 'Hello')
        self.assertEqual(result['cc'], 'cc@example.test')
        self.assertEqual(result['bcc'], 'hidden@example.test')
        self.assertEqual(result['references'], '<first@example.test> <second@example.test>')
        self.assertEqual(result['in_reply_to'], '<second@example.test>')
        self.assertEqual(result['flags'], ['\\Seen', '\\Flagged'])
        self.assertEqual(result['size'], 500)
        self.assertIn('BODY.PEEK', client.uid.call_args.args[2])
        self.assertIn('REFERENCES IN-REPLY-TO', client.uid.call_args.args[2])
        self.assertIn(' TO CC BCC ', client.uid.call_args.args[2])
        self.assertTrue(client.select.call_args.kwargs['readonly'])

    def test_metadata_rejects_multiple_uid_claims(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'1'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        mail = Mail({})
        for extra in (b'UID 6', b'UID 5'):
            client.uid.return_value = ('OK', [(b'1 (UID 5 FLAGS () INTERNALDATE "01-Jan-2025 10:00:00 +0000" RFC822.SIZE 5 ' + extra, b'Subject: x\r\n\r\n'), b')'])
            with self.subTest(extra=extra), patch.object(mail, 'connect') as connect:
                connect.return_value.__enter__.return_value = client
                with self.assertRaises(ValueError):
                    mail.metadata('test', 'INBOX', '5', 7)

    def test_metadata_rejects_wrong_uid_and_changed_mailbox(self):
        client = MagicMock()
        client.select.return_value = ('OK', [b'1'])
        client.response.return_value = ('UIDVALIDITY', [b'7'])
        client.uid.return_value = ('OK', [(b'1 (UID 6 FLAGS () INTERNALDATE "01-Jan-2025 10:00:00 +0000" RFC822.SIZE 5', b'Subject: x\r\n\r\n'), b')'])
        mail = Mail({})
        with patch.object(mail, 'connect') as connect:
            connect.return_value.__enter__.return_value = client
            with self.assertRaises(ValueError): mail.metadata('test', 'INBOX', '5', 7)
            with self.assertRaises(ValueError): mail.metadata('test', 'INBOX', '5', 8)

if __name__ == "__main__": unittest.main()
