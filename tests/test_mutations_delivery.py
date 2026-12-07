import smtplib
import socket
import ssl
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

from compose_mail import compose_message
from mail_mutations import MailMutations
from smtp_backend import DeliveryUncertain, YandexSMTPSSL, deliver


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.select.return_value = ('OK', [b'1'])
        self.client.response.return_value = ('UIDVALIDITY', [b'42'])
        self.client.capabilities = ('IMAP4REV1', 'MOVE')
        self.client.uid.side_effect = lambda operation, *args: ('OK', [b'1 (UID 7 FLAGS (\\Seen))'] if operation == 'fetch' else [b'7'])
        self.client.create.return_value = ('OK', [])
        self.client.rename.return_value = ('OK', [])
        self.client.append.return_value = ('OK', [])
        @contextmanager
        def connect(_account):
            yield self.client
        self.mutations = MailMutations(type('Backend', (), {'connect': staticmethod(connect)})())

    def test_flag_checks_folder_epoch_and_updates_one_uid(self):
        self.mutations.set_flag('a', 'INBOX', '7', 42, 'seen', True)
        self.client.select.assert_called_once_with('"INBOX"', readonly=False)
        self.client.uid.assert_any_call('store', '7', '+FLAGS.SILENT', r'(\Seen)')
        self.client.reset_mock()
        self.client.response.return_value = ('UIDVALIDITY', [b'99'])
        with self.assertRaises(ValueError):
            self.mutations.set_flag('a', 'INBOX', '7', 42, 'seen', False)
        self.client.uid.assert_not_called()

    def test_rejects_deleted_flag_and_sequence_injection(self):
        for uid, flag in [('7', 'deleted'), ('1:*', 'seen')]:
            with self.assertRaises(ValueError):
                self.mutations.set_flag('a', 'INBOX', uid, 42, flag, True)
        self.client.select.assert_not_called()

    def test_flag_update_requires_server_confirmation(self):
        self.client.uid.side_effect = [('OK', [b'7']), ('OK', [b'']), ('OK', [b'1 (UID 7 FLAGS ())'])]
        with self.assertRaisesRegex(RuntimeError, 'could not be verified'):
            self.mutations.set_flag('a', 'INBOX', '7', 42, 'seen', True)
        self.assertEqual(self.client.uid.call_count, 3)

    def test_flag_update_connection_loss_is_uncertain(self):
        self.client.uid.side_effect = [('OK', [b'7']), OSError('synthetic failure')]
        with self.assertRaisesRegex(RuntimeError, 'uncertain'):
            self.mutations.set_flag('a', 'INBOX', '7', 42, 'seen', True)
        self.assertEqual(self.client.uid.call_count, 2)

    def test_move_requires_move_capability_and_existing_uid(self):
        self.client.capabilities = ('IMAP4REV1',)
        with self.assertRaises(ValueError):
            self.mutations.move('a', 'INBOX', '7', 42, 'Archive')
        self.client.uid.assert_not_called()
        self.client.capabilities = ('MOVE',)
        self.client.uid.side_effect = [('OK', [b'7']), ('OK', [b''])]
        self.mutations.move('a', 'INBOX', '7', 42, 'Архив')
        self.assertEqual(self.client.uid.call_args.args[:2], ('move', '7'))

    def test_rename_protects_inbox_and_folder_names(self):
        with self.assertRaises(ValueError): self.mutations.rename_folder('a', 'INBOX', 'Other')
        with self.assertRaises(ValueError): self.mutations.create_folder('a', 'bad\r\nname')
        self.client.rename.assert_not_called()
        self.client.create.assert_not_called()

    def test_draft_keeps_bcc_without_altering_outgoing_message(self):
        message, _ = compose_message('a@example.test', ['b@example.test'], 'Subject', 'Body')
        self.mutations.save_draft('a', 'Черновики', message, bcc=['hidden@example.test'])
        args = self.client.append.call_args.args
        self.assertEqual(args[1], r'(\Draft)')
        self.assertIn(b'Bcc: hidden@example.test', args[3])
        self.assertIsNone(message.get('Bcc'))

    def test_sent_copy_keeps_bcc_only_in_the_private_copy(self):
        message, _ = compose_message('a@example.test', ['b@example.test'], 'Subject', 'Body')
        self.mutations.save_sent('a', 'Отправленные', message, bcc=['hidden@example.test'])
        args = self.client.append.call_args.args
        self.assertEqual(args[1], r'(\Seen)')
        self.assertIn(b'Bcc: hidden@example.test', args[3])
        self.assertIsNone(message.get('Bcc'))


class DeliveryTests(unittest.TestCase):
    def test_smtp_prefers_ipv4_and_keeps_hostname_for_tls(self):
        client = YandexSMTPSSL.__new__(YandexSMTPSSL)
        client._host = 'smtp.yandex.ru'
        client.source_address = None
        client.context = MagicMock()
        raw = MagicMock()
        endpoints = [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 465, 0, 0)),
                     (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 465))]
        with patch('smtp_backend.socket.getaddrinfo', return_value=endpoints), \
             patch('smtp_backend.socket.socket', return_value=raw) as factory:
            client._get_socket('smtp.yandex.ru', 465, 30)
        self.assertEqual(factory.call_args.args[0], socket.AF_INET)
        raw.connect.assert_called_once_with(('127.0.0.1', 465))
        client.context.wrap_socket.assert_called_once_with(raw, server_hostname='smtp.yandex.ru')

    def test_smtp_falls_back_only_before_tls_and_never_ignores_bad_certificate(self):
        client = YandexSMTPSSL.__new__(YandexSMTPSSL)
        client._host = 'smtp.yandex.ru'
        client.source_address = None
        client.context = MagicMock()
        first, second = MagicMock(), MagicMock()
        first.connect.side_effect = TimeoutError('unreachable')
        endpoints = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 465)),
                     (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 465, 0, 0))]
        with patch('smtp_backend.socket.getaddrinfo', return_value=endpoints), \
             patch('smtp_backend.socket.socket', side_effect=[first, second]):
            client._get_socket('smtp.yandex.ru', 465, 30)
        first.close.assert_called_once()
        second.connect.assert_called_once()
        client.context.wrap_socket.assert_called_once_with(second, server_hostname='smtp.yandex.ru')
        raw = MagicMock()
        client.context.wrap_socket.side_effect = ssl.SSLCertVerificationError('bad certificate')
        with patch('smtp_backend.socket.getaddrinfo', return_value=endpoints), \
             patch('smtp_backend.socket.socket', return_value=raw) as factory:
            with self.assertRaises(ssl.SSLCertVerificationError):
                client._get_socket('smtp.yandex.ru', 465, 30)
        self.assertEqual(factory.call_count, 1)
        raw.close.assert_called_once()

    def test_smtp_falls_back_when_socket_family_is_unavailable(self):
        client = YandexSMTPSSL.__new__(YandexSMTPSSL)
        client._host = 'smtp.yandex.ru'
        client.source_address = None
        client.context = MagicMock()
        fallback = MagicMock()
        endpoints = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 465)),
                     (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 465, 0, 0))]
        with patch('smtp_backend.socket.getaddrinfo', return_value=endpoints), \
             patch('smtp_backend.socket.socket', side_effect=[OSError('unavailable'), fallback]):
            client._get_socket('smtp.yandex.ru', 465, 30)
        fallback.connect.assert_called_once()
        client.context.wrap_socket.assert_called_once_with(fallback, server_hostname='smtp.yandex.ru')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        token = Path(self.tmp.name) / 'token'
        token.write_text('fake-token')
        self.account = {'email': 'sender@example.test', 'auth_type': 'oauth', 'oauth_token_file': str(token)}
        self.message, self.envelope = compose_message('sender@example.test', ['to@example.test'], 'subject', 'body', bcc=['hidden@example.test'])
        self.smtp = MagicMock()
        self.smtp.docmd.return_value = (235, b'ok')
        self.smtp.sendmail.return_value = {}
        self.factory = MagicMock(return_value=self.smtp)

    def test_smtp_oauth_does_not_expose_bcc_in_message(self):
        result = deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.assertEqual(result['accepted_count'], 2)
        self.assertIn('hidden@example.test', self.smtp.sendmail.call_args.args[1])
        self.assertNotIn(b'hidden@example.test', self.smtp.sendmail.call_args.args[2])
        self.smtp.quit.assert_called_once()

    def test_partial_refusal_and_uncertain_failure(self):
        self.smtp.sendmail.return_value = {'hidden@example.test': (550, b'private provider response')}
        result = deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.assertEqual((result['accepted_count'], result['refused_count']), (1, 1))
        self.assertEqual(result['accepted_recipients'], ['to@example.test'])
        self.assertEqual(result['refused_recipients'], ['hidden@example.test'])
        self.assertNotIn('private provider response', str(result))
        self.smtp.sendmail.side_effect = smtplib.SMTPServerDisconnected('gone')
        with self.assertRaises(DeliveryUncertain):
            deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)

    def test_duplicate_envelope_rejected_before_connection(self):
        self.envelope['to'] = ['to@example.test', 'to@example.test']
        with self.assertRaisesRegex(ValueError, 'Duplicate recipients'):
            deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.factory.assert_not_called()

    def test_cleanup_failure_does_not_hide_delivery_outcome(self):
        self.smtp.quit.side_effect = OSError('quit failed')
        self.smtp.close.side_effect = OSError('close failed')
        result = deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.assertEqual(result['accepted_count'], 2)
        self.smtp.sendmail.side_effect = smtplib.SMTPServerDisconnected('gone')
        with self.assertRaises(DeliveryUncertain):
            deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)

    def test_unexpected_refusal_recipient_does_not_claim_success(self):
        self.smtp.sendmail.return_value = {'unknown@example.test': (550, b'private server text')}
        with self.assertRaises(DeliveryUncertain):
            deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.smtp.sendmail.assert_called_once()

    def test_invalid_sender_is_rejected_before_connection(self):
        self.envelope['from'] = 'another@example.test'
        with self.assertRaises(ValueError):
            deliver(self.account, self.message, self.envelope, smtp_factory=self.factory)
        self.factory.assert_not_called()


if __name__ == '__main__': unittest.main()
