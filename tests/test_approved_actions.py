import email
import hashlib
import sqlite3
import tempfile
import unittest
from email import policy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from approval_issue import issue
from approved_actions import ApprovedActions


class GuardedActionTests(unittest.TestCase):
    def test_flag_request_requires_exact_schema_before_approval(self):
        action = {'type': 'set_flag', 'account': 'personal', 'folder': 'Drafts',
                  'uid': '910', 'uidvalidity': 42, 'flag': 'flagged', 'enabled': True}
        ApprovedActions.validate_action(action)
        with self.assertRaises(ValueError):
            ApprovedActions.validate_action(action | {'flag': r'\Flagged'})
        malformed = dict(action)
        malformed['value'] = malformed.pop('enabled')
        with self.assertRaises(ValueError):
            ApprovedActions.validate_action(malformed)
        with self.assertRaises(ValueError):
            ApprovedActions.validate_action(action | {'enabled': 1})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        from approval_guard import initialize_replay_db
        initialize_replay_db(Path(self.tmp.name) / 'used.sqlite')
        self.key = Ed25519PrivateKey.generate()
        self.mail = SimpleNamespace(accounts={'personal': {'email': 'sender@example.test'}})
        self.send = MagicMock(return_value={'accepted_count': 1})
        self.executor = ApprovedActions(self.mail, owner='owner', public_key=self.key.public_key(),
                                        replay_db=str(Path(self.tmp.name) / 'used.sqlite'), delivery=self.send)
        self.action = {'type': 'send', 'account': 'personal', 'to': ['to@example.test'],
                       'cc': [], 'bcc': [], 'subject': 'Test', 'body': 'text', 'attachments': []}
        self.approval = issue(self.action, 'owner', self.key, now=1000)
        self.token = SimpleNamespace(subject='owner', scopes=['mail:read', 'mail:send'])

    def run_action(self, action=None, token=None):
        return self.executor.execute(token or self.token, action or self.action,
                                     self.approval['statement'], self.approval['signature'], now=1050)

    def test_exact_action_executes_once(self):
        self.assertEqual(self.run_action(), {'accepted_count': 1})
        with self.assertRaises(ValueError): self.run_action()
        self.send.assert_called_once()

    def test_missing_replay_database_blocks_delivery(self):
        Path(self.executor.replay_db).unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.run_action()
        self.send.assert_not_called()
        self.assertFalse(Path(self.executor.replay_db).exists())

    def test_read_only_other_owner_and_changed_action_rejected_before_delivery(self):
        with self.assertRaises(PermissionError):
            self.run_action(token=SimpleNamespace(subject='owner', scopes=['mail:read']))
        with self.assertRaises(PermissionError):
            self.run_action(token=SimpleNamespace(subject='other', scopes=['mail:send']))
        with self.assertRaises(ValueError):
            self.run_action(action=self.action | {'to': ['other@example.test']})
        self.send.assert_not_called()
        self.run_action()

    def test_invalid_action_is_not_executed(self):
        with self.assertRaises(ValueError):
            self.run_action(action=self.action | {'unexpected': 'extra'})
        self.send.assert_not_called()

    def test_approval_is_bound_to_sender_account(self):
        self.mail.accounts['second'] = {'email': 'other-sender@example.test'}
        with self.assertRaises(ValueError):
            self.run_action(action=self.action | {'account': 'second'})
        self.send.assert_not_called()
        self.run_action()
        account, message, envelope = self.send.call_args.args
        self.assertEqual(account['email'], 'sender@example.test')
        self.assertEqual(str(message['From']), 'sender@example.test')
        self.assertEqual(envelope['from'], 'sender@example.test')

    def test_action_schema_rejects_non_list_recipient_fields_before_approval(self):
        for field in ('to', 'cc', 'bcc', 'attachments'):
            for value in (None, False, '', {}, ()):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    ApprovedActions.validate_action(self.action | {field:value})
        reply = {'type':'reply','account':'personal','to':['to@example.test'],
                 'cc':[],'bcc':[],'original_subject':'Hello',
                 'original_message_id':'<original@example.test>','references':False,
                 'body':'Reply','attachments':[]}
        with self.assertRaises(ValueError):
            ApprovedActions.validate_action(reply)

    def test_failed_delivery_does_not_restore_approval(self):
        self.send.side_effect = RuntimeError('uncertain delivery')
        with self.assertRaises(RuntimeError): self.run_action()
        with self.assertRaises(ValueError): self.run_action()
        self.send.assert_called_once()

    def test_sent_copy_failure_never_retries_or_hides_smtp_acceptance(self):
        self.mail.accounts['personal']['save_sent_copy'] = True
        self.mail.folders = MagicMock(return_value=[{'name': 'Sent', 'flags': [r'\Sent']}])
        self.executor.operations.save_sent = MagicMock(side_effect=OSError('private details'))
        result = self.run_action()
        self.assertEqual(result['accepted_count'], 1)
        self.assertEqual(result['sent_copy'], 'uncertain_check_folder_do_not_resend')
        self.assertNotIn('private details', str(result))
        with self.assertRaises(ValueError):
            self.run_action()
        self.send.assert_called_once()
        self.executor.operations.save_sent.assert_called_once()

    def test_sent_copy_is_saved_once_when_enabled(self):
        self.mail.accounts['personal']['save_sent_copy'] = True
        self.mail.folders = MagicMock(return_value=[{'name': 'Sent', 'flags': [r'\Sent']}])
        self.executor.operations.save_sent = MagicMock(return_value={'created': True})
        result = self.run_action()
        self.assertEqual(result['sent_copy'], 'saved')
        self.send.assert_called_once()
        args, kwargs = self.executor.operations.save_sent.call_args
        self.assertEqual(args[:2], ('personal', 'Sent'))
        self.assertEqual(kwargs['bcc'], [])
        with self.assertRaises(ValueError):
            self.run_action()
        self.executor.operations.save_sent.assert_called_once()

    def test_partial_delivery_result_survives_sent_copy(self):
        self.mail.accounts['personal']['save_sent_copy'] = True
        self.mail.folders = MagicMock(return_value=[{'name': 'Sent', 'flags': [r'\Sent']}])
        self.executor.operations.save_sent = MagicMock(return_value={'created': True})
        self.action['cc'] = ['other@example.test']
        self.approval = issue(self.action, 'owner', self.key, now=1000)
        self.send.return_value = {'accepted_count':1, 'refused_count':1,
                                  'accepted_recipients':['to@example.test'],
                                  'refused_recipients':['other@example.test']}
        result = self.run_action()
        self.assertEqual(result['sent_copy'], 'saved')
        self.assertEqual(result['accepted_recipients'], ['to@example.test'])
        self.assertEqual(result['refused_recipients'], ['other@example.test'])
        self.send.assert_called_once()

    def test_sent_copy_rejects_ambiguous_folder(self):
        self.mail.accounts['personal']['save_sent_copy'] = True
        self.mail.folders = MagicMock(return_value=[{'name': 'A', 'flags': [r'\Sent']},
                                                    {'name': 'B', 'flags': [r'\Sent']}])
        self.executor.operations.save_sent = MagicMock()
        result = self.run_action()
        self.assertEqual(result['sent_copy'], 'not_saved_ambiguous_folder')
        self.executor.operations.save_sent.assert_not_called()

    def test_sent_copy_lookup_failure_is_reported_without_resending(self):
        self.mail.accounts['personal']['save_sent_copy'] = True
        self.mail.folders = MagicMock(side_effect=OSError('private details'))
        self.executor.operations.save_sent = MagicMock()
        result = self.run_action()
        self.assertEqual(result['accepted_count'], 1)
        self.assertEqual(result['sent_copy'], 'not_saved_folder_lookup_failed')
        self.executor.operations.save_sent.assert_not_called()
        self.send.assert_called_once()
        with self.assertRaises(ValueError):
            self.run_action()

    def test_trash_requires_exact_unique_special_use_folder(self):
        action = {'type': 'trash', 'account': 'personal', 'folder': 'INBOX', 'uid': '7',
                  'uidvalidity': 42, 'destination': 'Trash'}
        approval = issue(action, 'owner', self.key, now=1000)
        token = SimpleNamespace(subject='owner', scopes=['mail:modify'])
        self.mail.folders = MagicMock(return_value=[{'name': 'Other', 'flags': [r'\Trash']}])
        self.executor.operations.move = MagicMock(return_value={'moved': True})
        with self.assertRaises(ValueError):
            self.executor.execute(token, action, approval['statement'], approval['signature'], now=1050)
        self.executor.operations.move.assert_not_called()
        self.mail.folders.return_value = [{'name': 'Trash', 'flags': [r'\Trash']}]
        self.executor.execute(token, action, approval['statement'], approval['signature'], now=1050)
        self.executor.operations.move.assert_called_once_with('personal', 'INBOX', '7', 42, 'Trash')

    def test_reply_uses_signed_recipient_and_thread_headers(self):
        action = {'type':'reply','account':'personal','to':['to@example.test'],'cc':[],
                  'bcc':['hidden@example.test'],'original_subject':'Hello',
                  'original_message_id':'<original@example.test>','references':[],
                  'body':'Reply','attachments':[]}
        approval = issue(action, 'owner', self.key, now=1000)
        self.executor.execute(self.token, action, approval['statement'], approval['signature'], now=1050)
        _account, message, envelope = self.send.call_args.args
        self.assertEqual(str(message['In-Reply-To']), '<original@example.test>')
        self.assertEqual(str(message['Subject']), 'Re: Hello')
        self.assertIsNone(message['Bcc'])
        self.assertIn('hidden@example.test', envelope['to'])
        altered = action | {'to':['other@example.test']}
        with self.assertRaises(ValueError):
            self.executor.execute(self.token, altered, approval['statement'], approval['signature'], now=1050)
        self.send.assert_called_once()

    def test_forward_attaches_only_signed_original(self):
        original = b'Subject: Original\r\n\r\nText\r\n'
        source = email.message_from_bytes(original, policy=policy.default)
        self.mail.raw = MagicMock(return_value=source)
        action = {'type':'forward','account':'personal','to':['to@example.test'],'cc':[], 'bcc':[],
                  'original_subject':'Original','source_folder':'INBOX','source_uid':'7','source_uidvalidity':42,
                  'original_sha256':hashlib.sha256(source.as_bytes(policy=policy.SMTP)).hexdigest(),'body':'FYI'}
        approval = issue(action, 'owner', self.key, now=1000)
        other = email.message_from_bytes(b'Subject: Original\r\n\r\nChanged\r\n', policy=policy.default)
        self.mail.raw.return_value = other
        with self.assertRaises(ValueError):
            self.executor.execute(self.token, action, approval['statement'], approval['signature'], now=1050)
        self.send.assert_not_called()
        self.mail.raw.return_value = source
        self.executor.execute(self.token, action, approval['statement'], approval['signature'], now=1050)
        _account, message, _envelope = self.send.call_args.args
        self.assertEqual(str(message['Subject']), 'Fwd: Original')
        attached = list(message.iter_attachments())[0]
        self.assertEqual(attached.get_content_type(), 'message/rfc822')
        self.assertEqual(str(attached.get_payload(0)['Subject']), 'Original')
        altered = action | {'source_uid':'8'}
        with self.assertRaises(ValueError):
            self.executor.execute(self.token, altered, approval['statement'], approval['signature'], now=1050)
        self.send.assert_called_once()

    def test_reply_draft_requires_modify_scope_and_preserves_thread(self):
        action = {'type':'save_reply_draft','account':'personal','folder':'Drafts',
                  'to':['to@example.test'],'cc':[],'bcc':['hidden@example.test'],
                  'original_subject':'Hello','original_message_id':'<original@example.test>',
                  'references':[],'body':'Reply','attachments':[]}
        approval = issue(action, 'owner', self.key, now=1000)
        self.executor.operations.save_draft = MagicMock(return_value={'created':True})
        with self.assertRaises(PermissionError):
            self.executor.execute(self.token, action, approval['statement'], approval['signature'], now=1050)
        token = SimpleNamespace(subject='owner', scopes=['mail:modify'])
        self.executor.execute(token, action, approval['statement'], approval['signature'], now=1050)
        args, kwargs = self.executor.operations.save_draft.call_args
        self.assertEqual(args[:2], ('personal','Drafts'))
        self.assertEqual(str(args[2]['In-Reply-To']), '<original@example.test>')
        self.assertEqual(kwargs['bcc'], ['hidden@example.test'])
        self.send.assert_not_called()

    def test_forward_draft_checks_source_digest_before_saving(self):
        source = email.message_from_bytes(b'Subject: Original\r\n\r\nText\r\n', policy=policy.default)
        self.mail.raw = MagicMock(return_value=source)
        action = {'type':'save_forward_draft','account':'personal','folder':'Drafts',
                  'to':['to@example.test'],'cc':[],'bcc':[],'original_subject':'Original',
                  'source_folder':'INBOX','source_uid':'7','source_uidvalidity':42,
                  'original_sha256':hashlib.sha256(source.as_bytes(policy=policy.SMTP)).hexdigest(),'body':'FYI'}
        approval = issue(action, 'owner', self.key, now=1000)
        self.executor.operations.save_draft = MagicMock(return_value={'created':True})
        token = SimpleNamespace(subject='owner', scopes=['mail:modify'])
        self.mail.raw.return_value = email.message_from_bytes(b'Subject: Original\r\n\r\nChanged\r\n', policy=policy.default)
        with self.assertRaises(ValueError):
            self.executor.execute(token, action, approval['statement'], approval['signature'], now=1050)
        self.executor.operations.save_draft.assert_not_called()
        self.mail.raw.return_value = source
        self.executor.execute(token, action, approval['statement'], approval['signature'], now=1050)
        message = self.executor.operations.save_draft.call_args.args[2]
        self.assertEqual(list(message.iter_attachments())[0].get_content_type(), 'message/rfc822')
        self.send.assert_not_called()


if __name__ == '__main__': unittest.main()
