"""Experimental guarded operations used by opt-in MCP write tools.

No caller may supply an approval signing key to this process. A separate
trusted interface must present the full action to its owner and obtain the
signature before this module can safely be deployed.
"""
import hashlib
import hmac
import re
from email import policy
from approval_guard import consume_approval, require_scope
from compose_mail import compose_message, compose_reply, compose_forward
from mail_mutations import MailMutations
from smtp_backend import deliver


class ApprovedActions:
    def __init__(self, mail, *, owner, public_key, replay_db, delivery=deliver):
        if not isinstance(owner, str) or not owner:
            raise ValueError('Owner is required')
        self.mail, self.owner, self.public_key, self.replay_db = mail, owner, public_key, replay_db
        self.operations = MailMutations(mail)
        self.delivery = delivery

    @staticmethod
    def validate_action(action):
        if type(action) is not dict or type(action.get('type')) is not str:
            raise ValueError('Invalid action')
        name = action['type']
        fields = {
            'set_flag': {'type', 'account', 'folder', 'uid', 'uidvalidity', 'flag', 'enabled'},
            'move': {'type', 'account', 'folder', 'uid', 'uidvalidity', 'destination'},
            'trash': {'type', 'account', 'folder', 'uid', 'uidvalidity', 'destination'},
            'create_folder': {'type', 'account', 'folder'},
            'rename_folder': {'type', 'account', 'old_name', 'new_name'},
            'save_draft': {'type', 'account', 'folder', 'to', 'cc', 'bcc', 'subject', 'body', 'attachments'},
            'save_reply_draft': {'type', 'account', 'folder', 'to', 'cc', 'bcc', 'original_subject',
                                 'original_message_id', 'references', 'body', 'attachments'},
            'save_forward_draft': {'type', 'account', 'folder', 'to', 'cc', 'bcc', 'original_subject',
                                   'source_folder', 'source_uid', 'source_uidvalidity', 'original_sha256', 'body'},
            'send': {'type', 'account', 'to', 'cc', 'bcc', 'subject', 'body', 'attachments'},
            'reply': {'type', 'account', 'to', 'cc', 'bcc', 'original_subject', 'original_message_id', 'references', 'body', 'attachments'},
            'forward': {'type', 'account', 'to', 'cc', 'bcc', 'original_subject', 'source_folder', 'source_uid',
                        'source_uidvalidity', 'original_sha256', 'body'},
        }
        if name not in fields or set(action) != fields[name]:
            raise ValueError('Invalid action parameters')
        if any(type(action[field]) is not list for field in ('to', 'cc', 'bcc', 'attachments', 'references')
               if field in action):
            raise ValueError('Recipient, attachment and reference fields must be lists')
        if name == 'set_flag' and (action['flag'] not in ('seen', 'flagged', 'answered', 'draft') or
                                   type(action['enabled']) is not bool):
            raise ValueError('Invalid flag; use seen, flagged, answered or draft and boolean enabled')

    def execute(self, token, action, statement, signature, *, now=None):
        self.validate_action(action)
        name = action['type']
        scope = require_scope(token, name)
        if getattr(token, 'subject', None) != self.owner:
            raise PermissionError('Unauthorized owner')
        account = action['account']
        if not isinstance(account, str) or account not in self.mail.accounts:
            raise ValueError('Unknown account')

        if name == 'trash':
            folders = self.mail.folders(account)
            trash = [item['name'] for item in folders
                     if any(flag.lower() == r'\trash' for flag in item.get('flags', []))]
            if len(trash) != 1 or action['destination'] != trash[0]:
                raise ValueError('Trash folder is ambiguous or has changed; review action again')

        prepared = None
        if name in ('send', 'save_draft'):
            prepared = compose_message(self.mail.accounts[account]['email'], action['to'], action['subject'],
                                       action['body'], cc=action['cc'], bcc=action['bcc'],
                                       attachments=action['attachments'])
        elif name in ('reply', 'save_reply_draft'):
            prepared = compose_reply(self.mail.accounts[account]['email'], action['to'], action['original_subject'],
                                     action['original_message_id'], action['body'], references=action['references'],
                                     cc=action['cc'], bcc=action['bcc'], attachments=action['attachments'])
        elif name in ('forward', 'save_forward_draft'):
            expected = action['original_sha256']
            if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
                raise ValueError('Invalid original message digest')
            source = self.mail.raw(account, action['source_folder'], action['source_uid'], action['source_uidvalidity'])
            original = source.as_bytes(policy=policy.SMTP)
            if len(original) > 5_000_000 or not hmac.compare_digest(hashlib.sha256(original).hexdigest(), expected):
                raise ValueError('Original message changed or exceeds size limit')
            if str(source.get('Subject', '')) != action['original_subject']:
                raise ValueError('Original subject does not match the reviewed message')
            prepared = compose_forward(self.mail.accounts[account]['email'], action['to'], action['original_subject'],
                                       original, action['body'], cc=action['cc'], bcc=action['bcc'])
        consume_approval(self.public_key, statement, signature, action=action, owner=self.owner,
                         scope=scope, db_path=self.replay_db, now=now)

        if name == 'set_flag':
            return self.operations.set_flag(account, action['folder'], action['uid'], action['uidvalidity'], action['flag'], action['enabled'])
        if name in ('move', 'trash'):
            return self.operations.move(account, action['folder'], action['uid'], action['uidvalidity'], action['destination'])
        if name == 'create_folder':
            return self.operations.create_folder(account, action['folder'])
        if name == 'rename_folder':
            return self.operations.rename_folder(account, action['old_name'], action['new_name'])
        if name in ('save_draft', 'save_reply_draft', 'save_forward_draft'):
            return self.operations.save_draft(account, action['folder'], prepared[0], bcc=action['bcc'])
        result = self.delivery(self.mail.accounts[account], *prepared)
        if self.mail.accounts[account].get('save_sent_copy', False) and result.get('accepted_count', 0) > 0:
            result = dict(result)
            try:
                folders = self.mail.folders(account)
                sent = [item['name'] for item in folders
                        if any(flag.lower() == r'\sent' for flag in item.get('flags', []))]
            except Exception:
                # SMTP was already accepted, but no copy was attempted.
                result['sent_copy'] = 'not_saved_folder_lookup_failed'
            else:
                if len(sent) != 1:
                    result['sent_copy'] = 'not_saved_ambiguous_folder'
                else:
                    try:
                        self.operations.save_sent(account, sent[0], prepared[0], bcc=action['bcc'])
                        result['sent_copy'] = 'saved'
                    except Exception:
                        # The IMAP server may have appended before the connection failed.
                        result['sent_copy'] = 'uncertain_check_folder_do_not_resend'
        return result
