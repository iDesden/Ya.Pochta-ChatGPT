"""Experimental IMAP mutations; not exposed through MCP.

Callers must enforce authorization and obtain the owner's approval before use.
No method permanently deletes a message or changes multiple messages at once.
"""
import copy
import imaplib
import re
from email import policy
from compose_mail import mailbox
from mail_backend import checked_uid, quote_mailbox

SYSTEM_FLAGS = {'seen': r'\Seen', 'flagged': r'\Flagged', 'answered': r'\Answered', 'draft': r'\Draft'}


class MailMutations:
    def __init__(self, mail):
        self.mail = mail

    @staticmethod
    def _select(client, folder, uidvalidity):
        if type(uidvalidity) is not int or uidvalidity < 1:
            raise ValueError('Invalid UIDVALIDITY')
        status, _ = client.select(quote_mailbox(folder), readonly=False)
        if status != 'OK':
            raise ValueError('Cannot select folder for writing')
        typ, values = client.response('UIDVALIDITY')
        if typ != 'UIDVALIDITY' or not values or not values[0] or int(values[0]) != uidvalidity:
            raise ValueError('Mailbox UIDVALIDITY changed; search again')

    @staticmethod
    def _ensure_exists(client, uid):
        status, values = client.uid('search', None, 'UID', uid)
        if status != 'OK' or not values or (values[0] or b'').split() != [uid.encode('ascii')]:
            raise ValueError('Message not found')

    def set_flag(self, account, folder, uid, uidvalidity, flag, enabled):
        uid = checked_uid(uid)
        if flag not in SYSTEM_FLAGS or type(enabled) is not bool:
            raise ValueError('Unsupported flag or value')
        with self.mail.connect(account) as client:
            self._select(client, folder, uidvalidity)
            self._ensure_exists(client, uid)
            operation = '+FLAGS.SILENT' if enabled else '-FLAGS.SILENT'
            try:
                status, _ = client.uid('store', uid, operation, '(' + SYSTEM_FLAGS[flag] + ')')
                if status != 'OK':
                    raise RuntimeError('Flag update could not be confirmed; check before retrying')
                status, rows = client.uid('fetch', uid, '(UID FLAGS)')
                data = b' '.join(row for row in (rows or []) if isinstance(row, bytes))
                found_uid = re.search(rb'\bUID\s+(\d+)\b', data, re.IGNORECASE)
                found_flags = re.search(rb'\bFLAGS\s*\(([^)]*)\)', data, re.IGNORECASE)
                expected = SYSTEM_FLAGS[flag].encode('ascii').lower()
                flags = {item.lower() for item in found_flags.group(1).split()} if found_flags else set()
                if (status != 'OK' or not found_uid or found_uid.group(1).decode('ascii') != uid or
                        not found_flags or (expected in flags) != enabled):
                    raise RuntimeError('Flag update could not be verified; check before retrying')
            except (imaplib.IMAP4.error, OSError) as exc:
                raise RuntimeError('Flag update outcome is uncertain; check before retrying') from exc
        return {'updated': True}

    def move(self, account, folder, uid, uidvalidity, destination):
        uid = checked_uid(uid)
        target = quote_mailbox(destination)
        if folder == destination:
            raise ValueError('Source and destination are the same')
        with self.mail.connect(account) as client:
            self._select(client, folder, uidvalidity)
            if 'MOVE' not in {str(c.decode('ascii') if isinstance(c, bytes) else c).upper() for c in client.capabilities}:
                raise ValueError('Server does not support safe MOVE')
            self._ensure_exists(client, uid)
            status, _ = client.uid('move', uid, target)
            if status != 'OK':
                raise ValueError('Move failed; check both folders before retrying')
        return {'moved': True, 'new_uid': None, 'note': 'Search the destination folder for its new UID.'}

    def create_folder(self, account, folder):
        name = quote_mailbox(folder)
        with self.mail.connect(account) as client:
            status, _ = client.create(name)
            if status != 'OK':
                raise ValueError('Folder creation failed')
        return {'created': True}

    def save_draft(self, account, folder, message, *, bcc=None):
        """Append a new draft; existing drafts are never overwritten."""
        target = quote_mailbox(folder)
        if message.get('Bcc') is not None:
            raise ValueError('Provide blind recipients separately')
        if bcc is None:
            bcc = []
        if not isinstance(bcc, list) or len(bcc) > 50:
            raise ValueError('Invalid blind recipients')
        draft = copy.deepcopy(message)
        if bcc:
            draft['Bcc'] = ', '.join(mailbox(address) for address in bcc)
        raw = draft.as_bytes(policy=policy.SMTP)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError('Draft exceeds size limit')
        with self.mail.connect(account) as client:
            status, _ = client.append(target, r'(\Draft)', None, raw)
            if status != 'OK':
                raise ValueError('Draft save failed; check the folder before retrying')
        return {'created': True, 'note': 'A new draft was appended; search the folder for its UID.'}

    def save_sent(self, account, folder, message, *, bcc=None):
        """Append one sent copy; caller must never retry SMTP when this fails."""
        target = quote_mailbox(folder)
        if message.get('Bcc') is not None:
            raise ValueError('Provide blind recipients separately')
        if bcc is None:
            bcc = []
        if not isinstance(bcc, list) or len(bcc) > 50:
            raise ValueError('Invalid blind recipients')
        sent = copy.deepcopy(message)
        if bcc:
            sent['Bcc'] = ', '.join(mailbox(address) for address in bcc)
        raw = sent.as_bytes(policy=policy.SMTP)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError('Sent copy exceeds size limit')
        with self.mail.connect(account) as client:
            status, _ = client.append(target, r'(\Seen)', None, raw)
            if status != 'OK':
                raise ValueError('Sent copy was not confirmed')
        return {'created': True}

    def rename_folder(self, account, old_name, new_name):
        old, new = quote_mailbox(old_name), quote_mailbox(new_name)
        if old_name.upper() == 'INBOX' or new_name.upper() == 'INBOX':
            raise ValueError('Renaming INBOX is not supported')
        if old_name == new_name:
            raise ValueError('Folder names are identical')
        with self.mail.connect(account) as client:
            status, _ = client.rename(old, new)
            if status != 'OK':
                raise ValueError('Folder rename failed')
        return {'renamed': True}
