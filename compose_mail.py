"""Offline MIME composition. This module never sends or saves messages."""
import base64
import binascii
import mimetypes
import re
from email.headerregistry import Address
from email.message import EmailMessage
from email import policy
from email.parser import BytesParser
from email.utils import format_datetime, make_msgid
from datetime import datetime, timezone

MAX_BODY_BYTES = 500_000
MAX_ATTACHMENTS = 10
MAX_ATTACHMENT_BYTES = 2_000_000
MAX_TOTAL_ATTACHMENT_BYTES = 5_000_000


def mailbox(value):
    if not isinstance(value, str) or not value or len(value) > 320 or not value.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError('Invalid mailbox address')
    try:
        address = Address(addr_spec=value)
    except (ValueError, TypeError) as exc:
        raise ValueError('Invalid mailbox address') from exc
    if not address.username or not address.domain or address.addr_spec != value:
        raise ValueError('Invalid mailbox address')
    return value


def _addresses(values):
    if not isinstance(values, list): raise ValueError('Recipient list required')
    return [mailbox(value) for value in values]


def compose_message(sender, to, subject, body, *, cc=None, bcc=None, attachments=None):
    """Compose a message, returning its MIME object and envelope. No network or disk access."""
    sender=mailbox(sender)
    to=_addresses(to)
    cc=_addresses([] if cc is None else cc)
    bcc=_addresses([] if bcc is None else bcc)
    recipients=to+cc+bcc
    if not recipients or len(recipients)>50: raise ValueError('Recipient count must be between 1 and 50')
    if len(set(recipients)) != len(recipients): raise ValueError('Duplicate recipients are not allowed')
    if not isinstance(subject,str) or len(subject)>998 or any(ord(c)<32 or ord(c)==127 for c in subject):
        raise ValueError('Invalid subject')
    if not isinstance(body,str) or len(body.encode('utf-8'))>MAX_BODY_BYTES or '\x00' in body:
        raise ValueError('Invalid message body')
    attachments=[] if attachments is None else attachments
    if not isinstance(attachments,list) or len(attachments)>MAX_ATTACHMENTS: raise ValueError('Too many attachments')
    message=EmailMessage()
    message['From']=sender
    if to: message['To']=', '.join(to)
    if cc: message['Cc']=', '.join(cc)
    # Bcc stays only in the SMTP envelope and is never added to message headers.
    message['Subject']=subject
    message['Date']=format_datetime(datetime.now(timezone.utc))
    message['Message-ID']=make_msgid(domain=Address(addr_spec=sender).domain)
    message.set_content(body)
    total=0
    for item in attachments:
        if not isinstance(item,dict) or set(item) != {'filename','base64'}: raise ValueError('Invalid attachment')
        name=item['filename']; encoded=item['base64']
        if not isinstance(name,str) or not name or len(name)>200 or name in ('.','..') or any(c in '/\\' or ord(c)<32 or ord(c)==127 for c in name):
            raise ValueError('Invalid attachment filename')
        if not isinstance(encoded,str) or len(encoded)>((MAX_ATTACHMENT_BYTES+2)//3)*4:
            raise ValueError('Attachment exceeds size limit')
        try: content=base64.b64decode(encoded,validate=True)
        except (binascii.Error,ValueError) as exc: raise ValueError('Invalid attachment encoding') from exc
        if len(content)>MAX_ATTACHMENT_BYTES: raise ValueError('Attachment exceeds size limit')
        total+=len(content)
        if total>MAX_TOTAL_ATTACHMENT_BYTES: raise ValueError('Total attachments exceed size limit')
        guessed,_=mimetypes.guess_type(name)
        maintype,subtype=(guessed or 'application/octet-stream').split('/',1)
        message.add_attachment(content,maintype=maintype,subtype=subtype,filename=name)
    return message, {'from':sender,'to':recipients}


def reply_subject(original_subject):
    if not isinstance(original_subject,str) or any(ord(c)<32 or ord(c)==127 for c in original_subject):
        raise ValueError('Invalid original subject')
    return original_subject if re.match(r'^\s*re\s*:',original_subject,re.IGNORECASE) else 'Re: '+original_subject


def forward_subject(original_subject):
    if not isinstance(original_subject,str) or any(ord(c)<32 or ord(c)==127 for c in original_subject):
        raise ValueError('Invalid original subject')
    return original_subject if re.match(r'^\s*(?:fwd|fw)\s*:',original_subject,re.IGNORECASE) else 'Fwd: '+original_subject


def compose_reply(sender, to, original_subject, original_message_id, body, *, references=None, cc=None, bcc=None, attachments=None):
    """Compose a threaded reply to explicit recipients; do not send it."""
    message_id_pattern = r'<[^\s<>@]+@[^\s<>@]+>'
    def valid_message_id(value):
        return (isinstance(value, str) and len(value) <= 300 and value.isascii() and
                all(33 <= ord(char) <= 126 for char in value) and re.fullmatch(message_id_pattern, value) is not None)
    if not valid_message_id(original_message_id):
        raise ValueError('Invalid original Message-ID')
    references = [] if references is None else references
    if not isinstance(references, list) or len(references) > 20:
        raise ValueError('Invalid reference list')
    if any(not valid_message_id(item) for item in references):
        raise ValueError('Invalid reference list')
    chain = references + ([] if original_message_id in references else [original_message_id])
    if len(' '.join(chain)) > 900:
        raise ValueError('Reference list is too long')
    message, envelope = compose_message(sender, to, reply_subject(original_subject), body, cc=cc, bcc=bcc, attachments=attachments)
    message['In-Reply-To'] = original_message_id
    message['References'] = ' '.join(chain)
    return message, envelope


def compose_forward(sender, to, original_subject, original_bytes, body, *, cc=None, bcc=None):
    """Compose a forward with the original attached as an RFC 822 message."""
    if not isinstance(original_bytes, bytes) or not original_bytes or len(original_bytes) > 5_000_000:
        raise ValueError('Original message is empty or too large')
    original = BytesParser(policy=policy.default).parsebytes(original_bytes)
    message, envelope = compose_message(sender, to, forward_subject(original_subject), body, cc=cc, bcc=bcc)
    message.add_attachment(original, subtype='rfc822', filename='forwarded.eml')
    return message, envelope
