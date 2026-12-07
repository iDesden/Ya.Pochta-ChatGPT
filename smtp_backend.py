"""Experimental SMTP delivery backend for the guarded MCP write tools.

Callers must enforce authorization, obtain approval for the exact message,
and handle uncertain delivery without an automatic retry.
"""
import base64
import socket
import smtplib
import ssl
import time
from email import policy
from pathlib import Path
from compose_mail import mailbox
from mail_backend import xoauth2_response
from yandex_token import get_access_token

SMTP_HOSTS = {'smtp.yandex.ru', 'smtp.yandex.com'}


class DeliveryUncertain(RuntimeError):
    """The provider may have accepted the message; do not retry automatically."""


class YandexSMTPSSL(smtplib.SMTP_SSL):
    """Prefer reachable IPv4 while preserving TLS hostname verification.

    Fail over only while establishing a TCP connection, before SMTP starts.
    Never retry a message or retry a TLS verification failure on another host.
    """
    def _get_socket(self, host, port, timeout):
        endpoints = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        endpoints.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
        deadline = time.monotonic() + timeout
        last_error = None
        for family, socktype, proto, _canon, address in endpoints:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            raw = None
            try:
                raw = socket.socket(family, socktype, proto)
                raw.settimeout(min(5.0, remaining))
                if self.source_address:
                    raw.bind(self.source_address)
                raw.connect(address)
            except OSError as exc:
                last_error = exc
                if raw is not None:
                    raw.close()
                continue
            try:
                raw.settimeout(timeout)
                return self.context.wrap_socket(raw, server_hostname=self._host)
            except BaseException:
                raw.close()
                raise
        if last_error is not None:
            raise last_error
        raise TimeoutError('SMTP connection could not be established')


def deliver(account, message, envelope, *, smtp_factory=YandexSMTPSSL):
    host = account.get('smtp_host', 'smtp.yandex.ru')
    if host not in SMTP_HOSTS:
        raise ValueError('Unsupported SMTP host')
    if envelope.get('from') != account['email'] or not envelope.get('to'):
        raise ValueError('SMTP envelope does not match the account')
    if str(message.get('From', '')) != account['email']:
        raise ValueError('Message sender does not match the account')
    if not isinstance(envelope['to'], list) or not 1 <= len(envelope['to']) <= 50:
        raise ValueError('Invalid recipients')
    for recipient in envelope['to']:
        mailbox(recipient)
    if len(set(envelope['to'])) != len(envelope['to']):
        raise ValueError('Duplicate recipients are not allowed')
    if message.get('Bcc') is not None:
        raise ValueError('Blind recipients must not appear in message headers')
    method = account.get('auth_type', 'password')
    if method == 'oauth_refresh':
        options = {'key_file': account.get('token_encryption_key_file')}
        if 'client_secret_encrypted' in account:
            options['encrypted_client_secret'] = account['client_secret_encrypted']
        secret = get_access_token(account['token_store_file'], account['client_id'], account['client_secret_file'],
                                  **options)
    elif method in ('oauth', 'password'):
        key = 'oauth_token_file' if method == 'oauth' else 'password_file'
        secret = Path(account[key]).read_text(encoding='utf-8').rstrip('\r\n')
    else:
        raise ValueError('Unsupported authentication method')
    if not secret:
        raise ValueError('Empty credential')
    client = smtp_factory(host, 465, timeout=30, context=ssl.create_default_context())
    try:
        if method in ('oauth', 'oauth_refresh'):
            code, _ = client.docmd('AUTH', 'XOAUTH2 ' + base64.b64encode(xoauth2_response(account['email'], secret)).decode('ascii'))
            if code != 235:
                raise ValueError('SMTP authentication failed')
        else:
            client.login(account['email'], secret)
        try:
            refused = client.sendmail(envelope['from'], envelope['to'], message.as_bytes(policy=policy.SMTP))
        except smtplib.SMTPRecipientsRefused as exc:
            raise ValueError('All recipients rejected; no message sent') from exc
        except (smtplib.SMTPException, OSError) as exc:
            raise DeliveryUncertain('Delivery status is uncertain; check Sent before retrying') from exc
        if not isinstance(refused, dict) or any(address not in envelope['to'] for address in refused):
            raise DeliveryUncertain('SMTP recipient outcome is uncertain; check mail before any retry')
        accepted = [address for address in envelope['to'] if address not in refused]
        rejected = [address for address in envelope['to'] if address in refused]
        return {'accepted_count': len(accepted), 'refused_count': len(rejected),
                'accepted_recipients': accepted, 'refused_recipients': rejected,
                'note': 'SMTP acceptance does not guarantee delivery or a copy in Sent. Do not retry accepted recipients.'}
    finally:
        # A QUIT failure after successful DATA must not obscure the accepted result.
        try:
            client.quit()
        except (smtplib.SMTPException, OSError):
            try:
                client.close()
            except OSError:
                # Cleanup must not hide an accepted or uncertain delivery.
                pass
