"""Experimental MCP write tools, explicitly disabled unless configured.

An independent trusted owner must review and sign the exact pending action.
This module does not have access to the owner's private signing key.
"""
import os
import stat
from pathlib import Path
from typing import Any
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import ToolAnnotations
from approval_guard import ApprovalClockRollback, REQUIRED_SCOPE, require_scope
from approval_queue import ApprovalQueue, ApprovalQueueFull
from approved_actions import ApprovedActions
from smtp_backend import DeliveryUncertain
from audit import audit_tool


def load_public_key(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o027 or
                info.st_nlink != 1 or info.st_size > 4096):
            raise ValueError('Unsafe approval public key')
        data = stream.read(4097)
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('Invalid approval public key')
    return key


def build_queue(mail, owner, root):
    base = Path(root)
    if not base.is_absolute():
        raise ValueError('Approval storage must use an absolute path')
    key = load_public_key(base / 'owner-public.pem')
    executor = ApprovedActions(mail, owner=owner, public_key=key, replay_db=str(base / 'replay' / 'used.sqlite'))
    return ApprovalQueue(base / 'pending', base / 'approved', executor)


def register_write_tools(mcp, queue, owner):
    write = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)
    def metadata(scope):
        return {'securitySchemes': [{'type': 'oauth2', 'scopes': ['mail:read', scope]}]}

    def authorized(expected_scope, action_name):
        token = get_access_token()
        if token is None or token.subject != owner:
            raise PermissionError('Unauthorized owner')
        if require_scope(token, action_name) != expected_scope:
            raise PermissionError('Wrong action permission')
        return token

    def submit(action, scope):
        if type(action) is not dict or type(action.get('type')) is not str:
            raise ValueError('Invalid action')
        name = action['type']
        authorized(scope, name)
        if REQUIRED_SCOPE.get(name) != scope:
            raise ValueError('Wrong action type')
        ApprovedActions.validate_action(action)
        return {'request_id': queue.submit(action), 'status': 'awaiting_owner_approval',
                'note': 'The owner must review and approve this exact action in a separate trusted interface.'}

    def safe_submit(action, scope):
        try:
            return submit(action, scope)
        except ApprovalQueueFull:
            raise ValueError('Approval queue is full; contact the owner before preparing more actions.') from None
        except ValueError as exc:
            # Only fixed validation messages may reach a client. In particular,
            # never include submitted values, paths or provider responses.
            safe_errors = {
                'Invalid action parameters',
                'Recipient, attachment and reference fields must be lists',
                'Invalid flag; use seen, flagged, answered or draft and boolean enabled',
            }
            if type(exc) is ValueError and str(exc) in safe_errors:
                raise ValueError(str(exc)) from None
            raise ValueError('Cannot prepare action; check permission and parameters.') from None
        except Exception:
            # Do not expose paths, credentials, or provider replies to the client.
            raise ValueError('Cannot prepare action; check permission and parameters.') from None

    def safe_execute(request_id, scope, action_name):
        try:
            token = authorized(scope, action_name)
            return queue.execute(token, request_id, expected_scope=scope)
        except DeliveryUncertain:
            raise ValueError('Delivery outcome is uncertain; check mail before any retry.') from None
        except ApprovalClockRollback:
            raise ValueError('Server clock moved backwards; action blocked. Check system time before retrying.') from None
        except FileNotFoundError:
            raise ValueError('The request or owner approval is not available.') from None
        except Exception:
            raise ValueError('Action could not be completed; check its status before retrying.') from None

    def safe_status(request_id, scope, action_name):
        try:
            token = authorized(scope, action_name)
            return queue.status(token, request_id, expected_scope=scope)
        except Exception:
            raise ValueError('Cannot check approval status; verify permissions and request ID.') from None

    read_status = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

    @mcp.tool(annotations=read_status, meta=metadata('mail:modify'))
    @audit_tool(correlate=True)
    def get_mail_change_approval_status(request_id: str) -> dict:
        """Check approval of a mail modification without executing or consuming it.

        An 'approved' status is advisory. execute_mail_change repeats all
        authorization, signature, time and replay checks. Never retry an
        uncertain action automatically.
        """
        return safe_status(request_id, 'mail:modify', 'set_flag')

    @mcp.tool(annotations=read_status, meta=metadata('mail:send'))
    @audit_tool(correlate=True)
    def get_mail_send_approval_status(request_id: str) -> dict:
        """Check approval of a send without executing or consuming it.

        An 'approved' status is advisory. execute_mail_send repeats all
        authorization, signature, time and replay checks. Never retry an
        uncertain send automatically.
        """
        return safe_status(request_id, 'mail:send', 'send')

    @mcp.tool(annotations=write, meta=metadata('mail:modify'))
    @audit_tool(correlate=True)
    def request_mail_change(action: dict[str, Any]) -> dict:
        """Prepare one mail modification for independent owner review; does not modify mail.

        Supported types: set_flag, move, trash, create_folder, rename_folder,
        save_draft, save_reply_draft and save_forward_draft. Draft actions must
        include an explicit folder, account, recipients, content and relevant
        original message details. For forwarding first call get_forward_reference
        and include the source UID, UIDVALIDITY, folder, subject and SHA-256.
        Review is required before execution; saving creates a new draft.
        For set_flag provide exactly type, account, folder, uid, uidvalidity,
        flag and enabled. flag is one of seen, flagged, answered, draft (lowercase,
        without backslash); enabled is a boolean. Do not use a value field.
        For move and trash provide exactly type, account, folder, uid,
        uidvalidity and destination. For trash, destination must be the one
        folder with the IMAP special-use Trash flag, obtained from list_folders.
        For create_folder use type, account, folder; for rename_folder use
        type, account, old_name, new_name. uid is a string and uidvalidity an integer.
        For save_draft use type, account, folder, to, cc, bcc, subject, body,
        attachments. Recipient and attachment fields are lists; use [] if empty.
        For save_reply_draft use type, account, folder, to, cc, bcc,
        original_subject, original_message_id, references, body, attachments.
        references must be a list of Message-ID strings, not a string; when
        the source metadata has an empty References header, use []. Otherwise
        split the header into its individual Message-ID values.
        For save_forward_draft use type, account, folder, to, cc, bcc,
        original_subject, source_folder, source_uid, source_uidvalidity,
        original_sha256 and body. Obtain source details from get_forward_reference.
        """
        return safe_submit(action, 'mail:modify')

    @mcp.tool(annotations=write, meta=metadata('mail:send'))
    @audit_tool(correlate=True)
    def request_mail_send(action: dict[str, Any]) -> dict:
        """Prepare a send, reply or forward for independent owner review; does not send.

        All require type, account, to, cc, bcc and body. A send also requires
        subject and attachments; a reply requires original_subject,
        original_message_id, references and attachments. A forward requires
        source_folder, source_uid, source_uidvalidity, original_subject and
        original_sha256 obtained from get_forward_reference. The entire original
        message, including headers and attachments, is forwarded as an .eml file.
        For replies references must be a list of Message-ID strings: use []
        when the source References header is empty, otherwise split the header
        into its individual Message-ID values. Never pass a single string.
        Attachments use {'filename': ..., 'base64': ...}; use [] when absent.
        The user must review the exact request independently before execution.
        """
        return safe_submit(action, 'mail:send')

    @mcp.tool(annotations=write, meta=metadata('mail:modify'))
    @audit_tool(correlate=True)
    def execute_mail_change(request_id: str) -> dict:
        """Execute a separately approved modification once. Never execute without owner approval."""
        return safe_execute(request_id, 'mail:modify', 'set_flag')

    @mcp.tool(annotations=write, meta=metadata('mail:send'))
    @audit_tool(correlate=True)
    def execute_mail_send(request_id: str) -> dict:
        """Send once after approval. SMTP may accept only some recipients.

        Check accepted_recipients and refused_recipients. Never retry accepted
        recipients, and never retry automatically after an uncertain result.
        A saved Sent copy does not prove delivery to any recipient.
        """
        return safe_execute(request_id, 'mail:send', 'send')
