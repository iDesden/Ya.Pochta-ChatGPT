"""Minimal operational audit; deliberately excludes mailbox identifiers and content."""
import functools
import hashlib
import json
import logging
import re
import sys
import time
import uuid
from datetime import datetime, timezone

logger = logging.getLogger('mail.audit')


def _emit(event):
    try:
        logger.info(json.dumps(event, separators=(',', ':')))
    except Exception:
        # A mail action may already have succeeded; never hide its result.
        try:
            sys.stderr.write('mail audit logging failed; an event may be missing\n')
        except Exception:
            pass


def audit_authentication(fn):
    """Record rejected verifier calls without recording tokens or identities."""
    @functools.wraps(fn)
    async def wrapped(*args, **kwargs):
        outcome = 'error'
        try:
            result = await fn(*args, **kwargs)
            outcome = 'rejected' if result is None else 'accepted'
            return result
        finally:
            if outcome != 'accepted':
                _emit({'event': 'mcp_authentication', 'id': uuid.uuid4().hex,
                       'outcome': outcome, 'time': datetime.now(timezone.utc).isoformat()})
    return wrapped


def _request_reference(value):
    # Request identifiers are 256-bit random values, not message content.
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        return None
    return hashlib.sha256(bytes.fromhex(value)).hexdigest()


def audit_tool(fn=None, *, correlate=False):
    if fn is None:
        return lambda decorated: audit_tool(decorated, correlate=correlate)
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        operation_id = uuid.uuid4().hex
        started = time.monotonic()
        outcome = 'ok'
        reference = _request_reference(kwargs.get('request_id', args[0] if args else None)) if correlate else None
        try:
            result = fn(*args, **kwargs)
            if correlate and reference is None and isinstance(result, dict):
                reference = _request_reference(result.get('request_id'))
            return result
        except Exception:
            outcome = 'error'
            raise
        finally:
            event = {'event': 'mcp_tool', 'id': operation_id, 'tool': fn.__name__, 'outcome': outcome,
                     'time': datetime.now(timezone.utc).isoformat(),
                     'duration_ms': int((time.monotonic() - started) * 1000)}
            if reference is not None:
                event['request_ref'] = reference
            _emit(event)
    return wrapped
