"""Minimal operational audit; deliberately excludes mailbox identifiers and content."""
import functools
import json
import logging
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


def audit_tool(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        operation_id = uuid.uuid4().hex
        started = time.monotonic()
        outcome = 'ok'
        try:
            return fn(*args, **kwargs)
        except Exception:
            outcome = 'error'
            raise
        finally:
            event = {'event': 'mcp_tool', 'id': operation_id, 'tool': fn.__name__, 'outcome': outcome,
                     'time': datetime.now(timezone.utc).isoformat(),
                     'duration_ms': int((time.monotonic() - started) * 1000)}
            _emit(event)
    return wrapped
