"""Minimal operational audit; deliberately excludes mailbox identifiers and content."""
import functools
import json
import logging
import time
import uuid
from datetime import datetime, timezone

logger = logging.getLogger('mail.audit')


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
            logger.info(json.dumps(event, separators=(',', ':')))
    return wrapped
