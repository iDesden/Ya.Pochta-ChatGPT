"""Extract only allowlisted, non-content audit events from application logs.

This is not a tamper-proof audit trail. Missing, truncated, forged, or deleted
container logs cannot be recovered or authenticated by this filter.
"""
import json
import re
import sys
from datetime import datetime, timezone

TOOLS = frozenset({'list_accounts', 'list_folders', 'search_messages', 'read_message',
                   'get_message_metadata', 'get_attachment', 'get_forward_reference',
                   'request_mail_change', 'request_mail_send', 'get_mail_change_approval_status',
                   'get_mail_send_approval_status',
                   'execute_mail_change', 'execute_mail_send'})
HEX32 = re.compile(r'[0-9a-f]{32}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
MAX_LINE_BYTES = 16_384
MAX_INPUT_BYTES = 32 * 1024 * 1024


def filter_event(line):
    """Return a safe event or None; never copy unknown fields or free text."""
    if not isinstance(line, bytes) or len(line) > MAX_LINE_BYTES:
        return None
    try:
        event = json.loads(line)
    except (ValueError, UnicodeError):
        return None
    if type(event) is not dict or event.get('event') not in ('mcp_tool', 'mcp_authentication'):
        return None
    kind, identifier, outcome, timestamp = (event.get(k) for k in ('event', 'id', 'outcome', 'time'))
    if (not isinstance(identifier, str) or not HEX32.fullmatch(identifier) or
            not isinstance(timestamp, str) or not re.fullmatch(
                r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?\+00:00', timestamp)):
        return None
    try:
        instant = datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    if instant.utcoffset() != timezone.utc.utcoffset(instant):
        return None
    result = {'event': kind, 'id': identifier, 'outcome': outcome, 'time': timestamp}
    if kind == 'mcp_authentication':
        if outcome not in ('rejected', 'error'):
            return None
    else:
        name, duration = event.get('tool'), event.get('duration_ms')
        if (not isinstance(name, str) or name not in TOOLS or outcome not in ('ok', 'error') or type(duration) is not int or
                not 0 <= duration <= 86_400_000):
            return None
        result['tool'], result['duration_ms'] = name, duration
        if 'request_ref' in event:
            reference = event['request_ref']
            if not isinstance(reference, str) or not HEX64.fullmatch(reference):
                return None
            result['request_ref'] = reference
    return result


def export_events(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_INPUT_BYTES:
        raise ValueError('Invalid or oversized log input')
    events = []
    for line in raw.splitlines():
        event = filter_event(line)
        if event is not None:
            events.append(json.dumps(event, separators=(',', ':'), sort_keys=True).encode('ascii'))
    return b''.join(event + b'\n' for event in events)


if __name__ == '__main__':
    try:
        sys.stdout.buffer.write(export_events(sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)))
    except ValueError:
        raise SystemExit('Audit input is invalid or too large.') from None
