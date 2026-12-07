import json
import unittest
from audit_export import export_events, filter_event, MAX_INPUT_BYTES


class AuditExportTests(unittest.TestCase):
    def setUp(self):
        self.event = {'event':'mcp_tool', 'id':'a'*32, 'outcome':'ok',
                      'time':'2026-01-02T03:04:05+00:00', 'tool':'execute_mail_send',
                      'duration_ms':42, 'request_ref':'b'*64}

    def test_only_known_fields_are_exported(self):
        event = self.event | {'body':'PRIVATE_BODY', 'recipient':'private@example.test', 'token':'PRIVATE_TOKEN'}
        result = export_events(json.dumps(event).encode() + b'\nnot json PRIVATE_OTHER\n')
        output = json.loads(result)
        self.assertEqual(output, self.event)
        for value in (b'PRIVATE_BODY', b'private@example.test', b'PRIVATE_TOKEN', b'PRIVATE_OTHER'):
            self.assertNotIn(value, result)

    def test_invalid_or_unrecognized_events_are_dropped(self):
        for update in ({'id':'PRIVATE_ID'}, {'time':'2026-01-02T03:04:05'},
                       {'time':'invalid'}, {'tool':'PRIVATE_TOOL'}, {'tool':[]},
                       {'outcome':'PRIVATE_OUTCOME'}, {'duration_ms':True},
                       {'duration_ms':-1}, {'request_ref':'PRIVATE_ID'}):
            with self.subTest(update=update):
                self.assertIsNone(filter_event(json.dumps(self.event | update).encode()))
        self.assertIsNone(filter_event(b'\xff'))
        self.assertIsNone(filter_event(b'x' * 16385))

    def test_authentication_event_excludes_extra_fields(self):
        event = {'event':'mcp_authentication', 'id':'c'*32, 'outcome':'rejected',
                 'time':'2026-01-02T03:04:05+00:00', 'token':'PRIVATE_TOKEN'}
        result = json.loads(export_events(json.dumps(event).encode()))
        self.assertEqual(result, {key:value for key,value in event.items() if key != 'token'})
        self.assertIsNone(filter_event(json.dumps(event | {'outcome':'accepted'}).encode()))

    def test_oversized_input_is_rejected(self):
        with self.assertRaises(ValueError):
            export_events(b'x' * (MAX_INPUT_BYTES + 1))


if __name__ == '__main__': unittest.main()
