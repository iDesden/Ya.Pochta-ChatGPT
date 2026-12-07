import inspect
import json
import unittest
from unittest.mock import patch
from audit import audit_authentication, audit_tool

class AuditTests(unittest.TestCase):
    def test_records_success_without_arguments_or_results(self):
        @audit_tool
        def example(mailbox: str) -> str:
            return 'SECRET_RESULT'
        self.assertIn('mailbox',inspect.signature(example).parameters)
        with self.assertLogs('mail.audit',level='INFO') as captured:
            self.assertEqual(example('PRIVATE_MAILBOX'),'SECRET_RESULT')
        event=json.loads(captured.records[0].getMessage())
        self.assertEqual(event['outcome'],'ok')
        self.assertEqual(event['tool'],'example')
        self.assertNotIn('PRIVATE_MAILBOX',str(event))
        self.assertNotIn('SECRET_RESULT',str(event))

    def test_records_error_without_exception_text(self):
        @audit_tool
        def example(): raise ValueError('PRIVATE_ERROR')
        with self.assertLogs('mail.audit',level='INFO') as captured:
            with self.assertRaises(ValueError): example()
        event=json.loads(captured.records[0].getMessage())
        self.assertEqual(event['outcome'],'error')
        self.assertNotIn('PRIVATE_ERROR',str(event))

    def test_logging_failure_does_not_hide_successful_or_failed_action(self):
        @audit_tool
        def action(fail=False):
            if fail:
                raise ValueError('original failure')
            return 'accepted'
        with patch('audit.logger.info', side_effect=OSError('private logger detail')), \
             patch('audit.sys.stderr.write') as fallback:
            self.assertEqual(action(), 'accepted')
            with self.assertRaisesRegex(ValueError, 'original failure'):
                action(fail=True)
            self.assertEqual(fallback.call_count, 2)
            self.assertNotIn('private logger detail', str(fallback.call_args_list))

    def test_failed_fallback_does_not_hide_action_result(self):
        @audit_tool
        def action():
            return 'accepted'
        with patch('audit.logger.info', side_effect=OSError), patch('audit.sys.stderr.write', side_effect=OSError):
            self.assertEqual(action(), 'accepted')

    def test_write_request_reference_links_calls_without_recording_identifier_or_content(self):
        request_id = 'a' * 64
        @audit_tool(correlate=True)
        def prepare(action):
            return {'request_id': request_id, 'body': action['body']}
        @audit_tool(correlate=True)
        def execute(request_id):
            raise ValueError('PRIVATE_ERROR')
        with self.assertLogs('mail.audit', level='INFO') as captured:
            prepare({'body':'PRIVATE_BODY'})
            with self.assertRaises(ValueError):
                execute(request_id=request_id)
        events = [json.loads(record.getMessage()) for record in captured.records]
        self.assertEqual(events[0]['request_ref'], events[1]['request_ref'])
        self.assertEqual(events[1]['outcome'], 'error')
        self.assertNotIn(request_id, str(events))
        self.assertNotIn('PRIVATE_BODY', str(events))
        self.assertNotIn('PRIVATE_ERROR', str(events))

    def test_invalid_request_identifier_is_not_logged_or_correlated(self):
        @audit_tool(correlate=True)
        def execute(request_id):
            return 'ok'
        with self.assertLogs('mail.audit', level='INFO') as captured:
            execute('PRIVATE_IDENTIFIER')
        event = json.loads(captured.records[0].getMessage())
        self.assertNotIn('request_ref', event)
        self.assertNotIn('PRIVATE_IDENTIFIER', str(event))

class AuthenticationAuditTests(unittest.IsolatedAsyncioTestCase):
    async def test_unexpected_error_is_recorded_without_exception_or_token(self):
        @audit_authentication
        async def verify(token):
            raise RuntimeError('PRIVATE_VERIFIER_DETAILS')
        with self.assertLogs('mail.audit', level='INFO') as captured:
            with self.assertRaises(RuntimeError):
                await verify('PRIVATE_TEST_TOKEN')
        event = json.loads(captured.records[0].getMessage())
        self.assertEqual(event['outcome'], 'error')
        self.assertNotIn('PRIVATE_TEST_TOKEN', str(event))
        self.assertNotIn('PRIVATE_VERIFIER_DETAILS', str(event))

    async def test_log_failure_does_not_change_rejection(self):
        @audit_authentication
        async def verify(token):
            return None
        with patch('audit.logger.info', side_effect=OSError), patch('audit.sys.stderr.write'):
            self.assertIsNone(await verify('PRIVATE_TEST_TOKEN'))

if __name__ == '__main__': unittest.main()
