import inspect
import json
import unittest
from unittest.mock import patch
from audit import audit_tool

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

if __name__ == '__main__': unittest.main()
