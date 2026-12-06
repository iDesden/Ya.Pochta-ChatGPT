import inspect
import json
import unittest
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

if __name__ == '__main__': unittest.main()
