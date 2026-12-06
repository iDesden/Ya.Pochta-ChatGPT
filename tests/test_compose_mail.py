import base64
import unittest
from email import policy
from email.parser import BytesParser
from compose_mail import compose_message, compose_reply, compose_forward, reply_subject, forward_subject

class ComposeTests(unittest.TestCase):
    def test_message_keeps_bcc_out_of_headers_and_in_envelope(self):
        message,envelope=compose_message('sender@example.test',['to@example.test'],'Тема','Текст',cc=['cc@example.test'],bcc=['hidden@example.test'],attachments=[{'filename':'пример.txt','base64':base64.b64encode('данные'.encode()).decode()}])
        raw=message.as_bytes()
        parsed=BytesParser(policy=policy.default).parsebytes(raw)
        self.assertEqual(str(parsed['Subject']),'Тема')
        self.assertIsNone(parsed['Bcc'])
        self.assertNotIn(b'hidden@example.test',raw)
        self.assertIn('hidden@example.test',envelope['to'])
        part=list(parsed.iter_attachments())[0]
        self.assertEqual(part.get_filename(),'пример.txt')
        self.assertEqual(part.get_payload(decode=True),'данные'.encode())

    def test_rejects_header_injection_and_invalid_addresses(self):
        for subject in ('hello\r\nBcc: other@example.test','bad\nsubject'):
            with self.assertRaises(ValueError): compose_message('sender@example.test',['to@example.test'],subject,'body')
        for address in ('bad@example.test\nBcc:x@example.test','not-an-address','a@b,evil@example.test'):
            with self.assertRaises(ValueError): compose_message('sender@example.test',[address],'subject','body')

    def test_rejects_duplicate_recipients_across_to_cc_and_bcc(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate recipients'):
            compose_message('sender@example.test', ['to@example.test'], 'subject', 'body',
                            bcc=['to@example.test'])

    def test_rejects_wrong_optional_collection_types_even_when_empty(self):
        for field in ('cc', 'bcc', 'attachments'):
            for value in (False, 0, '', {}, ()):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    compose_message('sender@example.test', ['to@example.test'], 'subject', 'body',
                                    **{field:value})
        for value in (False, 0, '', {}, ()):
            with self.subTest(references=value), self.assertRaises(ValueError):
                compose_reply('sender@example.test', ['to@example.test'], 'subject',
                              '<source@example.test>', 'body', references=value)
        compose_message('sender@example.test', ['to@example.test'], 'subject', 'body',
                        cc=None, bcc=None, attachments=None)
        compose_reply('sender@example.test', ['to@example.test'], 'subject',
                      '<source@example.test>', 'body', references=None)

    def test_rejects_attachment_path_and_invalid_base64(self):
        for item in ({'filename':'../private','base64':'YQ=='},{'filename':'x.txt','base64':'%%%'}):
            with self.assertRaises(ValueError): compose_message('a@example.test',['b@example.test'],'x','y',attachments=[item])

    def test_threaded_reply_and_subject_prefixes(self):
        message,_=compose_reply('a@example.test',['b@example.test'],'Тема','<original@example.test>','Ответ',references=['<prior@example.test>'])
        self.assertEqual(str(message['In-Reply-To']),'<original@example.test>')
        self.assertEqual(str(message['References']),'<prior@example.test> <original@example.test>')
        self.assertEqual(str(message['Subject']),'Re: Тема')
        self.assertEqual(reply_subject('Re: Old'),'Re: Old')
        self.assertEqual(forward_subject('Fw: Old'),'Fw: Old')
        with self.assertRaises(ValueError): compose_reply('a@example.test',['b@example.test'],'x','<x@example.test>\r\nBcc: bad@example.test','y')

    def test_forward_attaches_original_and_checks_size(self):
        raw = b'Subject: Original\r\nFrom: a@example.test\r\n\r\nOriginal text\r\n'
        message, envelope = compose_forward('a@example.test', ['b@example.test'], 'Original', raw, 'FYI')
        parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes())
        part = list(parsed.iter_attachments())[0]
        self.assertEqual(part.get_content_type(), 'message/rfc822')
        self.assertEqual(str(part.get_payload(0)['Subject']), 'Original')
        self.assertEqual(envelope['to'], ['b@example.test'])
        with self.assertRaises(ValueError):
            compose_forward('a@example.test', ['b@example.test'], 'x', b'', 'body')

if __name__ == '__main__': unittest.main()
