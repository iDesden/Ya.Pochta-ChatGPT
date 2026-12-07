"""Root-only tests, designed for an isolated container with synthetic keys."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from setup_approval import initialize
from approve_mail_action import approval_arguments


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated root test container')
class SetupApprovalTests(unittest.TestCase):
    def test_creates_separated_keys_and_refuses_overwrite(self):
        uid = gid = 10001
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            parent.chmod(0o755)
            root = initialize(parent / 'approval', uid, gid)
            private = root / 'owner-private.pem'
            public = root / 'owner-public.pem'
            raw_private = private.read_bytes()
            key = serialization.load_pem_private_key(raw_private, password=None)
            self.assertEqual(public.read_bytes(), key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(public.stat().st_mode), 0o640)
            replay = root / 'replay' / 'used.sqlite'
            self.assertEqual(stat.S_IMODE(replay.stat().st_mode), 0o600)
            self.assertEqual(replay.stat().st_uid, uid)
            with self.assertRaises(FileExistsError): initialize(root, uid, gid)
            self.assertEqual(private.read_bytes(), raw_private)
            child = os.fork()
            if child == 0:
                try:
                    del key, raw_private
                    os.setgroups([]); os.setgid(gid); os.setuid(uid)
                    try:
                        private.read_bytes()
                    except PermissionError: pass
                    else: raise AssertionError('MCP can read private key')
                    public.read_bytes()
                    (root / 'pending' / 'test').write_text('test')
                    (root / 'replay' / 'test').write_text('test')
                    try: (root / 'approved' / 'test').write_text('test')
                    except PermissionError: pass
                    else: raise AssertionError('MCP can write approval files')
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_rejects_untrusted_parent_and_root_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            with self.assertRaises(ValueError): initialize(parent / 'bad', 0, 10001)
            parent.chmod(0o777)
            with self.assertRaises(ValueError): initialize(parent / 'bad', 10001, 10001)
            self.assertFalse((parent / 'bad').exists())

    def test_owner_command_derives_identity_and_rejects_unsafe_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp); parent.chmod(0o755)
            root = initialize(parent / 'approval', 10001, 10001)
            env = parent / 'server.env'
            env.write_text('OAUTH_ALLOWED_SUBJECT=test-owner\n')
            env.chmod(0o600)
            args = approval_arguments(root, env, 'a' * 64)
            self.assertEqual(args[args.index('--owner') + 1], 'test-owner')
            self.assertEqual(args[args.index('--service-uid') + 1], '10001')
            with self.assertRaises(ValueError): approval_arguments(root, env, '../bad')
            env.write_text('OAUTH_ALLOWED_SUBJECT=one\nOAUTH_ALLOWED_SUBJECT=two\n')
            with self.assertRaises(ValueError): approval_arguments(root, env, 'a' * 64)
            env.write_text('OAUTH_ALLOWED_SUBJECT=test-owner\n')
            env.chmod(0o644)
            with self.assertRaises(ValueError): approval_arguments(root, env, 'a' * 64)


if __name__ == '__main__': unittest.main()
