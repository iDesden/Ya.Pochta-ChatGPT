import os
import tempfile
import unittest
from pathlib import Path
from setup_identity_secrets import create


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated root test container')
class IdentitySecretTests(unittest.TestCase):
    def test_creates_private_consistent_files_without_overwriting(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'new-secrets'
            self.assertTrue(create(str(path))['created'])
            db = dict(x.split('=', 1) for x in (path / 'database.env').read_text().splitlines())
            identity = dict(x.split('=', 1) for x in (path / 'identity.env').read_text().splitlines())
            self.assertEqual(db['POSTGRES_PASSWORD'], identity['KC_DB_PASSWORD'])
            self.assertNotEqual(db['POSTGRES_PASSWORD'], identity['KC_BOOTSTRAP_ADMIN_PASSWORD'])
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            self.assertEqual((path / 'identity.env').stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                create(str(path))


if __name__ == '__main__':
    unittest.main()
