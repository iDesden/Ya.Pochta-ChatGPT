"""Root-only filesystem tests with synthetic approval files."""
import os
import tempfile
import unittest
from pathlib import Path
from prune_approvals import prune
from setup_approval import initialize


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated root test container')
class PruneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        parent = Path(self.tmp.name)
        self.root = initialize(parent / 'approval', 10001, 10001)
        self.now = 2_000_000
        self.old = self.now - 9 * 86400

    def create(self, directory, request, *, old=True):
        path = self.root / directory / (request * 64 + '.json')
        path.write_text('{}')
        os.chown(path, 10001 if directory == 'pending' else 0, 10001)
        path.chmod(0o600 if directory == 'pending' else 0o640)
        os.utime(path, (self.old if old else self.now, self.old if old else self.now))
        return path

    def test_dry_run_then_remove_only_old_safe_pair(self):
        pending = self.create('pending','a')
        approved = self.create('approved','a')
        fresh_pending = self.create('pending','b')
        fresh_approval = self.create('approved','b',old=False)
        unrelated = self.root / 'pending' / 'not-a-request.txt'
        unrelated.write_text('leave')
        replay = self.root / 'replay' / 'used.sqlite'
        replay.write_text('leave')
        private_before = (self.root / 'owner-private.pem').read_bytes()
        result = prune(self.root, now=self.now)
        self.assertEqual(result, {'eligible_files':2,'removed_files':0})
        self.assertTrue(pending.exists()); self.assertTrue(approved.exists())
        result = prune(self.root, now=self.now, apply=True)
        self.assertEqual(result, {'eligible_files':2,'removed_files':2})
        self.assertFalse(pending.exists()); self.assertFalse(approved.exists())
        self.assertTrue(fresh_pending.exists()); self.assertTrue(fresh_approval.exists())
        self.assertTrue(unrelated.exists()); self.assertTrue(replay.exists())
        self.assertEqual((self.root / 'owner-private.pem').read_bytes(), private_before)

    def test_symlink_blocks_pair_and_short_retention_rejected(self):
        pending = self.create('pending','c')
        link = self.root / 'approved' / ('c' * 64 + '.json')
        link.symlink_to(self.root / 'owner-private.pem')
        self.assertEqual(prune(self.root, now=self.now, apply=True)['removed_files'],0)
        self.assertTrue(pending.exists()); self.assertTrue(link.is_symlink())
        with self.assertRaises(ValueError): prune(self.root, age_seconds=60, now=self.now)
