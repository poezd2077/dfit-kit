import os
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import namedtuple
import unittest
from check_files import check

Disk = namedtuple("Disk", "total used free")

class CheckTest(unittest.TestCase):
    def test_copies_age_empty_other_database_and_disk_thresholds(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "backups").mkdir()
            self.assertIn("нет непустой", check(root, now=100000, usage=Disk(100, 80, 20))[0])
            copy = root / "backups/tip-20261201-120000.sql.gz.age"
            copy.write_bytes(b"test")
            os.utime(copy, (100000, 100000))
            self.assertEqual(check(root, now=100000 + 26 * 3600 - 1, usage=Disk(100, 89, 11)), [])
            self.assertIn("старше 26", check(root, now=100000 + 26 * 3600, usage=Disk(100, 89, 11))[0])
            self.assertIn("10%", check(root, now=100000, usage=Disk(100, 90, 10))[0])
            copy.write_bytes(b"")
            self.assertIn("нет непустой", check(root, now=100000, usage=Disk(100, 80, 20))[0])
            other = root / "backups/tip_demo-20261201.sql.gz"
            other.write_bytes(b"test")
            self.assertIn("нет непустой", check(root, now=100000, usage=Disk(100, 80, 20))[0])
            self.assertTrue(check(root, database="../", usage=Disk(100, 80, 20)))

if __name__ == "__main__":
    unittest.main()
