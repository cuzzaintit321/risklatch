import io
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from snapshot import DB_NAME, backup, restore


class RecoveryTest(unittest.TestCase):
    def test_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "uploads").mkdir()
            (root / "uploads/demo.pdf").write_bytes(b"demo")
            with sqlite3.connect(root / DB_NAME) as db:
                db.executescript("CREATE TABLE docs(stored); INSERT INTO docs VALUES('demo.pdf');")
            db.close()
            archive = io.BytesIO()
            backup(root / DB_NAME, archive)
            target = root / "recovered"
            restore(archive, target)
            self.assertTrue((target / DB_NAME).is_file())
            self.assertEqual((target / "uploads/demo.pdf").read_bytes(), b"demo")
            with self.assertRaises(FileExistsError):
                restore(archive, target)
            with self.assertRaises(zipfile.BadZipFile):
                restore(io.BytesIO(b"broken"), root / "bad")
            self.assertFalse((root / "bad").exists())
