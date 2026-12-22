import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class MigrateTests(unittest.TestCase):
    @unittest.skipUnless(
        os.getenv("APPIMAGE_TEST_RUNTIME") and os.getenv("OZMA_KERNEL"), "requires trusted QEMU fixtures"
    )
    def test_offline_catalog_roundtrip(self):
        import appimage_portal
        import test_appimage_catalog as fixtures

        fixture = fixtures.Catalog("test_selection")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root, key = fixture.root, fixture.key
        appimage_portal.import_document(root, key, 1, "sample.db", Path(self.db()))

        def run(version, direction):
            fixtures.api["launch"](
                root,
                key,
                1,
                os.environ["OZMA_KERNEL"],
                os.environ["OZMA_BUSYBOX"],
                sqlite_migration=(version, "sample.db", "sample", "old_name", "title", 0, direction),
            )

        run(1, "up")
        with self.assertRaisesRegex(ValueError, "stale migration"):
            run(1, "down")
        with self.assertRaisesRegex(RuntimeError, "exit=1"):
            run(2, "up")
        run(2, "down")
        with fixtures.api["catalog"](root) as db:
            self.assertEqual(fixtures.api["document_state"](db, key)["version"], 3)

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bin = Path(cls.tmp.name) / "sqlite-migrate"
        subprocess.run(
            ["python3", str(ROOT / "scripts/build-sqlite-migrate.py"), "--output", str(cls.bin)], check=True
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def db(self, version=0, column="old_name"):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            self.addCleanup(Path(f.name).unlink, missing_ok=True)
        c = sqlite3.connect(f.name)
        c.execute(f'create table sample("{column}" text)')
        c.execute(f"pragma user_version={version}")
        c.commit()
        c.close()
        return f.name

    def runmig(self, path, direction):
        return subprocess.run(
            [str(self.bin), path, "sample", "old_name", "new_name", "0", direction],
            capture_output=True,
            check=False,
        )

    def test_transaction_rollback(self):
        p = self.db()
        env = os.environ.copy()
        env["OZMA_SQLITE_MIGRATE_TEST_FAIL_AFTER_RENAME"] = "1"
        r = subprocess.run(
            [str(self.bin), p, "sample", "old_name", "new_name", "0", "up"],
            env=env,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(r.returncode, 0)
        c = sqlite3.connect(p)
        self.assertEqual(c.execute("pragma user_version").fetchone()[0], 0)
        self.assertIn("old_name", [x[1] for x in c.execute("pragma table_info(sample)")])
        c.close()

    def test_reversible(self):
        p = self.db()
        self.assertEqual(self.runmig(p, "up").returncode, 0)
        self.assertEqual(self.runmig(p, "down").returncode, 0)
        c = sqlite3.connect(p)
        self.assertEqual(c.execute("pragma user_version").fetchone()[0], 0)
        self.assertIn("old_name", [r[1] for r in c.execute("pragma table_info(sample)")])
        c.close()

    def test_denials(self):
        for args in [("", "up"), ("sample;drop", "up")]:
            self.assertNotEqual(
                subprocess.run(
                    [str(self.bin), self.db(), args[0], "old_name", "title", "0", args[1]], check=False
                ).returncode,
                0,
            )
        p = self.db(1)
        self.assertNotEqual(self.runmig(p, "up").returncode, 0)
        p = self.db(column="unexpected")
        self.assertNotEqual(self.runmig(p, "up").returncode, 0)


if __name__ == "__main__":
    unittest.main()
