import contextlib
import io
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import repo_leakcheck as rl  # noqa: E402

SECRET = "hunter2pass"
EMAIL = "someone@mail.co"


def make_db(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE users (email TEXT, password TEXT)")
    db.execute("INSERT INTO users VALUES (?, ?)", (EMAIL, SECRET))
    db.execute("INSERT INTO users VALUES ('a@example.com', ?)", ("$2b$12$" + "x" * 53,))
    db.commit()
    db.close()


def kinds(result):
    return {(f.kind, f.count) for f in result.findings}


class ScanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        *args], check=True, capture_output=True)

    def test_sqlite(self):
        make_db(self.root / "app.db")
        self.assertEqual(kinds(rl.scan(self.root)),
                         {("email address", 1), ("plaintext password", 1), ("password hash", 1)})

    def test_database_inside_nested_zip(self):
        make_db(self.root / "app.db")
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.write(self.root / "app.db", "app.db")
        with zipfile.ZipFile(self.root / "backup.zip", "w") as z:
            z.writestr("inner.zip", inner.getvalue())
        (self.root / "app.db").unlink()
        result = rl.scan(self.root)
        self.assertIn(("plaintext password", 1), kinds(result))
        self.assertEqual(result.findings[0].path, "backup.zip!inner.zip!app.db")

    def test_deleted_database_is_found_in_history_only(self):
        self.git("init", "-q")
        make_db(self.root / "app.db")
        self.git("add", "app.db")
        self.git("commit", "-qm", "add")
        self.git("rm", "-q", "app.db")
        self.git("commit", "-qm", "remove")
        self.assertEqual(rl.scan(self.root).findings, [])
        found = rl.scan(self.root, history=True).findings
        self.assertTrue(found)
        self.assertIn("history", found[0].path)

    def test_csv_columns_and_card(self):
        (self.root / "c.csv").write_text("phone,card\n555 0100,4242 4242 4242 4242\n", encoding="utf-8")
        self.assertEqual(kinds(rl.scan(self.root)), {("phone", 1), ("payment card number", 1)})

    def test_sql_dump(self):
        (self.root / "d.sql").write_text(f"INSERT INTO u VALUES ('{EMAIL}');\n", encoding="utf-8")
        self.assertEqual(kinds(rl.scan(self.root)), {("email address", 1)})

    def test_report_never_contains_values(self):
        make_db(self.root / "app.db")
        for extra in ([], ["--json"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = rl.main([str(self.root), *extra])
            self.assertEqual(code, 1)
            self.assertNotIn(SECRET, out.getvalue())
            self.assertNotIn(EMAIL, out.getvalue())

    def test_broken_file_is_reported_not_fatal(self):
        (self.root / "bad.zip").write_bytes(b"not a zip")
        result = rl.scan(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.skipped[0][0], "bad.zip")


if __name__ == "__main__":
    unittest.main()
