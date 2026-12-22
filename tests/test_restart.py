import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Only mock hidden terminal input. Each command runs in a fresh interpreter.
DRIVER = """
from unittest.mock import patch
import sys
import console_vault
answers = sys.stdin.read().splitlines()
with patch('getpass.getpass', side_effect=answers):
    raise SystemExit(console_vault.main())
"""


class RestartTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "demo.sqlite3"

    def launch(self, command, *answers):
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-c", DRIVER, command, "--db", str(self.db)],
            cwd=ROOT, input="\n".join(answers), encoding="utf-8",
            capture_output=True, timeout=30,
        )

    def test_demo_across_processes(self):
        master = "Test master 239!"
        fields = ("Учебный портал", "student239", "Demo!239Pass")
        saved = self.launch("demo", master, master)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        raw = self.db.read_bytes()
        for value in (*fields, master):
            self.assertNotIn(value.encode(), raw)
        denied = self.launch("open", "Wrong master 239!")
        self.assertEqual(denied.returncode, 1)
        self.assertIn("неверный мастер-пароль", denied.stderr)
        for value in fields:
            self.assertNotIn(value, denied.stdout + denied.stderr)
        self.assertEqual(self.launch("demo").returncode, 1)
        self.assertEqual(raw, self.db.read_bytes())
        opened = self.launch("open", master)
        self.assertEqual(opened.returncode, 0, opened.stderr)
        for value in fields:
            self.assertIn(value, opened.stdout)

    def test_mismatch_and_short_password(self):
        for pair in [("First master!", "Other master!"), ("short", "short")]:
            result = self.launch("demo", *pair)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(self.db.exists())

    def test_invalid_database(self):
        self.db.write_bytes(b"invalid database")
        result = self.launch("open", "Test master 239!")
        self.assertEqual(result.returncode, 1)
        self.assertIn("SQLite", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
