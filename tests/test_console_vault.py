import io
from contextlib import closing
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import console_vault
from console_vault import (
    AAD,
    DB_VERSION,
    KDF_ALGORITHM,
    KDF_ITERATIONS,
    KDF_MEMORY_KIB,
    KDF_PARALLELISM,
    ConsoleVault,
    Record,
    WrongMaster,
    main,
)


MASTER = "Учебный мастер-пароль 239!"
RECORD = Record("Учебный портал", "student239", "Demo!239Pass")


class ConsoleVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "vault.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_round_trip_after_reopen(self):
        first = ConsoleVault(self.path)
        first.save(MASTER, RECORD)
        second = ConsoleVault(self.path)
        self.assertEqual(second.open(MASTER), RECORD)

    def test_wrong_master_never_returns_record(self):
        ConsoleVault(self.path).save(MASTER, RECORD)
        with self.assertRaises(WrongMaster):
            ConsoleVault(self.path).open("Другой мастер-пароль 239!")

    def test_sqlite_does_not_contain_plaintext_fields(self):
        ConsoleVault(self.path).save(MASTER, RECORD)
        raw = self.path.read_bytes()
        for value in (RECORD.service, RECORD.login, RECORD.password, MASTER):
            self.assertNotIn(value.encode("utf-8"), raw)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            row = connection.execute("SELECT * FROM vault").fetchone()
            self.assertEqual(row[1], DB_VERSION)
            self.assertEqual(row[2], KDF_ALGORITHM)
            self.assertEqual(row[3], KDF_MEMORY_KIB)
            self.assertEqual(row[4], KDF_ITERATIONS)
            self.assertEqual(row[5], KDF_PARALLELISM)
            self.assertNotEqual(row[-1], json.dumps(RECORD.as_dict()).encode())

    def test_cli_save_then_open_and_wrong_master(self):
        secrets = iter([MASTER, MASTER, RECORD.password])
        with patch("console_vault.getpass.getpass", side_effect=lambda _prompt: next(secrets)), \
             patch("builtins.input", side_effect=[RECORD.service, RECORD.login]), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["save", "--db", str(self.path)]), 0)
        self.assertIn("зашифрованном", output.getvalue())

        with patch("console_vault.getpass.getpass", return_value=MASTER), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["open", "--db", str(self.path)]), 0)
        self.assertIn(RECORD.service, output.getvalue())
        self.assertIn(RECORD.login, output.getvalue())
        self.assertIn(RECORD.password, output.getvalue())

        with patch("console_vault.getpass.getpass", return_value="Неверный мастер 239!"), \
             redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(main(["open", "--db", str(self.path)]), 1)
        self.assertNotIn(RECORD.password, output.getvalue() + error.getvalue())
        self.assertIn("неверный мастер-пароль", error.getvalue())

    def test_aad_is_bound_and_tampering_fails(self):
        ConsoleVault(self.path).save(MASTER, RECORD)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            nonce, ciphertext = connection.execute("SELECT nonce, ciphertext FROM vault").fetchone()
            changed = bytearray(ciphertext)
            changed[-1] ^= 1
            connection.execute("UPDATE vault SET ciphertext=?", (bytes(changed),))
        with self.assertRaises(WrongMaster):
            ConsoleVault(self.path).open(MASTER)
        self.assertEqual(AAD, b"pasvord239-console-vault:v1:single-record")


if __name__ == "__main__":
    unittest.main()
