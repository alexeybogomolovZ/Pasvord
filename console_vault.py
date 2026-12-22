"""Small standalone password vault for console-based testing.

The module deliberately has no Telegram imports or runtime dependencies beyond
Argon2id, AES-GCM, and Python's standard library.  It stores one encrypted
record in SQLite.  Run it with ``save`` on the first launch and ``open`` after
restarting the program, or omit the command to auto-select based on the DB.
"""

from __future__ import annotations

import argparse
import warnings
from contextlib import closing
import getpass
import json
import os
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from services.vault_crypto import (
    CryptoError,
    KDF_ALGORITHM,
    KDF_ITERATIONS,
    KDF_MEMORY_KIB,
    KDF_PARALLELISM,
    NONCE_SIZE,
    SALT_SIZE,
    derive_key,
    seal,
    unseal,
    validate_master,
)


# Argon2id settings are stored in the source as an explicit versioned policy.
# 64 MiB, three iterations, and four lanes are suitable for this small local
# prototype and can be changed only as part of a migration in a later version.
AAD: Final = b"pasvord239-console-vault:v1:single-record"
DB_VERSION: Final = 1
MAX_FIELD_LENGTH: Final = 512


class VaultError(Exception):
    """Base class for expected vault failures."""


class VaultExists(VaultError):
    """Raised when trying to save over an existing vault."""


class VaultNotInitialized(VaultError):
    """Raised when opening a vault that has not been created."""


class WrongMaster(VaultError):
    """Raised when the supplied master password cannot decrypt the record."""


class CorruptVault(VaultError):
    """Raised when the vault metadata or encrypted payload is invalid."""


@dataclass(frozen=True)
class Record:
    service: str
    login: str
    password: str

    def as_dict(self) -> dict[str, str]:
        return {
            "service": self.service,
            "login": self.login,
            "password": self.password,
        }


def _validate_field(name: str, value: str, *, required: bool = True) -> None:
    if not isinstance(value, str):
        raise VaultError(f"Поле «{name}» должно быть текстом.")
    if required and not value.strip():
        raise VaultError(f"Поле «{name}» не должно быть пустым.")
    if len(value) > MAX_FIELD_LENGTH:
        raise VaultError(f"Поле «{name}» слишком длинное.")
    if any(ord(char) < 32 and char not in "\t" for char in value):
        raise VaultError(f"Поле «{name}» содержит управляющий символ.")


def _encrypt(key: bytes, plaintext: bytes, nonce: bytes) -> bytes:
    try:
        return seal(key, plaintext, AAD, nonce=nonce)[NONCE_SIZE:]
    except CryptoError as error:
        raise CorruptVault(str(error)) from None


def _decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    try:
        return unseal(key, nonce + ciphertext, AAD)
    except CryptoError:
        raise WrongMaster("Неверный мастер-пароль.") from None


class ConsoleVault:
    """SQLite-backed vault containing exactly one encrypted record."""

    def __init__(self, path: str | os.PathLike[str] | None = None):
        self.path = Path(path) if path is not None else default_db_path()
        self.path = self.path.expanduser()
        # Only a directory created by this class is permissioned here.  A
        # caller-supplied path may live in a shared directory such as /tmp,
        # which must never be chmod'ed as a side effect of constructing a vault.
        if not self.path.parent.exists():
            self.path.parent.mkdir(parents=True, mode=0o700)


    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA secure_delete=ON")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def exists(self) -> bool:
        if not self.path.exists():
            return False
        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='vault'"
            ).fetchone()
            if row is None:
                return False
            return connection.execute("SELECT 1 FROM vault WHERE singleton=1").fetchone() is not None

    def save(self, master: str, record: Record) -> None:
        """Create the vault and encrypt the supplied record."""
        try:
            validate_master(master)
        except ValueError as error:
            raise VaultError(str(error)) from None
        _validate_field("сервис", record.service)
        _validate_field("логин", record.login, required=False)
        _validate_field("пароль", record.password)

        salt = os.urandom(SALT_SIZE)
        nonce = os.urandom(NONCE_SIZE)
        key = derive_key(master, salt)
        payload = json.dumps(
            record.as_dict(), ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        ciphertext = _encrypt(key, payload, nonce)

        with closing(self._connect()) as connection, connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    db_version INTEGER NOT NULL,
                    kdf_algorithm TEXT NOT NULL,
                    kdf_memory_kib INTEGER NOT NULL,
                    kdf_iterations INTEGER NOT NULL,
                    kdf_parallelism INTEGER NOT NULL,
                    salt BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL
                );
                """
            )
            if connection.execute("SELECT 1 FROM vault WHERE singleton=1").fetchone():
                raise VaultExists("Хранилище уже создано. Используйте команду open.")
            connection.execute(
                """
                INSERT INTO vault(
                    singleton, db_version, kdf_algorithm, kdf_memory_kib,
                    kdf_iterations, kdf_parallelism, salt, nonce, ciphertext
                ) VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    DB_VERSION,
                    KDF_ALGORITHM,
                    KDF_MEMORY_KIB,
                    KDF_ITERATIONS,
                    KDF_PARALLELISM,
                    salt,
                    nonce,
                    ciphertext,
                ),
            )
        self.path.chmod(0o600)

    def open(self, master: str) -> Record:
        """Decrypt and return the record, or raise without exposing secrets."""
        try:
            validate_master(master)
        except ValueError as error:
            raise VaultError(str(error)) from None
        if not self.path.exists():
            raise VaultNotInitialized("Хранилище ещё не создано. Сначала используйте save.")

        with closing(self._connect()) as connection, connection:
            row = connection.execute("SELECT * FROM vault WHERE singleton=1").fetchone()
        if row is None:
            raise VaultNotInitialized("Хранилище ещё не создано. Сначала используйте save.")
        if (
            row["db_version"] != DB_VERSION
            or row["kdf_algorithm"] != KDF_ALGORITHM
            or row["kdf_memory_kib"] != KDF_MEMORY_KIB
            or row["kdf_iterations"] != KDF_ITERATIONS
            or row["kdf_parallelism"] != KDF_PARALLELISM
        ):
            raise CorruptVault("Неизвестные параметры хранилища.")

        for name, size in (("salt", SALT_SIZE), ("nonce", NONCE_SIZE)):
            if not isinstance(row[name], bytes) or len(row[name]) != size:
                raise CorruptVault("Повреждены параметры записи.")
        if not isinstance(row["ciphertext"], bytes):
            raise CorruptVault("Повреждены данные записи.")
        key = derive_key(master, row["salt"])
        plaintext = _decrypt(key, bytes(row["nonce"]), bytes(row["ciphertext"]))
        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CorruptVault("Повреждённая запись хранилища.") from None
        if set(data) != {"service", "login", "password"}:
            raise CorruptVault("Повреждённая запись хранилища.")
        record = Record(data["service"], data["login"], data["password"])
        _validate_field("сервис", record.service)
        _validate_field("логин", record.login, required=False)
        _validate_field("пароль", record.password)
        return record


def default_db_path() -> Path:
    # Keep the new database in its own directory so its 0700 permissions do
    # not require changing permissions on the bot's existing data directory.
    return Path(__file__).resolve().parent / "data" / "console_vault" / "vault.sqlite3"


def _read_master(prompt: str) -> str:
    # getpass hides the master password and record password on a normal TTY.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise VaultError("Для скрытого ввода откройте обычный терминал.") from None


DEMO = Record("Учебный портал", "student239", "Demo!239Pass")


def _run_save(vault: ConsoleVault, demo: bool = False) -> int:
    if vault.exists():
        raise VaultExists("Запись уже существует. Используйте open.")
    print("Создание локального хранилища паролей")
    master = _read_master("Введите мастер-пароль: ")
    confirmation = _read_master("Повторите мастер-пароль: ")
    if master != confirmation:
        print("Ошибка: мастер-пароли не совпадают.", file=sys.stderr)
        return 1
    record = DEMO if demo else Record(
        input("Название сервиса: ").strip(),
        input("Логин: ").strip(),
        _read_master("Пароль записи: "),
    )
    vault.save(master, record)
    print("Запись сохранена в зашифрованном виде.")
    return 0


def _run_open(vault: ConsoleVault) -> int:
    master = _read_master("Введите мастер-пароль: ")
    try:
        record = vault.open(master)
    except WrongMaster:
        # Do not include any record field in this response.
        print("Ошибка: неверный мастер-пароль или повреждённая запись. Запись не показана.", file=sys.stderr)
        return 1
    print("Запись расшифрована:")
    print(f"Сервис: {record.service}")
    print(f"Логин: {record.login}")
    print(f"Пароль: {record.password}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Локальное учебное хранилище паролей")
    parser.add_argument(
        "command",
        nargs="?",
        choices=("save", "demo", "open"),
        help="demo сохраняет учебную запись, save создаёт свою запись, open расшифровывает её; без команды выбор автоматический",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=default_db_path(),
        help="путь к SQLite-файлу (по умолчанию data/console_vault/vault.sqlite3)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        vault = ConsoleVault(args.db)
        command = args.command or ("open" if vault.exists() else "save")
        if command == "open":
            return _run_open(vault)
        return _run_save(vault, demo=command == "demo")
    except (sqlite3.Error, OSError, IndexError):
        print("Ошибка доступа к базе или неверный формат SQLite.", file=sys.stderr)
        return 1
    except (VaultError, EOFError, KeyboardInterrupt) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
