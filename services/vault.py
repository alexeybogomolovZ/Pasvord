"""Educational Telegram vault. Never persist plaintext secrets or derived keys."""
import asyncio
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from services.vault_crypto import (
    CryptoError,
    b64,
    derive_key as _derive_key,
    seal as _seal,
    unb64,
    unseal as _unseal,
    validate_master as _validate_master,
)

SESSION_SECONDS = 120
MAX_ENTRIES = 100
MAX_FAILURES = 5
LOCK_SECONDS = 300
KDF_MEMORY_KIB = 65536
KDF_ITERATIONS = 3
KDF_PARALLELISM = 4


class VaultError(Exception):
    pass


class WrongMaster(VaultError):
    pass


class VaultLocked(VaultError):
    def __init__(self, seconds):
        self.seconds = max(1, int(seconds))
        super().__init__('Vault temporarily locked')


class SessionExpired(VaultError):
    pass


class MissingEntry(VaultError):
    pass


class CorruptVault(VaultError):
    pass


def validate_master(value):
    try:
        _validate_master(value)
    except ValueError as error:
        raise VaultError(str(error)) from None


def derive_key(master, salt):
    try:
        return _derive_key(master, salt)
    except (ValueError, CryptoError) as error:
        raise VaultError(str(error)) from None


def aad(user_id, purpose):
    return f'pasvord-vault:v1:{int(user_id)}:{purpose}'.encode('ascii')


def seal(key, plaintext, associated):
    try:
        return _seal(key, plaintext, associated)
    except CryptoError as error:
        raise CorruptVault(str(error)) from None


def unseal(key, blob, associated):
    try:
        return _unseal(key, blob, associated)
    except CryptoError:
        raise CorruptVault('Зашифрованные данные повреждены.') from None


@dataclass
class Meta:
    salt: bytes
    wrapped: bytes
    revision: str
    failures: int
    locked_until: float
    reveal_seconds: int


class VaultStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.directory.chmod(0o700)

    def path(self, user_id):
        if isinstance(user_id, bool) or not isinstance(user_id, int) or not 0 < user_id < 2**63:
            raise VaultError('Invalid user ID')
        return self.directory / f'{user_id}.sqlite3'

    @contextmanager
    def connect(self, user_id, create=False):
        path = self.path(user_id)
        if not path.exists() and not create:
            raise SessionExpired('Хранилище ещё не создано.')
        if create and not path.exists():
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
        path.chmod(0o600)
        connection = sqlite3.connect(path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute('PRAGMA secure_delete=ON')
            if create:
                connection.executescript('''
                    CREATE TABLE IF NOT EXISTS meta (
                        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                        salt BLOB NOT NULL, wrapped BLOB NOT NULL,
                        revision TEXT NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
                        locked_until REAL NOT NULL DEFAULT 0,
                        reveal_seconds INTEGER NOT NULL DEFAULT 60,
                        version INTEGER NOT NULL DEFAULT 1 CHECK(version=1));
                    CREATE TABLE IF NOT EXISTS entries (
                        id TEXT PRIMARY KEY, ciphertext BLOB NOT NULL);
                    CREATE TABLE IF NOT EXISTS deletions (
                        message_id INTEGER PRIMARY KEY, due REAL NOT NULL);
                ''')
            with connection:
                yield connection
        finally:
            connection.close()

    def meta(self, user_id):
        if not self.path(user_id).exists():
            return None
        with self.connect(user_id) as connection:
            row = connection.execute('SELECT * FROM meta WHERE singleton=1').fetchone()
        if row is None:
            return None
        if row['version'] != 1:
            raise CorruptVault('Неизвестная версия хранилища.')
        return Meta(row['salt'], row['wrapped'], row['revision'], row['failures'],
                    row['locked_until'], row['reveal_seconds'])

    def create(self, user_id, pending):
        with self.connect(user_id, create=True) as connection:
            try:
                connection.execute('INSERT INTO meta(singleton,salt,wrapped,revision) VALUES(1,?,?,?)',
                                   (unb64(pending['salt']), unb64(pending['wrapped']), pending['revision']))
            except sqlite3.IntegrityError:
                raise VaultError('Хранилище уже создано.') from None

    @staticmethod
    def check_revision(connection, revision):
        row = connection.execute('SELECT revision FROM meta WHERE singleton=1').fetchone()
        if row is None or row['revision'] != revision:
            raise SessionExpired('Мастер-пароль изменён. Открой хранилище заново.')

    def failed(self, user_id):
        with self.connect(user_id) as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute('SELECT failures,locked_until FROM meta WHERE singleton=1').fetchone()
            now = time.time()
            failures = (0 if row['locked_until'] and row['locked_until'] <= now else row['failures']) + 1
            until = now + LOCK_SECONDS if failures >= MAX_FAILURES else 0
            connection.execute('UPDATE meta SET failures=?,locked_until=? WHERE singleton=1', (failures, until))
        return until

    def authenticated(self, user_id, revision):
        with self.connect(user_id) as connection:
            connection.execute('BEGIN IMMEDIATE')
            self.check_revision(connection, revision)
            connection.execute('UPDATE meta SET failures=0,locked_until=0 WHERE singleton=1')

    def rows(self, user_id, revision):
        with self.connect(user_id) as connection:
            self.check_revision(connection, revision)
            return [(row['id'], row['ciphertext']) for row in connection.execute('SELECT id,ciphertext FROM entries ORDER BY rowid')]

    def add(self, user_id, revision, entry_id, ciphertext):
        with self.connect(user_id) as connection:
            connection.execute('BEGIN IMMEDIATE')
            self.check_revision(connection, revision)
            if connection.execute('SELECT COUNT(*) FROM entries').fetchone()[0] >= MAX_ENTRIES:
                raise VaultError('В учебном хранилище можно сохранить до 100 записей.')
            connection.execute('INSERT INTO entries(id,ciphertext) VALUES(?,?)', (entry_id, ciphertext))

    def delete(self, user_id, revision, entry_id):
        with self.connect(user_id) as connection:
            connection.execute('BEGIN IMMEDIATE')
            self.check_revision(connection, revision)
            if connection.execute('DELETE FROM entries WHERE id=?', (entry_id,)).rowcount != 1:
                raise MissingEntry('Запись не найдена.')

    def rotate(self, user_id, revision, pending):
        with self.connect(user_id) as connection:
            connection.execute('BEGIN IMMEDIATE')
            self.check_revision(connection, revision)
            connection.execute('UPDATE meta SET salt=?,wrapped=?,revision=?,failures=0,locked_until=0 WHERE singleton=1',
                               (unb64(pending['salt']), unb64(pending['wrapped']), pending['revision']))

    def set_reveal_seconds(self, user_id, seconds):
        if seconds not in (30, 60, 120):
            raise VaultError('Invalid timeout')
        with self.connect(user_id) as connection:
            connection.execute('UPDATE meta SET reveal_seconds=? WHERE singleton=1', (seconds,))

    def schedule_delete(self, user_id, message_id, due):
        with self.connect(user_id) as connection:
            connection.execute('INSERT OR REPLACE INTO deletions(message_id,due) VALUES(?,?)', (message_id, due))

    def due_messages(self):
        result = []
        for path in self.directory.glob('*.sqlite3'):
            if not path.stem.isdigit():
                continue
            user_id = int(path.stem)
            with self.connect(user_id) as connection:
                result.extend((user_id, row['message_id']) for row in connection.execute('SELECT message_id FROM deletions WHERE due<=?', (time.time(),)))
        return result

    def forget_delete(self, user_id, message_id):
        with self.connect(user_id) as connection:
            connection.execute('DELETE FROM deletions WHERE message_id=?', (message_id,))


@dataclass
class Session:
    key: bytearray
    revision: str
    expires: float
    timer: object = None


class VaultService:
    def __init__(self, directory, session_seconds=SESSION_SECONDS):
        self.store = VaultStore(directory)
        self.sessions = {}
        self.session_seconds = session_seconds
        self.kdf_slots = asyncio.Semaphore(2)

    async def derive(self, master, salt):
        async with self.kdf_slots:
            return await asyncio.to_thread(derive_key, master, salt)

    async def prepare(self, user_id, master, data_key=None):
        validate_master(master)
        salt = secrets.token_bytes(16)
        key = await self.derive(master, salt)
        wrapped = seal(key, data_key if data_key is not None else secrets.token_bytes(32), aad(user_id, 'master'))
        return {'salt': b64(salt), 'wrapped': b64(wrapped), 'revision': secrets.token_hex(16)}

    async def confirm(self, user_id, master, pending):
        key = await self.derive(master, unb64(pending['salt']))
        try:
            return unseal(key, unb64(pending['wrapped']), aad(user_id, 'master'))
        except CorruptVault:
            raise WrongMaster('Мастер-пароли не совпадают.') from None

    async def setup(self, user_id, master, pending):
        await self.confirm(user_id, master, pending)
        await asyncio.to_thread(self.store.create, user_id, pending)

    def lock(self, user_id):
        session = self.sessions.pop(user_id, None)
        if session:
            if session.timer:
                session.timer.cancel()
            session.key[:] = b'\x00' * len(session.key)

    async def unlock(self, user_id, master):
        self.lock(user_id)
        meta = await asyncio.to_thread(self.store.meta, user_id)
        if meta is None:
            raise SessionExpired('Сначала создай хранилище.')
        if meta.locked_until > time.time():
            raise VaultLocked(meta.locked_until - time.time())
        try:
            key = await self.derive(master, meta.salt)
            data_key = unseal(key, meta.wrapped, aad(user_id, 'master'))
        except (CorruptVault, VaultError):
            until = await asyncio.to_thread(self.store.failed, user_id)
            if until:
                raise VaultLocked(until - time.time()) from None
            raise WrongMaster('Неверный мастер-пароль.') from None
        if len(data_key) != 32:
            raise CorruptVault('Некорректный ключ хранилища.')
        await asyncio.to_thread(self.store.authenticated, user_id, meta.revision)
        session = Session(bytearray(data_key), meta.revision, time.monotonic() + self.session_seconds)
        session.timer = asyncio.get_running_loop().call_later(self.session_seconds, self.lock, user_id)
        self.sessions[user_id] = session

    def session(self, user_id):
        session = self.sessions.get(user_id)
        if session is None or session.expires <= time.monotonic():
            self.lock(user_id)
            raise SessionExpired('Хранилище заблокировано. Введи мастер-пароль заново.')
        return session

    def protect_field(self, user_id, name, value):
        session = self.session(user_id)
        return b64(seal(session.key, value.encode('utf-8'), aad(user_id, 'draft:' + name)))

    def read_field(self, user_id, name, value):
        return unseal(self.session(user_id).key, unb64(value), aad(user_id, 'draft:' + name)).decode('utf-8')

    async def add(self, user_id, name, login, password):
        session = self.session(user_id)
        if not name.strip() or len(name) > 80 or len(login) > 200 or not password or len(password) > 512:
            raise VaultError('Некорректная длина полей записи.')
        entry_id = secrets.token_hex(16)
        payload = json.dumps({'name': name, 'login': login, 'password': password}, ensure_ascii=False).encode('utf-8')
        ciphertext = seal(session.key, payload, aad(user_id, 'entry:' + entry_id))
        await asyncio.to_thread(self.store.add, user_id, session.revision, entry_id, ciphertext)
        return entry_id

    async def records(self, user_id):
        session = self.session(user_id)
        rows = await asyncio.to_thread(self.store.rows, user_id, session.revision)
        result = []
        for entry_id, ciphertext in rows:
            try:
                item = json.loads(unseal(session.key, ciphertext, aad(user_id, 'entry:' + entry_id)))
                result.append((entry_id, item))
            except (ValueError, UnicodeError):
                raise CorruptVault('Некорректная запись хранилища.') from None
        return result

    async def record(self, user_id, entry_id):
        for key, item in await self.records(user_id):
            if key == entry_id:
                return item
        raise MissingEntry('Запись не найдена.')

    async def delete(self, user_id, entry_id):
        await asyncio.to_thread(self.store.delete, user_id, self.session(user_id).revision, entry_id)

    async def change_master(self, user_id, master, pending):
        session = self.session(user_id)
        data_key = await self.confirm(user_id, master, pending)
        if not hmac.compare_digest(data_key, session.key):
            raise CorruptVault('Ключ хранилища не совпадает.')
        await asyncio.to_thread(self.store.rotate, user_id, session.revision, pending)
        self.lock(user_id)

    def close(self):
        for user_id in list(self.sessions):
            self.lock(user_id)
