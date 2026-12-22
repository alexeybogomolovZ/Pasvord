import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path

from services.vault import (
    CorruptVault, MissingEntry, SessionExpired, VaultError, VaultLocked,
    VaultService, WrongMaster, aad, seal, unseal,
)

MASTER = 'Учебный мастер-пароль 123!'
NEW_MASTER = 'Другой мастер-пароль 456!'


class VaultSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = VaultService(Path(self.temp.name) / 'vaults')
        self.user = 10001
        pending = await self.service.prepare(self.user, MASTER)
        await self.service.setup(self.user, MASTER, pending)
        await self.service.unlock(self.user, MASTER)

    async def asyncTearDown(self):
        self.service.close()
        self.temp.cleanup()

    async def test_roundtrip_and_no_plaintext_on_disk(self):
        entry_id = await self.service.add(self.user, 'VERY_PRIVATE_SERVICE_817', 'PRIVATE_LOGIN_986', 'PRIVATE_PASSWORD_857<&')
        record = await self.service.record(self.user, entry_id)
        self.assertEqual(record['password'], 'PRIVATE_PASSWORD_857<&')
        for path in Path(self.temp.name).rglob('*'):
            if path.is_file():
                content = path.read_bytes()
                for value in ['VERY_PRIVATE_SERVICE_817', 'PRIVATE_LOGIN_986', 'PRIVATE_PASSWORD_857<&', MASTER]:
                    self.assertNotIn(value.encode(), content)

    async def test_user_isolation_and_independent_salts(self):
        other = 10002
        pending = await self.service.prepare(other, MASTER)
        await self.service.setup(other, MASTER, pending)
        await self.service.unlock(other, MASTER)
        entry = await self.service.add(self.user, 'First', 'login', 'secret')
        self.assertNotEqual(self.service.store.meta(self.user).salt, self.service.store.meta(other).salt)
        self.assertNotEqual(bytes(self.service.session(self.user).key), bytes(self.service.session(other).key))
        self.assertEqual(await self.service.records(other), [])
        with self.assertRaises(MissingEntry):
            await self.service.record(other, entry)
        with self.assertRaises(MissingEntry):
            await self.service.delete(other, entry)
        self.assertEqual((await self.service.record(self.user, entry))['password'], 'secret')

    async def test_ciphertext_bound_to_user_and_record(self):
        entry = await self.service.add(self.user, 'First', 'login', 'secret')
        blob = self.service.store.rows(self.user, self.service.session(self.user).revision)[0][1]
        key = self.service.session(self.user).key
        for associated in [aad(self.user + 1, 'entry:' + entry), aad(self.user, 'entry:' + 'f' * 32)]:
            with self.assertRaises(CorruptVault):
                unseal(key, blob, associated)

    async def test_tampering_is_rejected(self):
        entry = await self.service.add(self.user, 'First', 'login', 'secret')
        with self.service.store.connect(self.user) as connection:
            blob = bytearray(connection.execute('SELECT ciphertext FROM entries WHERE id=?', (entry,)).fetchone()[0])
            blob[-1] ^= 1
            connection.execute('UPDATE entries SET ciphertext=? WHERE id=?', (bytes(blob), entry))
        with self.assertRaises(CorruptVault):
            await self.service.record(self.user, entry)

    async def test_random_nonces(self):
        key = self.service.session(self.user).key
        first = seal(key, b'example', aad(self.user, 'test'))
        second = seal(key, b'example', aad(self.user, 'test'))
        self.assertNotEqual(first[:12], second[:12])
        self.assertEqual(unseal(key, first, aad(self.user, 'test')), b'example')

    async def test_wrong_master_does_not_unlock(self):
        with self.assertRaises(WrongMaster):
            await self.service.unlock(self.user, 'Wrong master password')
        with self.assertRaises(SessionExpired):
            self.service.session(self.user)
        self.assertEqual(self.service.store.meta(self.user).failures, 1)

    async def test_bruteforce_limit_survives_restart(self):
        for _ in range(4):
            with self.assertRaises(WrongMaster):
                await self.service.unlock(self.user, 'Wrong master password')
        with self.assertRaises(VaultLocked):
            await self.service.unlock(self.user, 'Wrong master password')
        self.service.close()
        self.service = VaultService(Path(self.temp.name) / 'vaults')
        with self.assertRaises(VaultLocked):
            await self.service.unlock(self.user, MASTER)

    async def test_success_resets_failure_counter(self):
        with self.assertRaises(WrongMaster):
            await self.service.unlock(self.user, 'Wrong master password')
        await self.service.unlock(self.user, MASTER)
        self.assertEqual(self.service.store.meta(self.user).failures, 0)

    async def test_lock_wipes_session_buffer(self):
        buffer = self.service.session(self.user).key
        self.service.lock(self.user)
        self.assertEqual(bytes(buffer), b'\x00' * 32)
        with self.assertRaises(SessionExpired):
            self.service.session(self.user)

    async def test_timer_removes_session(self):
        self.service.session_seconds = 0.03
        await self.service.unlock(self.user, MASTER)
        await asyncio.sleep(0.07)
        self.assertNotIn(self.user, self.service.sessions)

    async def test_drafts_encrypted_and_unavailable_after_lock(self):
        draft = self.service.protect_field(self.user, 'login', 'Sensitive login')
        self.assertNotIn('Sensitive login', draft)
        self.assertEqual(self.service.read_field(self.user, 'login', draft), 'Sensitive login')
        self.service.lock(self.user)
        with self.assertRaises(SessionExpired):
            self.service.read_field(self.user, 'login', draft)

    async def test_master_change_keeps_records_and_rejects_old_password(self):
        entry = await self.service.add(self.user, 'First', 'login', 'secret')
        before = self.service.store.rows(self.user, self.service.session(self.user).revision)[0][1]
        pending = await self.service.prepare(self.user, NEW_MASTER, bytes(self.service.session(self.user).key))
        await self.service.change_master(self.user, NEW_MASTER, pending)
        with self.assertRaises(WrongMaster):
            await self.service.unlock(self.user, MASTER)
        await self.service.unlock(self.user, NEW_MASTER)
        self.assertEqual((await self.service.record(self.user, entry))['password'], 'secret')
        after = self.service.store.rows(self.user, self.service.session(self.user).revision)[0][1]
        self.assertEqual(before, after)

    async def test_setup_confirmation_mismatch_never_creates_vault(self):
        other = 10003
        pending = await self.service.prepare(other, MASTER)
        with self.assertRaises(WrongMaster):
            await self.service.setup(other, NEW_MASTER, pending)
        self.assertIsNone(self.service.store.meta(other))

    async def test_delete_and_restart_persistence(self):
        entry = await self.service.add(self.user, 'First', '', 'secret')
        self.service.close()
        self.service = VaultService(Path(self.temp.name) / 'vaults')
        await self.service.unlock(self.user, MASTER)
        self.assertEqual((await self.service.record(self.user, entry))['login'], '')
        await self.service.delete(self.user, entry)
        self.assertEqual(await self.service.records(self.user), [])

    async def test_expired_revision_rejected(self):
        old_revision = self.service.session(self.user).revision
        pending = await self.service.prepare(self.user, NEW_MASTER, bytes(self.service.session(self.user).key))
        await self.service.change_master(self.user, NEW_MASTER, pending)
        with self.assertRaises(SessionExpired):
            self.service.store.add(self.user, old_revision, 'f' * 32, b'fake')

    async def test_input_validation_and_storage_paths(self):
        for value in ['short', 'a' * 129, 'valid length\ninvalid']:
            with self.assertRaises(VaultError):
                await self.service.prepare(self.user, value)
        for user_id in [-1, 0, '../outside', True]:
            with self.assertRaises(VaultError):
                self.service.store.path(user_id)
        with self.assertRaises(VaultError):
            self.service.store.set_reveal_seconds(self.user, 0)

    async def test_deletion_queue_survives_restart_and_has_no_secrets(self):
        self.service.store.schedule_delete(self.user, 1234, time.time() - 1)
        self.service.close()
        self.service = VaultService(Path(self.temp.name) / 'vaults')
        self.assertEqual(self.service.store.due_messages(), [(self.user, 1234)])
        self.service.store.forget_delete(self.user, 1234)
        self.assertEqual(self.service.store.due_messages(), [])
