import asyncio
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from aiogram import Bot, Dispatcher, types
from aiogram.client.session.base import BaseSession
from aiogram.fsm.storage.memory import SimpleEventIsolation
from aiogram.methods import DeleteMessage, GetMe, SendMessage

from handlers import routers
from handlers.password import PasswordGen
from handlers.vault import router as vault_router, VaultFlow, delete_due_messages
from middlewares.throttling import ThrottlingMiddleware
from middlewares.vault_privacy import VaultPrivacyMiddleware
from services.vault import VaultService

MASTER = 'Integration master password 123!'


class FakeTelegram(BaseSession):
    def __init__(self):
        super().__init__()
        self.sent = []
        self.deleted = []
        self.methods = []

    async def close(self):
        pass

    async def stream_content(self, *args, **kwargs):
        yield b''

    async def make_request(self, bot, method, timeout=None):
        self.methods.append(method)
        if isinstance(method, SendMessage):
            message = types.Message(message_id=1000 + len(self.sent),
                date=datetime.now(timezone.utc), chat=types.Chat(id=method.chat_id, type='private'),
                from_user=types.User(id=123456, is_bot=True, first_name='Bot'),
                text=method.text, reply_markup=method.reply_markup)
            self.sent.append(message)
            return message
        if isinstance(method, DeleteMessage):
            self.deleted.append((method.chat_id, method.message_id))
        if isinstance(method, GetMe):
            return types.User(id=123456, is_bot=True, first_name='Bot', username='pasvord239_bot')
        return True


class VaultBotTests(unittest.IsolatedAsyncioTestCase):
    async def test_full_button_flow_privacy_and_other_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            service = VaultService(Path(temp) / 'vaults')
            telegram = FakeTelegram()
            bot = Bot(str(123456) + ':TEST_TOKEN_FOR_LOCAL_CHECKS_ONLY', session=telegram)
            dp = Dispatcher(events_isolation=SimpleEventIsolation())
            dp['vault_service'] = service
            privacy = VaultPrivacyMiddleware()
            dp.message.outer_middleware(privacy)
            dp.callback_query.outer_middleware(privacy)
            throttle = ThrottlingMiddleware(rate_limit=0)
            dp.message.middleware(throttle)
            # The live v0.7 menu excludes the legacy vault.
            self.assertNotIn(vault_router, routers)
            # Exercise the legacy flow in this test dispatcher only.
            for router in [vault_router, *routers]:
                dp.include_router(router)
            counter = 0
            user_id = 20201
            user = types.User(id=user_id, is_bot=False, first_name='Test')

            async def send(text, chat_id=user_id, chat_type='private'):
                nonlocal counter
                counter += 1
                message = types.Message(message_id=counter, date=datetime.now(timezone.utc),
                    from_user=user, chat=types.Chat(id=chat_id, type=chat_type), text=text)
                await dp.feed_update(bot, types.Update(update_id=counter, message=message))
                return counter

            async def click(action, owner=user, chat_id=user_id):
                nonlocal counter
                counter += 1
                message = types.Message(message_id=999, date=datetime.now(timezone.utc),
                    from_user=types.User(id=123456, is_bot=True, first_name='Bot'),
                    chat=types.Chat(id=chat_id, type='private'), text='Menu')
                callback = types.CallbackQuery(id=str(counter), from_user=owner,
                    chat_instance='test', data='vault:' + action, message=message)
                await dp.feed_update(bot, types.Update(update_id=counter, callback_query=callback))

            state = dp.fsm.get_context(bot=bot, chat_id=user_id, user_id=user_id)
            try:
                await send('/vault')
                self.assertIn('Password Vault', telegram.sent[-1].text)
                self.assertIsNone(service.store.meta(user_id))
                await click('setup')
                self.assertEqual(await state.get_state(), VaultFlow.setup.state)
                first = await send(MASTER)
                self.assertIn((user_id, first), telegram.deleted)
                self.assertNotIn(MASTER, str(await state.get_data()))
                await send(MASTER)
                self.assertIsNotNone(service.store.meta(user_id))

                await click('add')
                await send(MASTER)
                await send('School <Service>')
                self.assertNotIn('School <Service>', str(await state.get_data()))
                await send('login@example.test')
                self.assertNotIn('login@example.test', str(await state.get_data()))
                secret_message = await send('test-secret<&123')
                self.assertIn((user_id, secret_message), telegram.deleted)
                self.assertEqual(await state.get_data(), {})
                self.assertNotIn(user_id, service.sessions)
                self.assertIn('сохранена', telegram.sent[-1].text)

                await click('get')
                await send('Wrong master password 123!')
                self.assertEqual(await state.get_state(), VaultFlow.master.state)
                self.assertEqual(service.store.meta(user_id).failures, 1)
                await send(MASTER)
                records = await service.records(user_id)
                entry_id = records[0][0]
                self.assertNotIn('test-secret', telegram.sent[-1].text)
                await click('pick:' + entry_id)
                self.assertIn('test-secret&lt;&amp;123', telegram.sent[-1].text)
                self.assertEqual(await state.get_data(), {})
                self.assertNotIn(user_id, service.sessions)
                secret_outputs = len([m for m in telegram.sent if 'test-secret' in (m.text or '')])
                await click('pick:' + entry_id)
                self.assertEqual(len([m for m in telegram.sent if 'test-secret' in (m.text or '')]), secret_outputs)
                methods = [m for m in telegram.methods if isinstance(m, SendMessage) and 'test-secret' in m.text]
                self.assertTrue(all(m.protect_content for m in methods))

                await click('settings')
                await click('ttl:30')
                self.assertEqual(service.store.meta(user_id).reveal_seconds, 30)
                await click('list')
                await send(MASTER)
                self.assertIn('login@example.test', telegram.sent[-1].text)
                self.assertNotIn('test-secret', telegram.sent[-1].text)

                await click('change')
                await send(MASTER)
                await send('New integration master 456!')
                self.assertNotIn('New integration master 456!', str(await state.get_data()))
                await send('New integration master 456!')
                await click('delete')
                await send('New integration master 456!')
                await click('pick:' + entry_id)
                self.assertEqual(await state.get_state(), VaultFlow.delete_confirm.state)
                self.assertIn('Удалить запись', telegram.sent[-1].text)
                await click('confirm_delete:' + entry_id)
                self.assertIn('удалена', telegram.sent[-1].text)
                await service.unlock(user_id, 'New integration master 456!')
                self.assertEqual(await service.records(user_id), [])
                service.lock(user_id)

                await click('add')
                await send('New integration master 456!')
                await send('Account without login')
                await click('no_login')
                await send('another-test-secret')
                await service.unlock(user_id, 'New integration master 456!')
                self.assertEqual((await service.records(user_id))[0][1]['login'], '')
                service.lock(user_id)

                # A forged button from a different private chat never reaches a vault handler.
                count_before = len(telegram.sent)
                await click('get', chat_id=30301)
                self.assertEqual(len(telegram.sent), count_before)
                await send('/vault', chat_id=-500, chat_type='group')
                self.assertIn('личный чат', telegram.sent[-1].text)

                # Incoming secrets are deleted even when the normal limiter drops the update.
                await click('get')
                throttle.rate_limit = 60
                throttle.last_time[user_id] = time.monotonic()
                dropped = await send('New integration master 456!')
                self.assertIn((user_id, dropped), telegram.deleted)
                self.assertEqual(await state.get_state(), VaultFlow.master.state)
                throttle.rate_limit = 0
                await state.clear()  # Leave the isolated legacy interaction.
                await send('/start')
                self.assertIsNone(await state.get_state())
                self.assertIn('/check', telegram.sent[-1].text)
                self.assertNotIn('/vault', telegram.sent[-1].text)
                self.assertNotIn('/hash', telegram.sent[-1].text)
                await send('/password 12')
                self.assertEqual(await state.get_state(), PasswordGen.choosing_options.state)
                self.assertEqual((await state.get_data())['length'], 12)
                self.assertIn('Сгенерировать', telegram.sent[-1].text)
                await send('/cancel')
                self.assertIsNone(await state.get_state())

                # Deletion deadlines contain message IDs only and are processed after restart.
                service.store.schedule_delete(user_id, 424242, time.time() - 1)
                cleanup = asyncio.create_task(delete_due_messages(bot, service))
                await asyncio.sleep(0.08)
                cleanup.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await cleanup
                self.assertIn((user_id, 424242), telegram.deleted)
                self.assertNotIn((user_id, 424242), service.store.due_messages())
            finally:
                service.close()
                await dp.storage.close()
                await bot.session.close()
