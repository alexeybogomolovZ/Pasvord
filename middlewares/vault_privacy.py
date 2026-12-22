"""Delete incoming vault secrets before the ordinary rate limiter can drop them."""
import time

from aiogram import BaseMiddleware
from aiogram.exceptions import TelegramAPIError
from aiogram.types import CallbackQuery, Message

COMMANDS = {'start', 'password', 'check', 'vault', 'cancel'}


class VaultPrivacyMiddleware(BaseMiddleware):
    async def __call__(self, handler, event, data):
        service = data['vault_service']
        state = data.get('state')
        if isinstance(event, CallbackQuery):
            if event.data and event.data.startswith('vault:'):
                if not isinstance(event.message, Message) or event.message.chat.type != 'private' or event.message.chat.id != event.from_user.id:
                    await event.answer('Хранилище доступно только в личном чате с ботом.', show_alert=True)
                    return None
            return await handler(event, data)
        if not isinstance(event, Message) or event.from_user is None or state is None:
            return await handler(event, data)
        active = (await state.get_state() or '').startswith('VaultFlow:')
        text = event.text or ''
        command = text.split(maxsplit=1)[0].split('@', 1)[0].lstrip('/') if text.startswith('/') else ''
        if command == 'vault' and (event.chat.type != 'private' or event.chat.id != event.from_user.id):
            await event.answer('Открой личный чат с ботом и отправь /vault. В группе вводить пароли нельзя.')
            return None
        if active:
            try:
                await event.delete()
            except TelegramAPIError:
                await event.answer('Telegram не позволил удалить твоё сообщение. Удали его вручную.', protect_content=True)
            if event.chat.type != 'private' or event.chat.id != event.from_user.id:
                service.lock(event.from_user.id)
                await state.clear()
                return None
            if command in COMMANDS:
                service.lock(event.from_user.id)
                await state.clear()
                return await handler(event, data)
            values = await state.get_data()
            if values.get('deadline', 0) <= time.time():
                service.lock(event.from_user.id)
                await state.clear()
                await event.answer('Время ввода истекло. Открой /vault заново.')
                return None
        return await handler(event, data)
