import asyncio
import logging
import time
from html import escape

from aiogram import F, Router, types
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from services.vault import (
    CorruptVault, SessionExpired, VaultError, VaultLocked, WrongMaster,
    SESSION_SECONDS, validate_master,
)

router = Router()
log = logging.getLogger(__name__)


class VaultFlow(StatesGroup):
    setup = State()
    setup_confirm = State()
    master = State()
    name = State()
    login = State()
    password = State()
    selecting = State()
    delete_confirm = State()
    new_master = State()
    new_master_confirm = State()


def keyboard(rows):
    return InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text=text, callback_data='vault:' + action)
        for text, action in row
    ] for row in rows])


def menu_keyboard():
    return keyboard([
        [('➕ Добавить пароль', 'add')],
        [('📋 Мои записи', 'list'), ('🔑 Получить пароль', 'get')],
        [('🗑 Удалить запись', 'delete')],
        [('⚙️ Настройки безопасности', 'settings')],
        [('🔒 Заблокировать', 'lock')],
    ])


def cancel_keyboard():
    return keyboard([[('Отмена', 'menu')]])


async def step(state, new_state, **values):
    await state.update_data(deadline=time.time() + SESSION_SECONDS, **values)
    await state.set_state(new_state)


async def show_menu(message, state, service, user_id):
    service.lock(user_id)
    await state.clear()
    meta = await asyncio.to_thread(service.store.meta, user_id)
    text = (
        '<b>Password Vault</b>\nЗашифрованное хранилище\n\n'
        '<b>Защита</b> Argon2id + AES-256-GCM\n\n'
        'Выбери действие:\n\n'
        'Добавить пароль — сохранить сервис, логин и пароль.\n'
        'Мои записи — посмотреть сохранённые аккаунты.\n'
        'Получить пароль — открыть запись по мастер-паролю.\n\n'
        '<i>Учебный проект: переписка с ботом не имеет сквозного шифрования и доступна Telegram. '
        'Используй тестовые пароли. Забытый мастер-пароль восстановить нельзя.</i>'
    )
    if meta is None:
        text += '\n\nСначала создай мастер-пароль — от 12 символов.'
        markup = keyboard([[('🔐 Создать хранилище', 'setup')]])
    else:
        markup = menu_keyboard()
    await message.answer(text, parse_mode='HTML', reply_markup=markup, protect_content=True)


@router.message(Command('vault'))
async def vault_command(message: types.Message, state: FSMContext, vault_service):
    if message.from_user and message.chat.type == 'private' and message.chat.id == message.from_user.id:
        await show_menu(message, state, vault_service, message.from_user.id)


@router.message(Command('cancel'))
async def cancel_command(message: types.Message, state: FSMContext, vault_service):
    if message.from_user:
        vault_service.lock(message.from_user.id)
    await state.clear()
    await message.answer('Действие отменено. Открыть хранилище: /vault')


async def protected_answer(message, service, user_id, text, markup=None):
    meta = await asyncio.to_thread(service.store.meta, user_id)
    seconds = meta.reveal_seconds if meta else 60
    sent = await message.answer(text + f'\n\n<i>Сообщение будет скрыто через {seconds} сек.</i>',
                                parse_mode='HTML', reply_markup=markup,
                                protect_content=True)
    try:
        await asyncio.to_thread(service.store.schedule_delete, user_id, sent.message_id, time.time() + seconds)
    except Exception:
        try:
            await sent.delete()
        except TelegramAPIError:
            pass
        raise
    return sent


async def show_records(message, state, service, user_id, action, page=0):
    records = await service.records(user_id)
    if not records:
        service.lock(user_id)
        await state.clear()
        await message.answer('В хранилище пока нет записей.', reply_markup=menu_keyboard())
        return
    page_count = (len(records) + 7) // 8
    page = max(0, min(page, page_count - 1))
    selected = records[page * 8:page * 8 + 8]
    rows = []
    lines = [f'<b>Мои записи · {page + 1}/{page_count}</b>']
    for entry_id, record in selected:
        if action == 'list':
            login = escape(record['login']) if record['login'] else 'без логина'
            lines.append(f'• <b>{escape(record["name"])}</b> — {login}')
        else:
            rows.append([(record['name'][:50], 'pick:' + entry_id)])
    if page_count > 1:
        navigation = []
        if page > 0:
            navigation.append(('← Назад', f'page:{page - 1}'))
        if page + 1 < page_count:
            navigation.append(('Далее →', f'page:{page + 1}'))
        rows.append(navigation)
    rows.append([('🔒 Закрыть', 'menu')])
    if action != 'list':
        lines.append('Выбери запись для ' + ('удаления:' if action == 'delete' else 'просмотра:'))
    await step(state, VaultFlow.selecting, action=action)
    await protected_answer(message, service, user_id, '\n'.join(lines), keyboard(rows))


async def vault_error(message, state, service, user_id, error):
    if isinstance(error, VaultLocked):
        service.lock(user_id)
        await state.clear()
        await message.answer(f'Слишком много неверных попыток. Попробуй через {error.seconds} сек.', reply_markup=cancel_keyboard())
    elif isinstance(error, WrongMaster):
        await message.answer(str(error) + ' Попробуй ещё раз или нажми «Отмена».', reply_markup=cancel_keyboard())
    else:
        service.lock(user_id)
        await state.clear()
        await message.answer(str(error), reply_markup=cancel_keyboard())


@router.callback_query(F.data.startswith('vault:'))
async def vault_callback(callback: types.CallbackQuery, state: FSMContext, vault_service):
    if not isinstance(callback.message, types.Message) or callback.message.chat.type != 'private' or callback.message.chat.id != callback.from_user.id:
        await callback.answer('Только в личном чате с ботом.', show_alert=True)
        return
    await callback.answer()
    message, user_id = callback.message, callback.from_user.id
    action = callback.data[6:]
    try:
        if action == 'hide':
            try:
                await message.delete()
            except TelegramAPIError:
                await message.answer('Не удалось скрыть сообщение. Удали его вручную.')
            else:
                await asyncio.to_thread(vault_service.store.forget_delete, user_id, message.message_id)
            return
        if action in ('menu', 'lock'):
            await show_menu(message, state, vault_service, user_id)
            return
        if action in ('setup', 'settings', 'add', 'get', 'list', 'delete', 'change') or action.startswith('ttl:'):
            vault_service.lock(user_id)
            await state.clear()
            meta = await asyncio.to_thread(vault_service.store.meta, user_id)
            if meta is None:
                await step(state, VaultFlow.setup)
                await message.answer('Придумай отдельный мастер-пароль: 12–128 символов. Не используй пароль от Telegram или других аккаунтов.\n\nДля отмены: /cancel', reply_markup=cancel_keyboard(), protect_content=True)
                return
            if action == 'setup':
                await show_menu(message, state, vault_service, user_id)
                return
            if action.startswith('ttl:'):
                try:
                    seconds = int(action[4:])
                except ValueError:
                    raise VaultError('Некорректное время скрытия.') from None
                await asyncio.to_thread(vault_service.store.set_reveal_seconds, user_id, seconds)
                action = 'settings'
                meta = await asyncio.to_thread(vault_service.store.meta, user_id)
            if action == 'settings':
                await message.answer(
                    '<b>Настройки безопасности</b>\n\n'
                    f'Скрытие выданных записей: {meta.reveal_seconds} сек.\n'
                    'Блокировка доступа: через 2 минуты.\n'
                    'После 5 неверных мастер-паролей — пауза 5 минут.\n\n'
                    'Выбери время скрытия сообщения или смени мастер-пароль.',
                    parse_mode='HTML', reply_markup=keyboard([
                        [('30 сек.', 'ttl:30'), ('60 сек.', 'ttl:60'), ('120 сек.', 'ttl:120')],
                        [('Сменить мастер-пароль', 'change')], [('🔒 Закрыть', 'menu')],
                    ]), protect_content=True)
                return
            if meta.locked_until > time.time():
                raise VaultLocked(meta.locked_until - time.time())
            await step(state, VaultFlow.master, action=action)
            await message.answer('Введи текущий мастер-пароль. Сообщение будет удалено после получения.', reply_markup=cancel_keyboard(), protect_content=True)
            return
        values = await state.get_data()
        current_state = await state.get_state()
        if values.get('deadline', 0) <= time.time():
            raise SessionExpired('Время действия истекло. Открой /vault заново.')
        vault_service.session(user_id)
        if action == 'no_login' and current_state == VaultFlow.login.state:
            await step(state, VaultFlow.password, draft_login=vault_service.protect_field(user_id, 'login', ''))
            await message.answer('Отправь пароль для этой записи — до 512 символов.', reply_markup=cancel_keyboard(), protect_content=True)
        elif action.startswith('page:') and current_state == VaultFlow.selecting.state:
            try:
                page = int(action[5:])
            except ValueError:
                raise VaultError('Некорректная страница.') from None
            await show_records(message, state, vault_service, user_id, values['action'], page)
        elif action.startswith('pick:') and current_state == VaultFlow.selecting.state:
            entry_id = action[5:]
            if len(entry_id) != 32 or any(char not in '0123456789abcdef' for char in entry_id):
                raise VaultError('Некорректная запись.')
            record = await vault_service.record(user_id, entry_id)
            if values['action'] == 'delete':
                await step(state, VaultFlow.delete_confirm, entry_id=entry_id)
                await protected_answer(message, vault_service, user_id,
                    f'Удалить запись <b>{escape(record["name"])}</b>?',
                    keyboard([[('Да, удалить', 'confirm_delete:' + entry_id), ('Отмена', 'menu')]]))
            elif values['action'] == 'get':
                try:
                    await protected_answer(message, vault_service, user_id,
                        f'<b>{escape(record["name"])}</b>\n'
                        f'Логин: <code>{escape(record["login"])}</code>\n'
                        f'Пароль: <code>{escape(record["password"])}</code>',
                        keyboard([[('🙈 Скрыть сейчас', 'hide')]]))
                finally:
                    vault_service.lock(user_id)
                    await state.clear()
        elif action == 'confirm_delete:' + str(values.get('entry_id')) and current_state == VaultFlow.delete_confirm.state:
            await vault_service.delete(user_id, values['entry_id'])
            vault_service.lock(user_id)
            await state.clear()
            await message.answer('Запись удалена.', reply_markup=menu_keyboard())
        else:
            raise SessionExpired('Эта кнопка устарела. Открой /vault заново.')
    except VaultError as error:
        await vault_error(message, state, vault_service, user_id, error)


@router.message(StateFilter(VaultFlow))
async def vault_input(message: types.Message, state: FSMContext, vault_service):
    if message.from_user is None or message.chat.type != 'private' or message.chat.id != message.from_user.id:
        return
    user_id = message.from_user.id
    value = message.text
    if value is None:
        await message.answer('Отправь текстовое сообщение или нажми «Отмена».', reply_markup=cancel_keyboard())
        return
    current = await state.get_state()
    values = await state.get_data()
    try:
        if current == VaultFlow.setup.state:
            validate_master(value)
            pending = await vault_service.prepare(user_id, value)
            await step(state, VaultFlow.setup_confirm, pending=pending)
            await message.answer('Повтори мастер-пароль для подтверждения.', reply_markup=cancel_keyboard(), protect_content=True)
        elif current == VaultFlow.setup_confirm.state:
            await vault_service.setup(user_id, value, values['pending'])
            await state.clear()
            await message.answer('Хранилище создано. Мастер-пароль восстановить нельзя — запомни его.', reply_markup=menu_keyboard(), protect_content=True)
        elif current == VaultFlow.master.state:
            await vault_service.unlock(user_id, value)
            action = values['action']
            if action == 'add':
                await step(state, VaultFlow.name)
                await message.answer('Введи название сервиса — до 80 символов.', reply_markup=cancel_keyboard(), protect_content=True)
            elif action == 'change':
                await step(state, VaultFlow.new_master)
                await message.answer('Придумай новый мастер-пароль: 12–128 символов.', reply_markup=cancel_keyboard(), protect_content=True)
            else:
                await show_records(message, state, vault_service, user_id, action)
        elif current == VaultFlow.name.state:
            if not value.strip() or len(value) > 80:
                await message.answer('Название должно содержать от 1 до 80 символов.')
                return
            await step(state, VaultFlow.login, draft_name=vault_service.protect_field(user_id, 'name', value.strip()))
            await message.answer('Отправь логин или email — до 200 символов.',
                reply_markup=keyboard([[('Без логина', 'no_login')], [('Отмена', 'menu')]]), protect_content=True)
        elif current == VaultFlow.login.state:
            if not value or len(value) > 200:
                await message.answer('Логин должен содержать от 1 до 200 символов.')
                return
            await step(state, VaultFlow.password, draft_login=vault_service.protect_field(user_id, 'login', value))
            await message.answer('Отправь пароль для этой записи — до 512 символов.', reply_markup=cancel_keyboard(), protect_content=True)
        elif current == VaultFlow.password.state:
            if not value or len(value) > 512:
                await message.answer('Пароль должен содержать от 1 до 512 символов.')
                return
            name = vault_service.read_field(user_id, 'name', values['draft_name'])
            login = vault_service.read_field(user_id, 'login', values['draft_login'])
            await vault_service.add(user_id, name, login, value)
            vault_service.lock(user_id)
            await state.clear()
            await message.answer('Запись зашифрована и сохранена.', reply_markup=menu_keyboard())
        elif current == VaultFlow.new_master.state:
            validate_master(value)
            pending = await vault_service.prepare(user_id, value, bytes(vault_service.session(user_id).key))
            await step(state, VaultFlow.new_master_confirm, pending=pending)
            await message.answer('Повтори новый мастер-пароль.', reply_markup=cancel_keyboard(), protect_content=True)
        elif current == VaultFlow.new_master_confirm.state:
            await vault_service.change_master(user_id, value, values['pending'])
            await state.clear()
            await message.answer('Мастер-пароль изменён. Все записи сохранены, доступ заблокирован.', reply_markup=menu_keyboard())
        else:
            await message.answer('Выбери запись кнопкой или открой /vault заново.', reply_markup=cancel_keyboard())
    except VaultError as error:
        await vault_error(message, state, vault_service, user_id, error)


async def delete_due_messages(bot, service):
    while True:
        try:
            messages = await asyncio.to_thread(service.store.due_messages)
            for user_id, message_id in messages:
                try:
                    await bot.delete_message(user_id, message_id)
                except TelegramBadRequest:
                    # Deleted manually, too old or no longer deletable by Telegram.
                    await asyncio.to_thread(service.store.forget_delete, user_id, message_id)
                except TelegramAPIError:
                    continue  # Keep the deadline so a temporary outage can be retried.
                else:
                    await asyncio.to_thread(service.store.forget_delete, user_id, message_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning('Vault message cleanup could not complete; retrying.')
        await asyncio.sleep(5)
