from aiogram import Router, types, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext

router = Router()


@router.message(Command("start"))
async def start(message: types.Message, state: FSMContext):
    await state.clear()
    await message.answer(
        "Привет! Я pasvord, бот Алексея Богомолова из 239 школы Санкт-Петербурга.\n\n"
        "/password — сгенерировать пароль\n"
        "/check — проверить учебный пароль или почту на утечки\n"
        "/cancel — отменить текущее действие\n\n"
        "Используйте для проверки только вымышленные пароли. Не отправляйте в чат мастер-пароль."
    )


@router.message(Command("cancel"))
async def cancel(message: types.Message, state: FSMContext):
    await state.clear()
    await message.answer("Действие отменено.")


@router.callback_query(F.data.startswith("vault:"))
async def obsolete_button(callback: types.CallbackQuery):
    await callback.answer("Эта кнопка устарела. Откройте /start.", show_alert=True)
