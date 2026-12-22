import asyncio
from contextlib import suppress
from pathlib import Path

from aiogram import Bot, Dispatcher
from aiogram.fsm.storage.memory import SimpleEventIsolation

from config import BOT_TOKEN
from handlers import routers
from middlewares.throttling import ThrottlingMiddleware
from middlewares.vault_privacy import VaultPrivacyMiddleware
from handlers.vault import delete_due_messages
from services.vault import VaultService

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher(events_isolation=SimpleEventIsolation())
vault_service = VaultService(Path(__file__).resolve().parent / 'data' / 'vaults')
dp['vault_service'] = vault_service
dp.message.outer_middleware(VaultPrivacyMiddleware())
dp.callback_query.outer_middleware(VaultPrivacyMiddleware())

throttling = ThrottlingMiddleware(rate_limit=1.0)

dp.message.middleware(throttling)
dp.callback_query.middleware(throttling)

for router in routers:
    dp.include_router(router)


async def main():
    print("SecBot v0.7 started", flush=True)
    cleanup = asyncio.create_task(delete_due_messages(bot, vault_service))
    try:
        await dp.start_polling(bot)
    finally:
        cleanup.cancel()
        with suppress(asyncio.CancelledError):
            await cleanup
        vault_service.close()


if __name__ == "__main__":
    asyncio.run(main())
