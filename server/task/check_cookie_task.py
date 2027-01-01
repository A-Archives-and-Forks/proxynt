from constant.system_constant import SystemConstant
from server.admin_http_handler import admin_session_store, login_challenge_store


class CheckCookieTask:
    """Periodic cleanup task for unified AdminSessionStore and one-time login challenges."""

    async def run(self):
        admin_session_store.cleanup(SystemConstant.COOKIE_EXPIRE_SECONDS)
        login_challenge_store.cleanup()
