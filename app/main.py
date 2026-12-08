import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import (
    addresses,
    auth,
    db,
    egress,
    routes_admin,
    routes_agent,
    routes_checkers,
    routes_settings,
    routes_sources,
    scheduler,
    settings,
    tunnel,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    settings.seed()
    try:
        tunnel.ensure_keys()
    except Exception as e:
        print(f"wg genkey недоступен: {e}", flush=True)
    threading.Thread(target=tunnel.start_if_configured, daemon=True).start()
    threading.Thread(target=addresses.backfill, daemon=True).start()  # разово: журнал адресов по истории проверок
    egress.ensure()
    scheduler.setup()
    yield
    egress.stop()
    tunnel.ssh_stop()
    scheduler.sched.shutdown(wait=False)


app = FastAPI(title="nodecheck", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# страницы с плитками — сотни КБ HTML, сжимаются в ~10 раз; агент (urllib) gzip не просит и получает как раньше
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.exception_handler(auth.AuthRequired)
async def _auth_required(request: Request, exc: auth.AuthRequired):
    return RedirectResponse(f"/login?next={request.url.path}", status_code=303)


# статика без авторизации: только шрифт с флагами (нужен и на status-странице)
app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")
app.include_router(routes_admin.router)
app.include_router(routes_settings.router)
app.include_router(routes_sources.router)
app.include_router(routes_checkers.router)
app.include_router(routes_agent.router)
