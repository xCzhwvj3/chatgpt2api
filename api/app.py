from __future__ import annotations

from contextlib import asynccontextmanager
import os
from threading import Event

from anyio import to_thread
from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from api import accounts, ai, image_tasks, system
from api.errors import install_exception_handlers
from api.support import (
    resolve_web_asset,
    start_account_relogin_worker,
    start_limited_account_watcher,
)
from services.account_service import account_service
from services.backup_service import backup_service
from services.config import config
from services.image_service import start_image_cleanup_scheduler


def create_app() -> FastAPI:
    app_version = config.app_version

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # 调大默认 AnyIO 线程池上限，避免长耗时流式/生图请求占满默认 40 线程饿死其他接口
        raw_tokens = str(os.getenv("CHATGPT2API_THREADPOOL_TOKENS", "300") or "300").strip()
        target_tokens = int(raw_tokens) if raw_tokens.isdigit() else 300
        to_thread.current_default_thread_limiter().total_tokens = max(40, target_tokens)
        stop_event = Event()
        thread = start_limited_account_watcher(stop_event)
        relogin_thread = start_account_relogin_worker(stop_event)
        cleanup_thread = start_image_cleanup_scheduler(stop_event)
        backup_service.start()
        await run_in_threadpool(config.cleanup_old_images)
        try:
            yield
        finally:
            stop_event.set()
            account_service.signal_relogin_worker()
            thread.join(timeout=1)
            relogin_thread.join(timeout=1)
            cleanup_thread.join(timeout=1)
            backup_service.stop()

    app = FastAPI(title="chatgpt2api", version=app_version, lifespan=lifespan)
    install_exception_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(ai.create_router())
    app.include_router(accounts.create_router())
    app.include_router(image_tasks.create_router())
    app.include_router(system.create_router(app_version))

    @app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def serve_web(full_path: str):
        asset = resolve_web_asset(full_path)
        if asset is not None:
            return FileResponse(asset)
        if full_path.strip("/").startswith("_next/"):
            raise HTTPException(status_code=404, detail="Not Found")
        fallback = resolve_web_asset("")
        if fallback is None:
            raise HTTPException(status_code=404, detail="Not Found")
        return FileResponse(fallback)

    return app
