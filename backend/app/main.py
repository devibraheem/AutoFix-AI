"""AutoFix AI backend entrypoint."""

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import agents, android, hci, health, orchestrator, performance, repair, scans, security, v1
from app.config.settings import get_settings


def _wire_product(settings) -> None:  # noqa: ANN001
    """Connects the Android worker protocol to the product data model (only when Supabase is configured)."""
    if not (settings.supabase_url and settings.supabase_service_role_key):
        return
    from app.product import android_bridge

    android.HOOKS.update(
        {
            "worker": lambda w, e, d: android_bridge.on_worker(settings, w, e, d),
            "event": lambda j, w, p, m: android_bridge.on_event(settings, j, w, p, m),
            "result": lambda j, w, r: android_bridge.on_result(settings, j, w, r),
            "evidence": android_bridge.store_evidence,
        }
    )


def create_app() -> FastAPI:
    settings = get_settings()
    _wire_product(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):  # noqa: ANN202
        if settings.supabase_url and settings.supabase_service_role_key:
            from app.product.maintenance import recover_interrupted, recover_interrupted_repairs

            try:  # scans left running by a previous process are marked failed, never left running forever
                n = await asyncio.to_thread(recover_interrupted, settings)
                n += await asyncio.to_thread(recover_interrupted_repairs, settings)
                from app.product.db import Supa
                from app.safescan.crawl_store import mark_interrupted

                n += await asyncio.to_thread(mark_interrupted, Supa(settings))
                if n:
                    logging.getLogger("autofix").warning("recovered %d interrupted scan(s) as failed", n)
            except Exception:  # noqa: BLE001
                logging.getLogger("autofix").exception("startup recovery failed")
        yield

    app = FastAPI(title="Auto Detect & Fix", version="0.1.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.include_router(health.router, prefix="/api")
    app.include_router(agents.router, prefix="/api")
    app.include_router(scans.router, prefix="/api")
    app.include_router(orchestrator.router, prefix="/api")
    app.include_router(repair.router, prefix="/api")
    app.include_router(hci.router, prefix="/api")
    app.include_router(security.router, prefix="/api")
    app.include_router(performance.router, prefix="/api")
    app.include_router(android.router, prefix="/api")
    app.include_router(v1.router, prefix="/api")
    return app


app = create_app()
