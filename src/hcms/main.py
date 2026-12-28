from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from hcms import __version__
from hcms.api import router
from hcms.config import get_settings, load_secret_key
from hcms.db import dispose_db, init_db, session_scope
from hcms.inventory import InventoryError, parse_inventory
from hcms.runner import JobRunner, set_runner
from hcms.scheduler import shutdown_scheduler, start_scheduler
from hcms.posture import build_posture
from hcms.seed import ensure_admin, seed_simulators, upsert_devices
from hcms.util import dumps, utcnow

log = logging.getLogger("hcms")


def static_dir() -> Path | None:
    settings = get_settings()
    candidates = []
    if settings.static_dir:
        candidates.append(Path(settings.static_dir))
    candidates.append(Path(__file__).resolve().parents[2] / "frontend" / "dist")
    candidates.append(Path("/opt/hcms/frontend/dist"))
    for path in candidates:
        if (path / "index.html").is_file():
            return path
    return None


def setup_logging(data_dir: str) -> None:
    path = Path(data_dir)
    path.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(path / "hcms.log")],
        force=True,
    )


async def push_heartbeat() -> None:
    settings = get_settings()
    payload = {"status": "up", "version": __version__, "mode": settings.mode, "time": utcnow().isoformat()}
    target = Path(settings.data_dir) / "heartbeat.json"
    target.write_text(dumps(payload), encoding="utf-8")
    urls = {
        "stale_backup": settings.kuma_push_stale,
        "drift": settings.kuma_push_drift,
        "restore_test": settings.kuma_push_restore_test,
        "offnode": settings.kuma_push_offnode,
        "expiry": settings.kuma_push_expiry,
    }
    try:
        async with session_scope() as session:
            report = await build_posture(session)
        (Path(settings.data_dir) / "posture.json").write_text(dumps(report), encoding="utf-8")
        async with httpx.AsyncClient(timeout=10) as client:
            if settings.kuma_push_url:
                await client.get(settings.kuma_push_url, params={"status": "up", "msg": "ok"})
            for kind, pair in report["kuma"].items():
                url = urls.get(kind) or ""
                if not url:
                    continue
                status, message = pair
                await client.get(url, params={"status": status, "msg": str(message)[:180]})
    except httpx.HTTPError:
        log.warning("uptime kuma push failed")


async def heartbeat_loop() -> None:
    while True:
        try:
            await push_heartbeat()
        except Exception:
            log.exception("heartbeat failed")
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    setup_logging(settings.data_dir)
    await init_db(settings.database_url)
    app.state.secret_key = load_secret_key(settings)
    await ensure_admin()
    if settings.mode == "simulate" and settings.seed_simulators:
        await seed_simulators()
    if settings.inventory_file:
        text = Path(settings.inventory_file).read_text(encoding="utf-8")
        async with session_scope() as session:
            await upsert_devices(session, parse_inventory(text))
            await session.commit()
    runner = JobRunner()
    set_runner(runner)
    app.state.runner = runner
    await runner.recover()
    task = asyncio.create_task(runner.loop())
    if settings.scheduler:
        await start_scheduler()
    heart = asyncio.create_task(heartbeat_loop())
    log.info("hcms %s listening in %s mode", __version__, settings.mode)
    try:
        yield
    finally:
        heart.cancel()
        shutdown_scheduler()
        runner.stop()
        task.cancel()
        await dispose_db()


def create_app() -> FastAPI:
    app = FastAPI(title="HCMS", version=__version__, lifespan=lifespan)
    app.include_router(router, prefix="/api")

    @app.exception_handler(InventoryError)
    async def _inventory(_request, exc: InventoryError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    directory = static_dir()
    if directory is not None:
        index = directory / "index.html"

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str):
            if path == "api" or path.startswith("api/") or path in {"docs", "redoc", "openapi.json"}:
                raise HTTPException(status_code=404, detail="not found")
            candidate = (directory / path).resolve()
            if not str(candidate).startswith(str(directory.resolve())):
                raise HTTPException(status_code=404, detail="not found")
            if candidate.is_file():
                headers = {"Cache-Control": "no-cache"} if candidate.name == "index.html" else None
                return FileResponse(candidate, headers=headers)
            return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
