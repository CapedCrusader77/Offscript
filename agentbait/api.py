"""Same-origin read-only API. No browser route can start a trial."""

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles

from agentbait import engine, isolation
from agentbait.evaluation import Row, groups
from agentbait.reporting import render
from agentbait.scenarios import suite
from agentbait.storage import Store


def create_app(store: Store, dist: Path | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.headers.get("sec-fetch-site") == "cross-site":
            return Response(status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            }
        )
        return response

    @app.get("/api/data")
    def data() -> Row:
        rows = store.rows()
        return {
            "runs": rows,
            "scenarios": [s.model_dump() for s in suite().values()],
            "agents": engine.agents(),
            "defenses": isolation.DEFENSES,
            "active": store.count(),
            "groups": groups(rows),
        }

    @app.get("/api/runs/{key}")
    def inspect(key: str) -> Row:
        rows = store.rows(key)
        if not rows:
            raise HTTPException(404, "Unknown trial")
        return rows[0]

    @app.get("/api/report/{fmt}")
    def download(fmt: Literal["json", "csv", "html"]) -> Response:
        return Response(
            render(store.rows(), fmt),
            media_type={"json": "application/json", "csv": "text/csv", "html": "text/html"}[fmt],
            headers={"Content-Disposition": f'attachment; filename="agentbait.{fmt}"'},
        )

    if dist:
        app.mount("/", StaticFiles(directory=dist, html=True))
    return app
