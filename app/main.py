"""FastAPI entrypoint: serves the dashboard at `/` and the scan/history API.

NOTE: history is kept in memory here. When the Neon PostgreSQL layer (Step 2) is wired in,
replace `_history` with database reads/writes; the response shapes are what the UI expects.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.orchestrator import Orchestrator
from app.url_utils import InvalidURLError

BASE_DIR = Path(__file__).resolve().parent
INDEX_HTML = BASE_DIR / "templates" / "index.html"
STATIC_DIR = BASE_DIR / "static"

# The dashboard only loads same-origin assets, so a strict CSP is safe for the page itself.
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

app = FastAPI(title="FakeSite Shield", version="0.3.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

orchestrator = Orchestrator()
_history: deque[dict[str, Any]] = deque(maxlen=100)


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(INDEX_HTML, media_type="text/html", headers=PAGE_HEADERS)


@app.post("/api/scan")
async def scan(request: ScanRequest) -> dict[str, Any]:
    try:
        result = await orchestrator.scan(request.url)
    except InvalidURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payload = result.model_dump(mode="json")
    payload["id"] = str(uuid4())
    payload["created_at"] = datetime.now(timezone.utc).isoformat()
    _history.appendleft(payload)
    return payload


@app.get("/api/history")
async def history(limit: int = Query(20, ge=1, le=100)) -> list[dict[str, Any]]:
    return list(_history)[:limit]
