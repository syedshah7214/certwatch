"""CertWatch HTTP API + dashboard.  Run: uvicorn certwatch.api:app --port 8405"""

import json
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .audit import CertError, audit_fleet

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
MAX_BODY = 10_000_000

app = FastAPI(title="CertWatch", version=__version__, description="Offline TLS certificate and chain audit.")


@app.middleware("http")
async def guard(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "request is too large (max 10 MB)"}, status_code=413)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
    return response


class Bundle(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    pem: str = Field(min_length=1, max_length=2_000_000)
    hostname: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9.*:\-]+$")


class AuditRequest(BaseModel):
    bundles: list[Bundle] = Field(min_length=1, max_length=500)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/sample")
def sample() -> dict:
    inv = json.loads((SAMPLES / "inventory.json").read_text(encoding="utf-8"))
    r = audit_fleet([(f, (SAMPLES / f).read_bytes(), h) for f, h in inv.items()], datetime.now(UTC))
    r["source"] = "demo fleet (generated certificates, fictional hostnames)"
    return r


@app.post("/api/audit")
def audit(body: AuditRequest) -> dict:
    try:
        r = audit_fleet([(b.name, b.pem.encode(), b.hostname) for b in body.bundles], datetime.now(UTC))
    except CertError as exc:
        raise HTTPException(422, str(exc)) from exc
    r["source"] = "upload"
    return r


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")
