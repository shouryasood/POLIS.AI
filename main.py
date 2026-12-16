"""POLIS.AI FastAPI application."""

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from src.api import router
from src.database import initialize_database

logging.basicConfig(level=os.getenv("POLIS_LOG_LEVEL", "INFO"))
PROJECT_ROOT = Path(__file__).resolve().parent
WEB_ROOT = PROJECT_ROOT / "web"


@asynccontextmanager
async def lifespan(_: FastAPI):
    if os.getenv("POLIS_ENV", "development").lower() == "production":
        if os.getenv("POLIS_COOKIE_SECURE", "false").lower() != "true":
            raise RuntimeError("POLIS_COOKIE_SECURE=true is required in production.")
    initialize_database()
    yield


production = os.getenv("POLIS_ENV", "development").lower() == "production"
app = FastAPI(
    title="POLIS.AI Policy Governance",
    version="2.0.0",
    docs_url=None if production else "/docs",
    redoc_url=None,
    openapi_url=None if production else "/openapi.json",
    lifespan=lifespan,
)
app.include_router(router)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    if production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/", include_in_schema=False)
def serve_home():
    return FileResponse(WEB_ROOT / "index.html")


@app.get("/api/health")
def health_check():
    return {"status": "ok", "version": app.version}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host=os.getenv("POLIS_HOST", "127.0.0.1"),
        port=int(os.getenv("POLIS_PORT", "8000")),
        reload=False,
    )
