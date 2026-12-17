"""FastAPI entrypoint for the QuantumPatch backend.

This module only assembles the application: lifespan, CORS, error handlers and
routers. Endpoints live in `app.api.routers`, shared business logic in `app.services`.

Run with: uvicorn app.main:app
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.errors import register_exception_handlers
from app.api.routers import ALL_ROUTERS
from app.db import init_db
from app.services.jobs import cancel_background_tasks


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield
    cancel_background_tasks()


def _allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    return [origin.strip() for origin in raw.split(",") if origin.strip() and "*" not in origin]


def create_app() -> FastAPI:
    application = FastAPI(
        title="QuantumPatch API",
        version="1.0.0",
        description="Post-Quantum Cryptography readiness, AI triage, and self-verifying remediation API.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins(),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    register_exception_handlers(application)
    for router in ALL_ROUTERS:
        application.include_router(router)
    return application


app = create_app()
