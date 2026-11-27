"""SentinelAI backend - FastAPI application factory."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    actions,
    agent_profiles,
    alerts,
    audit,
    auth,
    explanations,
    export,
    flows,
    incidents,
    models,
    notifications,
    reports,
    threat_intel,
    users,
    whitelist,
    ws,
)
from app.core.config import settings

app = FastAPI(title="SentinelAI API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

PREFIX = "/api/v1"
for router in (
    auth,
    users,
    flows,
    alerts,
    incidents,
    explanations,
    actions,
    whitelist,
    models,
    agent_profiles,
    threat_intel,
    notifications,
    reports,
    audit,
    export,
    ws,
):
    app.include_router(router.router, prefix=PREFIX)


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinelai-backend", "dry_run": settings.sentinel_dry_run}
