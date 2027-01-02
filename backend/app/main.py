from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from app.api.routes.admin import router as admin_router
from app.api.routes.auth import router as auth_router
from app.api.routes.authorization import router as authorization_router
from app.api.routes.findings import router as findings_router
from app.api.routes.projects import router as projects_router
from app.api.routes.reports import router as reports_router
from app.api.routes.scans import router as scans_router
from app.api.routes.settings import router as settings_router
from app.api.routes.targets import router as targets_router
from app.core.database import Base, engine
from app.models import admin_telemetry as _admin_telemetry_models  # noqa: F401
from app.models.user_settings import UserSettings  # noqa: F401


def _ensure_schema_updates() -> None:
    """Create missing tables/columns safely for existing local SQLite databases."""
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    if "findings" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("findings")}
        with engine.begin() as conn:
            if "status" not in columns:
                conn.execute(
                    text("ALTER TABLE findings ADD COLUMN status VARCHAR(32) NOT NULL DEFAULT 'new'")
                )
            if "in_report" not in columns:
                conn.execute(
                    text("ALTER TABLE findings ADD COLUMN in_report BOOLEAN NOT NULL DEFAULT 0")
                )
    if "targets" in inspector.get_table_names():
        t_columns = {col["name"] for col in inspector.get_columns("targets")}
        with engine.begin() as conn:
            if "auth_headers" not in t_columns:
                conn.execute(
                    text("ALTER TABLE targets ADD COLUMN auth_headers JSON")
                )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _ensure_schema_updates()
    yield


app = FastAPI(
    title="PENTURION API",
    description="Authorized web application security assessment platform",
    version="0.1.0",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "application": "PENTURION",
        "version": "0.1.0",
    }


@app.get("/")
def root():
    return {
        "message": "Welcome to PENTURION",
        "docs": "/docs",
    }


app.include_router(projects_router, prefix="/api/v1")
app.include_router(targets_router, prefix="/api/v1")
app.include_router(authorization_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(findings_router, prefix="/api/v1")
app.include_router(reports_router, prefix="/api/v1")
app.include_router(settings_router, prefix="/api/v1")
app.include_router(admin_router, prefix="/api/v1")
