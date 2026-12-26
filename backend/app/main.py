from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import (
    command_centre,
    health,
    integrations,
    intelligence,
    projects,
    scans,
)
from app.core.config import get_settings
from app.core.database import init_db
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger

settings = get_settings()
configure_logging(debug=settings.debug)
logger = get_logger(__name__)


def create_application() -> FastAPI:
    """Construct and configure the FastAPI application."""
    app = FastAPI(
        title=settings.app_name,
        description="Autonomous Security Engineering Platform API",
        version="0.1.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    init_db()

    app.include_router(health.router, prefix=settings.api_v1_prefix)
    app.include_router(projects.router, prefix=settings.api_v1_prefix)
    app.include_router(scans.router, prefix=settings.api_v1_prefix)
    app.include_router(intelligence.router, prefix=settings.api_v1_prefix)
    app.include_router(integrations.router, prefix=settings.api_v1_prefix)
    app.include_router(command_centre.router, prefix=settings.api_v1_prefix)

    logger.info("SENTRIX backend initialized in '%s' environment.", settings.app_env)
    return app


app = create_application()
