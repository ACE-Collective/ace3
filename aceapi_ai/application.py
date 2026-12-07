"""FastAPI application factory for the ACE AI investigation API.

A deliberately small app: the query routes for the configured read-only backends, backend
discovery, alert reads (alert + version token, saq.log, package download), the ACE Event read,
alert search (the RAG surface for agentic triage), the bulk export of alerts and observables for
offline analysis, health, and the routes integrations declare with ai_router. It runs in its own container with no encryption capability (see
aceapi_ai.startup_checks, enforced by the entrypoint) -- nothing here may depend on decrypting
a secret.
"""

import logging

from fastapi import APIRouter, FastAPI, Request, Security
from fastapi.responses import JSONResponse

from aceapi_ai.alerts.router import router as alerts_router
from aceapi_ai.dependencies import get_current_auth
from aceapi_ai.events.router import router as events_router
from aceapi_ai.export.router import router as export_router
from aceapi_ai.health.router import router as health_router
from aceapi_ai.query.router import build_query_router
from aceapi_ai.search.router import router as search_router
from saq.ai_query.registry import build_backend_registry
from saq.integration.integration_loader import apply_integration_hooks

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="ACE AI Investigation API",
        description="Read-only query endpoints for AI-driven alert investigation",
        version="1.0.0",
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.error("unhandled exception processing %s %s", request.method, request.url.path, exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    registry = build_backend_registry()
    app.state.backend_registry = registry

    app.include_router(build_query_router(registry), tags=["query"])
    app.include_router(alerts_router, prefix="/alerts", tags=["alerts"])
    app.include_router(events_router, prefix="/events", tags=["events"])
    app.include_router(search_router, prefix="/search", tags=["search"])
    app.include_router(export_router, prefix="/export", tags=["export"])
    app.include_router(health_router, prefix="/health", tags=["health"])

    # the router each integration names in ai_router, under /integrations/<name> so they never collide
    # with these. Every one requires a valid credential; each route still needs its own
    # require_permission() gate on ai:<integration name>, with auth_dependency=get_current_auth,
    # which tests/saq/test_permission_catalog.py checks.
    integrations_router = APIRouter()
    apply_integration_hooks("ai_router", lambda integration, router: integrations_router.include_router(
        router, prefix=f"/{integration.name}"))
    app.include_router(integrations_router, prefix="/integrations", tags=["integrations"],
                       dependencies=[Security(get_current_auth)])

    return app


# Lazy module attribute (PEP 562): building the app reads the loaded configuration (the backend
# registry is config-driven), which does not exist yet when this module is imported at
# test-collection time. Access as aceapi_ai.application.app after environment initialization.
_app = None


def __getattr__(name: str) -> FastAPI:
    if name == "app":
        global _app
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
