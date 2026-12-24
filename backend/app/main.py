import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.database import check_database
from app.core.request_guard import RequestGuard, SECURITY_HEADERS, validation_summary
from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.incidents import router as incident_router
from app.api.network import router as network_router
from app.api.threat import router as threat_router
from app.api.assets import router as asset_router
from app.api.events import router as event_router
from app.api.hunting import router as hunting_router
from app.api.retention import router as retention_router
from app.api.alerts import router as alert_router
from app.api.notifications import router as notifications_router
from app.api.escalations import router as escalations_router
from app.api.analytics import router as analytics_router


logger = logging.getLogger(__name__)

app = FastAPI(
    title="CYBERNEX API",
    description="CYBERNEX Security Operations Platform",
    version="0.1.0"
)

app.add_middleware(RequestGuard)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(incident_router)
app.include_router(network_router)
app.include_router(threat_router)
app.include_router(asset_router)
app.include_router(event_router)
app.include_router(hunting_router)
app.include_router(retention_router)
app.include_router(alert_router)
app.include_router(notifications_router)
app.include_router(escalations_router)
app.include_router(analytics_router)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    request: Request,
    exc: RequestValidationError
):
    return JSONResponse(
        status_code=422,
        content=validation_summary(exc.errors())
    )


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(
    request: Request,
    exc: SQLAlchemyError
):
    logger.error(
        "Database operation failed: %s",
        type(exc).__name__
    )

    return JSONResponse(
        status_code=503,
        content={
            "detail": "Database service unavailable."
        }
    )


@app.exception_handler(Exception)
async def unexpected_error_handler(request: Request, exc: Exception):
    # Starlette's outer 500 handler can bypass user middleware.
    logger.error("Unexpected API failure: %s", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
        headers=SECURITY_HEADERS
    )


@app.get("/", tags=["System"])
def root():
    return {
        "application": "CYBERNEX",
        "version": "0.1.0",
        "status": "running"
    }


@app.get("/api/v1/health/live", tags=["System"])
def liveness():
    return {
        "service": "cybernex-api",
        "status": "alive"
    }


@app.get("/api/v1/health/ready", tags=["System"])
def readiness():
    try:
        if check_database():
            return {
                "service": "cybernex-api",
                "status": "ready",
                "database": "connected"
            }

    except (
        SQLAlchemyError,
        RuntimeError,
        ValueError
    ) as exc:
        logger.warning(
            "Database readiness failed: %s",
            type(exc).__name__
        )

    return JSONResponse(
        status_code=503,
        content={
            "service": "cybernex-api",
            "status": "not_ready",
            "database": "unavailable"
        }
    )