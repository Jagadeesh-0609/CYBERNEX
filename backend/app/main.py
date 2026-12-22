import logging

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.database import check_database

logger = logging.getLogger(__name__)

app = FastAPI(
    title="CYBERNEX API",
    description=(
        "CYBERNEX Security Operations Platform"
    ),
    version="0.1.0"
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

    except (SQLAlchemyError, RuntimeError, ValueError) as exc:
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