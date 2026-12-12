from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.contracts.admin_contracts import ErrorResponse

logger = logging.getLogger("ghost_paper")


def _build_error_payload(error_code: str, message: str, detail: object = None) -> dict:
    return ErrorResponse(
        error_code=error_code,
        message=message,
        detail=detail,
        timestamp_utc=datetime.now(timezone.utc),
    ).model_dump(mode="json")


def register_exception_handlers(app: FastAPI) -> None:
    """Register consistent, non-leaky error handlers on the FastAPI app."""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        code = f"HTTP_{exc.status_code}"
        detail = exc.detail if isinstance(exc.detail, str) else "Request rejected"
        return JSONResponse(
            status_code=exc.status_code,
            content=_build_error_payload(error_code=code, message=detail, detail=exc.detail),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_build_error_payload(
                error_code="VALIDATION_ERROR",
                message="Request validation failed",
                detail=sanitized_errors,
            ),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "Unhandled error on %s %s: %s",
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_build_error_payload(
                error_code="INTERNAL_SERVER_ERROR",
                message="An internal error occurred",
                detail=None,
            ),
        )
