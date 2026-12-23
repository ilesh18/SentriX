from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel


class ErrorResponse(BaseModel):
    """Structured error response schema."""

    error: str
    detail: str
    status_code: int


class SentrixError(Exception):
    """Base domain exception for SENTRIX."""

    def __init__(self, error: str, detail: str, status_code: int = status.HTTP_400_BAD_REQUEST):
        self.error = error
        self.detail = detail
        self.status_code = status_code
        super().__init__(detail)


def register_exception_handlers(app: FastAPI) -> None:
    """Register global structured exception handlers on the FastAPI app."""

    @app.exception_handler(SentrixError)
    async def sentrix_error_handler(_request: Request, exc: SentrixError) -> JSONResponse:
        payload = ErrorResponse(
            error=exc.error,
            detail=exc.detail,
            status_code=exc.status_code,
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error="validation_error",
            detail=f"Request validation failed ({len(exc.errors())} error(s)).",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=payload.model_dump(),
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, _exc: Exception) -> JSONResponse:
        payload = ErrorResponse(
            error="internal_server_error",
            detail="An unexpected internal error occurred.",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=payload.model_dump(),
        )
