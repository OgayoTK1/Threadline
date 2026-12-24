"""API errors as RFC 9457 problem details (Core Data Contracts section 10).

* ``code`` is always an ErrorCode, and ``status`` always the catalogue's HTTP status for
  it: an ApiError for a code with no HTTP status cannot be built.
* ``detail`` never contains exception messages, stack traces, SQL, paths, credentials or
  row values. Unexpected exceptions become ``internal_error`` with only a log reference.
"""

from __future__ import annotations

from typing import Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from threadline.api.schemas import Problem
from threadline.contracts import ErrorCode
from threadline.core.logging import get_logger, new_log_ref

PROBLEM_MEDIA_TYPE: Final = "application/problem+json"

# Contracts section 10: the catalogue's HTTP status per code. Codes marked "-" there never
# reach a client directly, so they are absent here.
HTTP_STATUS: Final[dict[ErrorCode, int]] = {
    ErrorCode.VALIDATION_ERROR: 422,
    ErrorCode.NOT_FOUND: 404,
    ErrorCode.FORBIDDEN: 403,
    ErrorCode.REVISION_CONFLICT: 409,
    ErrorCode.AUTH_FAILED: 401,
    ErrorCode.RATE_LIMITED: 429,
    ErrorCode.CONFIG_INVALID: 422,
    ErrorCode.KEY_NOT_UNIQUE: 422,
    ErrorCode.RUN_LOCKED: 409,
    ErrorCode.INTERNAL_ERROR: 500,
    ErrorCode.UPLOAD_TOO_LARGE: 413,
    ErrorCode.EMAIL_TAKEN: 409,
}

log = get_logger(__name__)


class ApiError(Exception):
    """Raise to answer with a problem document. ``detail`` must be safe to show anyone."""

    def __init__(
        self,
        code: ErrorCode,
        detail: str,
        *,
        field_errors: tuple[tuple[str, str], ...] = (),
        headers: dict[str, str] | None = None,
    ) -> None:
        if code not in HTTP_STATUS:
            raise ValueError(f"{code.value} has no HTTP status in the error catalogue")
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.field_errors = field_errors
        self.headers = headers or {}

    @property
    def status(self) -> int:
        return HTTP_STATUS[self.code]


def _title(code: ErrorCode) -> str:
    return code.value.replace("_", " ").capitalize()


def problem_response(
    code: ErrorCode,
    detail: str,
    *,
    field_errors: tuple[tuple[str, str], ...] = (),
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    status = HTTP_STATUS[code]
    problem = Problem(
        type=f"/errors/{code.value}",
        title=_title(code),
        status=status,
        code=code.value,
        detail=detail,
        field_errors=field_errors,
    )
    return JSONResponse(
        problem.model_dump(mode="json", exclude_none=True),
        status_code=status,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
    )


def _json_path(location: tuple[object, ...]) -> str:
    # ("body", "password") -> "$.password"; the "body"/"query" prefix is FastAPI's own.
    parts = (
        [str(p) for p in location[1:]]
        if location and location[0] == "body"
        else [str(p) for p in location]
    )
    return "$" + "".join(f"[{p}]" if p.isdigit() else f".{p}" for p in parts)


async def _api_error(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, ApiError):  # registered for ApiError only
        return await _unexpected(request, exc)
    return problem_response(
        exc.code, exc.detail, field_errors=exc.field_errors, headers=exc.headers
    )


async def _validation_error(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):  # registered for this type only
        return await _unexpected(request, exc)
    # Only the location and pydantic's message: never the submitted value ("input").
    field_errors = tuple(
        (_json_path(tuple(error.get("loc", ()))), str(error.get("msg", "invalid value")))
        for error in exc.errors()
    )
    return problem_response(
        ErrorCode.VALIDATION_ERROR, "The request is not valid.", field_errors=field_errors
    )


async def _http_error(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):  # registered for this type only
        return await _unexpected(request, exc)
    if exc.status_code == 404:
        return problem_response(ErrorCode.NOT_FOUND, "No such resource.")
    if exc.status_code == 405:
        return problem_response(ErrorCode.NOT_FOUND, "No such operation on this resource.")
    return problem_response(ErrorCode.VALIDATION_ERROR, "The request is not valid.")


async def _unexpected(_: Request, exc: Exception) -> JSONResponse:
    log_ref = new_log_ref()
    log.exception("unexpected_error", log_ref=log_ref, error_class=type(exc).__name__)
    return problem_response(ErrorCode.INTERNAL_ERROR, f"Internal error. Reference: {log_ref}")


def install_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ApiError, _api_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(Exception, _unexpected)
