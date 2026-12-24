"""Shared admin-token bearer gate for zoneedit-mcp.

Invariants:

1. The HTTP layer rejects nothing. ``BearerContextMiddleware`` only records whether the presented
   bearer verified; every request reaches the MCP session manager unchanged.
2. The gate lives in the tool-dispatch wrapper (``GatedMCPServer.call_tool``), evaluated per call.
   Every tool call, reads included, needs the bearer.
3. Refusal is an MCP tool error (``ToolError`` -> ``isError: true``), never an HTTP status code.
4. The transport is checked explicitly. Only an explicit ``ZONEEDIT_TRANSPORT=stdio`` skips the
   check; any other value, or none, is treated as HTTP and gated (fail closed).
5. An unresolvable hash (``ZONEEDIT_BEARER_SHA256`` unset or malformed) refuses every token.

Only the SHA-256 of the token is configured; a presented bearer is hashed and compared with
``hmac.compare_digest``.
"""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import hmac
import logging
import os
import re
import time
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_REQUEST

from zoneedit_log_switch import Switch

HASH_ENV = "ZONEEDIT_BEARER_SHA256"
TRANSPORT_ENV = "ZONEEDIT_TRANSPORT"
TOKEN_NAME = "admin"
SHARED = "shared"

_HEX64 = re.compile(r"[0-9a-f]{64}")

PACKAGE = "zoneedit_mcp"
log = logging.getLogger("zoneedit_mcp.gate")
# One record per tool call: tool name, principal name, outcome, time and error type, nothing else.
call_log = logging.getLogger("zoneedit_mcp.calls")
# The tool name is client-supplied and is logged before MCPServer validates it, so only a plain
# identifier is written; anything else is replaced.
_LOGGABLE_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

# True only for the request currently being served, and only when its bearer verified.
# Default False: a process that never installs the middleware (stdio) fails closed.
_bearer_verified: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "zoneedit_bearer_verified", default=False
)
_principal: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "zoneedit_principal", default=None
)


def configured_hash() -> str | None:
    """The configured shared SHA-256 hex digest, or None when unset or malformed."""
    value = os.environ.get(HASH_ENV, "").strip().lower()
    return value if _HEX64.fullmatch(value) else None


def identify_bearer(presented: str | None) -> str | None:
    """Return SHARED when the presented bearer hashes to the configured digest, else None."""
    shared = configured_hash()
    if shared is None or not presented:
        return None
    digest = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    return SHARED if hmac.compare_digest(digest, shared) else None


def verify_bearer(presented: str | None) -> bool:
    """True only when the presented bearer belongs to the configured shared principal."""
    return identify_bearer(presented) is not None


_switch: Switch | None = None


def start_logging() -> Switch:
    """The process's one logging setup: every line to stderr (stdout is the stdio MCP channel), the
    start level from ``ZONEEDIT_LOG_LEVEL``, the switch file from ``ZONEEDIT_LOG_SWITCH``."""
    global _switch
    # MCPServer's constructor set up logging already, with no time or level in a line, and the first
    # setup wins. Its handler goes, so that this one is the only one.
    root = logging.getLogger()
    for handler in [h for h in root.handlers if type(h) is logging.StreamHandler or type(h).__module__.startswith("rich")]:
        root.removeHandler(handler)
    _switch = Switch("ZONEEDIT", package=PACKAGE).start()
    # The SDK's own INFO line quotes a tool's error text, which can echo a refused argument.
    logging.getLogger("mcp.server.mcpserver.server").setLevel(logging.WARNING)
    return _switch


def check_log_switch() -> None:
    """Follow the switch file, on each request and each tool call. At most one stat a second."""
    if _switch is not None:
        _switch.check()


def _log_request(scope: dict, status: int, started: float) -> None:
    """One line per HTTP request, by route name only, never the path a client sent. An MCP request is
    DEBUG, because the call it carries has its own line."""
    route = "mcp" if scope.get("path", "").rstrip("/") == "/mcp" else "other"
    level = logging.WARNING if status >= 500 or not status else logging.DEBUG if route == "mcp" else logging.INFO
    method = scope.get("method", "")
    log.log(level, "http method=%s route=%s status=%s ms=%d",
            method if _LOGGABLE_NAME.fullmatch(method) else "<invalid>", route, status, (time.monotonic() - started) * 1000)


def _error_type(exc: BaseException) -> str:
    """The type of the error a tool raised, seen through the ToolError it reaches the SDK as."""
    while isinstance(exc, ToolError) and (exc.__cause__ or exc.__context__) is not None:
        exc = exc.__cause__ or exc.__context__
    return type(exc).__name__


def is_stdio_transport() -> bool:
    """Explicit stdio only. Unset or unknown is HTTP, so the gate applies."""
    return os.environ.get(TRANSPORT_ENV, "").strip().lower() == "stdio"


def _bearer_from_scope(scope: dict) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == b"authorization":
            scheme, _, token = value.decode("latin-1").partition(" ")
            if scheme.lower() == "bearer" and token.strip():
                return token.strip()
            return None
    return None


class BearerContextMiddleware:
    """Pure ASGI middleware: records the bearer check result, rejects nothing."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        check_log_switch()
        started, status = time.monotonic(), 0

        async def watched(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        principal = identify_bearer(_bearer_from_scope(scope))
        reset = _bearer_verified.set(principal is not None)
        reset_principal = _principal.set(principal)
        try:
            await self.app(scope, receive, watched)
        finally:
            _log_request(scope, status, started)
            _principal.reset(reset_principal)
            _bearer_verified.reset(reset)


_REFUSAL = (
    f"this call requires the {TOKEN_NAME} bearer token header "
    "(Authorization: Bearer <token>); the call was refused and nothing ran"
)


class GatedMCPServer(MCPServer):
    """MCPServer whose every dispatch (tools, resources and prompts) passes the bearer gate."""

    def _require_bearer(self) -> None:
        # Fail closed: stdio is the only ungated transport, and only when set explicitly.
        if not is_stdio_transport() and not _bearer_verified.get():
            raise ToolError(_REFUSAL)

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None):
        # The one wrapper that logs every tool call, so a new tool is covered the day it is added.
        check_log_switch()
        logged = name if _LOGGABLE_NAME.fullmatch(name) else "<invalid-name>"
        try:
            self._require_bearer()
        except ToolError:
            call_log.warning("tool=%s principal=none outcome=refused", logged)
            raise
        principal = _principal.get() or "stdio"
        call_log.debug("tool=%s principal=%s outcome=started", logged, principal)
        started = time.monotonic()
        try:
            result = await super().call_tool(name, arguments, context=context)
        except BaseException as exc:
            # The type only: the text can quote an argument the call was refused for.
            call_log.warning("tool=%s principal=%s outcome=%s ms=%d error=%s", logged, principal,
                             "cancelled" if isinstance(exc, asyncio.CancelledError) else "failed",
                             (time.monotonic() - started) * 1000, _error_type(exc))
            raise
        call_log.info("tool=%s principal=%s outcome=ok ms=%d", logged, principal, (time.monotonic() - started) * 1000)
        return result

    async def read_resource(self, *args: Any, **kwargs: Any):
        check_log_switch()
        if not is_stdio_transport() and not _bearer_verified.get():
            log.warning("resource read refused")
            raise ResourceError(_REFUSAL)
        log.info("resource read principal=%s", _principal.get() or "stdio")
        return await super().read_resource(*args, **kwargs)

    async def get_prompt(self, *args: Any, **kwargs: Any):
        # A protocol error carries the refusal text to the client, not "Internal server error".
        check_log_switch()
        if not is_stdio_transport() and not _bearer_verified.get():
            log.warning("prompt read refused")
            raise MCPError(code=INVALID_REQUEST, message=_REFUSAL)
        log.info("prompt read principal=%s", _principal.get() or "stdio")
        return await super().get_prompt(*args, **kwargs)
