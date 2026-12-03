"""`server/discover` compatibility for the pinned mcp 1.30.x SDK.

Clients implementing the 2026-07-28 protocol revision (for example recent
opencode releases) open the session with a `server/discover` request
instead of `initialize` and treat an error response as fatal. The pinned
mcp 1.30.x SDK does not know the method: the request fails the
`ClientRequest` union validation and every follow-up request is rejected
as "before initialization", so the client drops the connection.

`apply()` extends the SDK's `ClientRequest` union with `DiscoverRequest`
and makes `ServerSession` treat a discover request as completed
initialization. `register()` installs the `server/discover` handler on a
low-level server instance. The swap is one-way and process-wide; call it
before the server starts serving sessions.
"""
from __future__ import annotations

import threading
from typing import Any, Literal

import mcp.types as mcp_types
from mcp.server.lowlevel import Server
from mcp.server.session import InitializationState, ServerSession
from pydantic import BaseModel, ConfigDict, Field, RootModel

# Versions the 1.30.x wire layer implements natively, plus the revision
# served by this compatibility layer. Its core operations (tools/list,
# tools/call, pagination, notifications) are unchanged from 2025-11-25.
SUPPORTED_VERSIONS: tuple[str, ...] = ("2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")

SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"


class DiscoverRequest(mcp_types.Request[mcp_types.RequestParams | None, Literal["server/discover"]]):
    """The 2026-07-28 discovery request, which replaces `initialize`."""

    method: Literal["server/discover"] = "server/discover"
    params: mcp_types.RequestParams | None = None


class DiscoverResult(BaseModel):
    """The `server/discover` response in 2026-07-28 wire format."""

    model_config = ConfigDict(extra="ignore")

    meta: dict[str, Any] | None = Field(alias="_meta", default=None)
    cacheScope: Literal["private", "public"] = "private"
    capabilities: mcp_types.ServerCapabilities
    instructions: str | None = None
    resultType: str = "complete"
    supportedVersions: list[str]
    ttlMs: int = Field(default=0, ge=0)


_lock = threading.Lock()
_applied = False


def apply() -> None:
    """Install the compatibility layer process-wide (idempotent)."""
    global _applied
    with _lock:
        if _applied:
            return
        if mcp_types.ClientRequest is not getattr(mcp_types, "_discover_compat_original", None):
            union = mcp_types.ClientRequest.model_fields["root"].annotation
            mcp_types._discover_compat_original = mcp_types.ClientRequest
            mcp_types.ClientRequest = RootModel[union | DiscoverRequest]

        original = ServerSession._received_request

        async def _received_request(self, responder):
            if isinstance(responder.request.root, DiscoverRequest):
                # Modern handshake: discover replaces initialize, so mark the
                # session initialized; the low-level handler sends the reply.
                self._initialization_state = InitializationState.Initialized
                return None
            return await original(self, responder)

        ServerSession._received_request = _received_request
        _applied = True


def register(low_server: Server) -> None:
    """Install the `server/discover` handler on one low-level server."""
    apply()

    async def _handle_discover(req: DiscoverRequest) -> DiscoverResult:
        notification_options = getattr(low_server, "notification_options", None)
        if notification_options is None:
            from mcp.server.lowlevel.server import NotificationOptions

            notification_options = NotificationOptions()
        version = low_server.version
        if not version:
            from importlib.metadata import version as package_version

            try:
                version = package_version("zai-passbolt-mcp")
            except Exception:
                version = "unknown"
        return DiscoverResult(
            _meta={SERVER_INFO_KEY: {"name": low_server.name, "version": version}},
            capabilities=low_server.get_capabilities(notification_options, {}),
            instructions=low_server.instructions,
            supportedVersions=list(SUPPORTED_VERSIONS),
        )

    low_server.request_handlers[DiscoverRequest] = _handle_discover
