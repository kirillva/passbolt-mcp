"""`server/discover` compatibility: 2026-07-28 clients vs the pinned mcp 1.30.x SDK.

Recent opencode releases open the session with `server/discover` instead of
`initialize` and drop the connection on an error response. The compatibility
layer (zai_passbolt.discover_compat) teaches the SDK the method.
"""
import anyio
import mcp.types as t
from mcp.shared.message import SessionMessage
from test_runtime import FixtureAdapter

from zai_passbolt import discover_compat
from zai_passbolt.server import create_server


def _request(rid: int, method: str, params: dict | None = None) -> SessionMessage:
    return SessionMessage(
        message=t.JSONRPCMessage(t.JSONRPCRequest(jsonrpc="2.0", id=rid, method=method, params=params))
    )


def test_client_request_union_accepts_discover_and_initialize():
    discover_compat.apply()
    discovered = t.ClientRequest.model_validate(
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}
    )
    assert isinstance(discovered.root, discover_compat.DiscoverRequest)
    initialized = t.ClientRequest.model_validate(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "probe", "version": "0"},
            },
        }
    )
    assert isinstance(initialized.root, t.InitializeRequest)


def test_discover_result_wire_format():
    result = discover_compat.DiscoverResult(
        _meta={"io.modelcontextprotocol/serverInfo": {"name": "Passbolt MCP", "version": "0.11.6"}},
        capabilities=t.ServerCapabilities(tools={"listChanged": True}),
        supportedVersions=list(discover_compat.SUPPORTED_VERSIONS),
    )
    dumped = result.model_dump(by_alias=True, mode="json", exclude_none=True)
    assert dumped["supportedVersions"][-1] == "2026-07-28"
    assert dumped["resultType"] == "complete"
    assert dumped["cacheScope"] == "private"
    assert dumped["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "Passbolt MCP"
    assert dumped["capabilities"]["tools"] == {"listChanged": True}


async def test_discover_opens_session_without_initialize(config):
    server = create_server(config, transport="stdio", adapter=FixtureAdapter())
    client_to_server_send, client_to_server_recv = anyio.create_memory_object_stream(16)
    server_to_client_send, server_to_client_recv = anyio.create_memory_object_stream(16)
    initialization_options = server._mcp_server.create_initialization_options()

    async with server._lifespan_manager(), anyio.create_task_group() as tg:
        tg.start_soon(
            server._mcp_server.run, client_to_server_recv, server_to_client_send, initialization_options
        )

        def send(request: SessionMessage):
            return client_to_server_send.send(request)

        def receive():
            return server_to_client_recv.receive()

        # The 2026-07-28 handshake: discover, no initialize.
        await send(_request(1, "server/discover", {}))
        response = (await receive()).message.root
        assert isinstance(response, t.JSONRPCResponse)
        result = response.result
        assert "2026-07-28" in result["supportedVersions"]
        assert "tools" in result["capabilities"]
        assert result["resultType"] == "complete"
        assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "Passbolt MCP"

        # Follow-up requests work because discover completed initialization.
        await send(_request(2, "tools/list", {}))
        listing = (await receive()).message.root
        tools = listing.result["tools"]
        assert any(tool["name"] == "passbolt_status" for tool in tools)

        await send(_request(3, "ping", {}))
        assert isinstance((await receive()).message.root, t.JSONRPCResponse)
        tg.cancel_scope.cancel()
