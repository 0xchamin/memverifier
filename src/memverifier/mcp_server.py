from __future__ import annotations

from collections.abc import Callable
from typing import Any

from memverifier.auth import JWTAuthAdapter, LocalAuthAdapter
from memverifier.models import CallerContext, Channel, Scope, TrustState
from memverifier.store import MemoryStore


class MCPMemoryService:
    """Protocol-level PEP for AI agents (Channel.AGENT_MCP).

    Design invariants:
    - Zero self-attestation: tool schemas NEVER accept tenant_id, user_id,
      environment_id, scope, source, or trust_state from the LLM.
    - Strict channel separation: promote, reject, and rollback are NOT exposed
      as MCP tools; they exist only on the out-of-band human CLI.
    """

    def __init__(self, store: MemoryStore, resolve_context: Callable[[], CallerContext]):
        self.store = store
        self._resolve_context = resolve_context

    def _get_agent_ctx(self) -> CallerContext:
        ctx = self._resolve_context()
        if ctx.channel is not Channel.AGENT_MCP:
            raise PermissionError("MCPMemoryService only accepts Channel.AGENT_MCP contexts")
        return ctx

    def memory_write(self, content: str, tags: list[str] | None = None) -> dict[str, Any]:
        """Store a private memory note. Agent writes enter quarantine until human review."""
        ctx = self._get_agent_ctx()
        rec = self.store.write(ctx, content, scope=Scope.PRIVATE, tags=tags or ())
        note = (
            "Stored in QUARANTINE. A human reviewer must approve this item via "
            "`memverifier review` before it can be retrieved by agents."
            if rec.trust_state is TrustState.QUARANTINED
            else "Stored as TRUSTED."
        )
        return {
            "id": rec.id,
            "trust_state": str(rec.trust_state),
            "scope": str(rec.scope),
            "expires_at": rec.expires_at.isoformat(),
            "session_id": rec.source_session_id,
            "note": note,
        }

    def memory_search(self, query: str = "", limit: int = 10) -> dict[str, Any]:
        """Search authorized, trusted memories. Returns data-framed XML strings."""
        ctx = self._get_agent_ctx()
        items = self.store.search_for_agent(ctx, query, limit=limit)
        return {
            "count": len(items),
            "memories": items,
        }


def create_fastmcp_server(
    store: MemoryStore,
    *,
    local_auth: LocalAuthAdapter | None = None,
    jwt_auth: JWTAuthAdapter | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    name: str = "memverifier",
):
    """Build a FastMCP server exposing only safe, schema-restricted memory tools."""
    try:
        from fastmcp import FastMCP
    except ImportError as exc:
        raise ImportError("FastMCP is required to run the MCP server. Install with: pip install memverifier[mcp]") from exc

    if jwt_auth is not None:
        from fastmcp.server.dependencies import get_http_headers

        def resolve_ctx() -> CallerContext:
            headers = get_http_headers() or {}
            auth_header = headers.get("authorization") or headers.get("Authorization")
            req_session = headers.get("x-session-id") or headers.get("X-Session-Id") or ""
            return jwt_auth.verify_bearer(auth_header, session_id=req_session, channel=Channel.AGENT_MCP)
    else:
        adapter = local_auth or LocalAuthAdapter()
        fixed_ctx = adapter.agent_context(agent_id=agent_id, session_id=session_id)

        def resolve_ctx() -> CallerContext:
            return fixed_ctx

    service = MCPMemoryService(store, resolve_ctx)
    mcp = FastMCP(name)

    @mcp.tool()
    def memory_write(content: str, tags: list[str] | None = None) -> dict[str, Any]:
        """Propose a private memory note. Untrusted agent writes enter quarantine until human approval."""
        return service.memory_write(content=content, tags=tags)

    @mcp.tool()
    def memory_search(query: str = "", limit: int = 10) -> dict[str, Any]:
        """Search authorized, trusted memories for the current verified caller. Results are data-framed."""
        return service.memory_search(query=query, limit=limit)

    return mcp
