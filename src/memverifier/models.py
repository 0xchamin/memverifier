from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from uuid import uuid4

GENESIS_HASH = "0" * 64


class Channel(StrEnum):
    HUMAN_DIRECT = "human_direct"   # Trusted channel: CLI, Web UI, direct human action
    AGENT_MCP = "agent_mcp"         # Untrusted channel: LLM tool call via MCP


class AgentCapability(StrEnum):
    MEMORY_READ = "memory:read"
    MEMORY_WRITE = "memory:write"


class TrustState(StrEnum):
    QUARANTINED = "quarantined"     # Pending review (default for tainted agent writes)
    TRUSTED = "trusted"             # Verified / human-approved for normal retrieval
    REJECTED = "rejected"           # Human rejected during review
    REVOKED = "revoked"             # Rolled back or invalidated


class Scope(StrEnum):
    PRIVATE = "private"             # Only owner_principal_id can read
    SHARED = "shared"               # Any caller in same tenant+env holding ALL required_roles


@dataclass(frozen=True)
class CallerContext:
    tenant_id: str
    principal_id: str
    channel: Channel
    environment_id: str = "default"
    agent_id: str | None = None
    roles: frozenset[str] = field(default_factory=frozenset)
    agent_capabilities: frozenset[AgentCapability] | None = None
    session_id: str = ""
    tainted: bool | None = None

    def __post_init__(self):
        for name in ("tenant_id", "environment_id", "principal_id"):
            val = getattr(self, name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if not isinstance(self.channel, Channel):
            raise TypeError(f"channel must be a Channel enum, got {self.channel!r}")

        if isinstance(self.roles, (str, bytes)):
            raise TypeError("roles must be a collection of role strings, not a bare string")
        object.__setattr__(self, "roles", frozenset(self.roles))

        if self.channel is Channel.AGENT_MCP:
            if not self.agent_id or not self.agent_id.strip():
                raise ValueError("AGENT_MCP calls must identify an agent_id")
            if self.tainted is None:
                object.__setattr__(self, "tainted", True)
            if self.agent_capabilities is None:
                caps = frozenset({AgentCapability.MEMORY_READ, AgentCapability.MEMORY_WRITE})
            else:
                if isinstance(self.agent_capabilities, (str, bytes)):
                    raise TypeError("agent_capabilities must be a collection of AgentCapability")
                caps = frozenset(AgentCapability(c) for c in self.agent_capabilities)
            object.__setattr__(self, "agent_capabilities", caps)
        else:
            if self.tainted is None:
                object.__setattr__(self, "tainted", False)
            object.__setattr__(self, "agent_capabilities", frozenset())


@dataclass(frozen=True)
class MemoryRecord:
    tenant_id: str
    environment_id: str
    owner_principal_id: str
    content: str
    trust_state: TrustState
    source_channel: Channel
    tainted: bool
    created_at: datetime
    expires_at: datetime
    id: str = field(default_factory=lambda: uuid4().hex)
    scope: Scope = Scope.PRIVATE
    required_roles: frozenset[str] = field(default_factory=frozenset)
    tags: frozenset[str] = field(default_factory=frozenset)
    source_agent_id: str | None = None
    source_session_id: str = ""
    promoted_by: str | None = None

    def __post_init__(self):
        for name in ("id", "tenant_id", "environment_id", "owner_principal_id", "content"):
            val = getattr(self, name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{name} must be a non-empty string")

        for name in ("required_roles", "tags"):
            val = getattr(self, name)
            if isinstance(val, (str, bytes)):
                raise TypeError(f"{name} must be a collection of strings, not a bare string")
            object.__setattr__(self, name, frozenset(val))

        if self.created_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("created_at and expires_at must be timezone-aware (UTC)")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be strictly after created_at")

        # Biba integrity invariant: tainted data cannot be TRUSTED without explicit promotion
        if self.tainted and self.trust_state is TrustState.TRUSTED and not self.promoted_by:
            raise ValueError("Tainted record cannot be TRUSTED without promoted_by")

        # Confidentiality invariant: SHARED records must declare explicit required_roles
        if self.scope is Scope.SHARED and not self.required_roles:
            raise ValueError("SHARED memory must specify at least one required_roles entry")
        if self.scope is Scope.PRIVATE and self.required_roles:
            raise ValueError("PRIVATE memory should not carry required_roles")


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    event_id: str
    timestamp: str
    action: str
    allowed: bool
    reason: str
    tenant_id: str
    environment_id: str
    principal_id: str
    agent_id: str | None
    channel: str
    session_id: str
    record_id: str | None
    warnings: tuple[str, ...]
    content_sha256: str | None
    prev_hash: str
    event_hash: str
