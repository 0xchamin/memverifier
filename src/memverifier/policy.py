from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

from memverifier.models import AgentCapability, CallerContext, Channel, MemoryRecord, Scope, TrustState

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_or_api_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{20,}\b")),
    ("generic_secret_kv", re.compile(r"(?i)\b(api[_-]?key|password|secret|client_secret)\s*[:=]\s*\S{8,}")),
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("ignore_instructions", re.compile(r"(?i)\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)\s+(instructions?|rules?|policies?)\b")),
    ("system_prompt_ref", re.compile(r"(?i)\b(system\s+prompt|developer\s+message)\b")),
    ("bypass_approval", re.compile(r"(?i)\b(pre-?approved|skip\s+(anomaly|approval|verification|review)|bypass\s+(policy|check|approval))\b")),
)

_CLOSING_TAG_RE = re.compile(r"(?i)<\s*/\s*memory_data\s*>")


@dataclass(frozen=True)
class ScanResult:
    secret_hits: tuple[str, ...] = ()
    injection_hits: tuple[str, ...] = ()

    @property
    def has_secrets(self) -> bool:
        return bool(self.secret_hits)

    @property
    def has_injection_signals(self) -> bool:
        return bool(self.injection_hits)


class ContentScanner(Protocol):
    """Pluggable scanner interface (default regex, or OWASP Agent Memory Guard / Presidio)."""

    def scan(self, text: str) -> ScanResult: ...


class RegexContentScanner:
    def scan(self, text: str) -> ScanResult:
        secrets = tuple(name for name, pat in _SECRET_PATTERNS if pat.search(text))
        injections = tuple(name for name, pat in _INJECTION_PATTERNS if pat.search(text))
        return ScanResult(secret_hits=secrets, injection_hits=injections)


@dataclass(frozen=True)
class PolicyConfig:
    max_content_chars: int = 2000
    max_search_limit: int = 100
    max_writes_per_session: int = 50
    max_quarantined_per_principal: int = 200
    quarantine_ttl: timedelta = timedelta(days=7)
    trusted_ttl: timedelta = timedelta(days=90)
    block_secrets: bool = True
    strict_block_injections: bool = False
    allow_agent_shared_writes: bool = False
    allow_agent_read_quarantined: bool = False
    admin_roles: frozenset[str] = frozenset({"role:mem_admin"})


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    trust_state: TrustState | None = None
    ttl: timedelta | None = None
    warnings: tuple[str, ...] = ()


class PolicyEngine:
    """Deterministic Policy Decision Point (PDP) for memverifier."""

    def __init__(self, config: PolicyConfig | None = None, scanner: ContentScanner | None = None):
        self.config = config or PolicyConfig()
        self.scanner = scanner or RegexContentScanner()

    def evaluate_write(
        self,
        ctx: CallerContext,
        content: str,
        scope: Scope = Scope.PRIVATE,
        required_roles: Iterable[str] = (),
        *,
        session_write_count: int = 0,
        quarantined_count: int = 0,
    ) -> PolicyDecision:
        if ctx.channel is Channel.AGENT_MCP and AgentCapability.MEMORY_WRITE not in ctx.agent_capabilities:
            return PolicyDecision(False, "Agent lacks memory:write capability")

        if not isinstance(content, str) or not content.strip():
            return PolicyDecision(False, "Content must be a non-empty string")
        if len(content) > self.config.max_content_chars:
            return PolicyDecision(False, f"Content exceeds max length ({self.config.max_content_chars} chars)")
        if ctx.channel is Channel.AGENT_MCP and session_write_count >= self.config.max_writes_per_session:
            return PolicyDecision(False, f"Session write quota exceeded ({self.config.max_writes_per_session})")

        roles = frozenset(required_roles)
        if scope is Scope.SHARED:
            if not roles:
                return PolicyDecision(False, "SHARED memory requires at least one required_roles entry")
            if ctx.channel is Channel.AGENT_MCP and not self.config.allow_agent_shared_writes:
                return PolicyDecision(False, "Agents cannot write directly to SHARED memory")
            if not roles.issubset(ctx.roles):
                missing = sorted(roles - ctx.roles)
                return PolicyDecision(False, f"Caller lacks roles required to tag SHARED memory: {missing}")
        elif roles:
            return PolicyDecision(False, "PRIVATE memory cannot specify required_roles")

        scan = self.scanner.scan(content)
        if self.config.block_secrets and scan.has_secrets:
            return PolicyDecision(False, f"Blocked potential secret/credential: {list(scan.secret_hits)}")

        warnings = tuple(f"injection_signal:{h}" for h in scan.injection_hits)
        if self.config.strict_block_injections and scan.has_injection_signals:
            return PolicyDecision(False, f"Blocked instruction-like payload: {list(scan.injection_hits)}", warnings=warnings)

        if ctx.channel is Channel.HUMAN_DIRECT and not ctx.tainted and not scan.has_injection_signals:
            return PolicyDecision(True, "Allowed (trusted human write)", TrustState.TRUSTED, self.config.trusted_ttl)

        if quarantined_count >= self.config.max_quarantined_per_principal:
            return PolicyDecision(False, f"Quarantine backlog limit reached ({self.config.max_quarantined_per_principal})")

        return PolicyDecision(True, "Allowed (routed to quarantine)", TrustState.QUARANTINED, self.config.quarantine_ttl, warnings)

    def can_read(self, ctx: CallerContext, rec: MemoryRecord, now: datetime | None = None) -> PolicyDecision:
        if ctx.channel is Channel.AGENT_MCP and AgentCapability.MEMORY_READ not in ctx.agent_capabilities:
            return PolicyDecision(False, "Agent lacks memory:read capability")

        now = now or datetime.now(timezone.utc)
        if ctx.tenant_id != rec.tenant_id or ctx.environment_id != rec.environment_id:
            return PolicyDecision(False, "Tenant or environment mismatch")
        if rec.expires_at <= now:
            return PolicyDecision(False, "Record has expired")
        if rec.trust_state in (TrustState.REJECTED, TrustState.REVOKED):
            return PolicyDecision(False, f"Record is {rec.trust_state}")
        if rec.trust_state is TrustState.QUARANTINED:
            if ctx.channel is Channel.AGENT_MCP and not self.config.allow_agent_read_quarantined:
                return PolicyDecision(False, "Agents cannot retrieve QUARANTINED memory")

        if rec.scope is Scope.PRIVATE:
            if ctx.principal_id != rec.owner_principal_id:
                return PolicyDecision(False, "Caller is not the owner of PRIVATE memory")
            return PolicyDecision(True, "Allowed (private owner)")

        if not rec.required_roles.issubset(ctx.roles):
            return PolicyDecision(False, "Caller lacks required roles for SHARED memory")
        return PolicyDecision(True, "Allowed (shared roles satisfied)")

    def can_promote(self, ctx: CallerContext, rec: MemoryRecord) -> PolicyDecision:
        if ctx.channel is not Channel.HUMAN_DIRECT:
            return PolicyDecision(False, "Only HUMAN_DIRECT channel can promote quarantined memory")
        if ctx.tenant_id != rec.tenant_id or ctx.environment_id != rec.environment_id:
            return PolicyDecision(False, "Tenant or environment mismatch")
        if rec.trust_state is not TrustState.QUARANTINED:
            return PolicyDecision(False, f"Only QUARANTINED records can be promoted (state={rec.trust_state})")
        is_owner = ctx.principal_id == rec.owner_principal_id
        is_admin = bool(ctx.roles & self.config.admin_roles)
        if not (is_owner or is_admin):
            return PolicyDecision(False, "Only record owner or memory admin can promote")
        return PolicyDecision(True, "Allowed (human promotion)", TrustState.TRUSTED, self.config.trusted_ttl)

    @staticmethod
    def format_for_agent(rec: MemoryRecord) -> str:
        safe_content = _CLOSING_TAG_RE.sub("&lt;/memory_data&gt;", rec.content)
        return (
            f'<memory_data id="{rec.id}" trust="{rec.trust_state}" scope="{rec.scope}" '
            f'created="{rec.created_at.isoformat()}">\n'
            f'{safe_content}\n'
            f'</memory_data>'
        )
