from __future__ import annotations

import getpass
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from memverifier.models import AgentCapability, CallerContext, Channel


class AuthenticationError(PermissionError):
    """Raised when caller credentials are missing, invalid, or fail claim checks."""


DEFAULT_SCOPE_MAP: Mapping[str, AgentCapability] = {
    "memory:read": AgentCapability.MEMORY_READ,
    "memory.read": AgentCapability.MEMORY_READ,
    "Memory.Read": AgentCapability.MEMORY_READ,
    "memory:write": AgentCapability.MEMORY_WRITE,
    "memory.write": AgentCapability.MEMORY_WRITE,
    "Memory.Write": AgentCapability.MEMORY_WRITE,
}


class LocalAuthAdapter:
    """Zero-setup auth adapter for local developer laptops (CLI + stdio MCP)."""

    def __init__(
        self,
        *,
        tenant_id: str = "local",
        environment_id: str = "local",
        principal_id: str | None = None,
        roles: Iterable[str] = (),
        default_agent_id: str = "local-mcp-agent",
    ):
        self.tenant_id = tenant_id
        self.environment_id = environment_id
        self.principal_id = principal_id or os.environ.get("MEMVERIFIER_USER") or getpass.getuser()
        self.roles = frozenset(roles)
        self.default_agent_id = default_agent_id

    def human_context(
        self,
        *,
        session_id: str = "",
        roles: Iterable[str] | None = None,
    ) -> CallerContext:
        return CallerContext(
            tenant_id=self.tenant_id,
            environment_id=self.environment_id,
            principal_id=self.principal_id,
            channel=Channel.HUMAN_DIRECT,
            roles=frozenset(self.roles if roles is None else roles),
            session_id=session_id,
            tainted=False,
        )

    def agent_context(
        self,
        *,
        agent_id: str | None = None,
        session_id: str | None = None,
        capabilities: Iterable[AgentCapability] | None = None,
        roles: Iterable[str] | None = None,
        tainted: bool = True,
    ) -> CallerContext:
        return CallerContext(
            tenant_id=self.tenant_id,
            environment_id=self.environment_id,
            principal_id=self.principal_id,
            channel=Channel.AGENT_MCP,
            agent_id=agent_id or self.default_agent_id,
            roles=frozenset(self.roles if roles is None else roles),
            agent_capabilities=None if capabilities is None else frozenset(capabilities),
            session_id=session_id if session_id is not None else f"local-{uuid4().hex[:12]}",
            tainted=tainted,
        )


@dataclass(frozen=True)
class JWTConfig:
    """OIDC / OAuth2 JWT validation configuration (provider-agnostic)."""

    issuer: str
    audience: str
    algorithms: tuple[str, ...] = ("RS256",)
    key: str | bytes | None = None
    jwks_url: str | None = None
    environment_id: str = "default"
    env_claim: str = "env"
    tenant_claim: str = "tid"
    principal_claims: tuple[str, ...] = ("oid", "sub")
    agent_claims: tuple[str, ...] = ("azp", "appid")
    roles_claim: str = "roles"
    scopes_claim: str = "scp"
    tainted_claim: str | None = None
    scope_map: Mapping[str, AgentCapability] = field(default_factory=lambda: dict(DEFAULT_SCOPE_MAP))
    leeway_seconds: int = 30

    def __post_init__(self):
        if not self.issuer or not self.issuer.strip():
            raise ValueError("issuer must be a non-empty string")
        if not self.audience or not self.audience.strip():
            raise ValueError("audience must be a non-empty string (required to prevent token passthrough)")
        if not self.algorithms:
            raise ValueError("algorithms must specify at least one pinned signing algorithm")
        for alg in self.algorithms:
            if not isinstance(alg, str) or alg.strip().lower() == "none" or not alg.strip():
                raise ValueError(f"Unsafe or invalid JWT algorithm: {alg!r}")
        if self.key is None and not self.jwks_url:
            raise ValueError("Provide either a static verification key or jwks_url")


class JWTAuthAdapter:
    """Validates OIDC/OAuth2 JWTs (Okta, Auth0, Keycloak, Entra ID, etc.) and produces immutable CallerContext objects.

    Enforces signature verification with pinned algorithms, issuer (`iss`),
    audience (`aud`, preventing token passthrough), expiration (`exp`),
    tenant (`tid`), principal (`oid`/`sub`), agent (`azp`/`appid`), and
    delegated scope-to-capability mapping (`scp`).
    """

    def __init__(self, config: JWTConfig):
        self.config = config
        self._jwk_client: Any = None

    def _get_signing_key(self, token: str, jwt_mod: Any) -> Any:
        if self.config.jwks_url:
            if self._jwk_client is None:
                self._jwk_client = jwt_mod.PyJWKClient(self.config.jwks_url)
            return self._jwk_client.get_signing_key_from_jwt(token).key
        return self.config.key

    @staticmethod
    def _first_claim(claims: Mapping[str, Any], names: tuple[str, ...]) -> str | None:
        for name in names:
            val = claims.get(name)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    @staticmethod
    def _parse_str_list(raw: Any) -> list[str]:
        if raw is None:
            return []
        if isinstance(raw, str):
            return [part for part in raw.split() if part]
        if isinstance(raw, (list, tuple, set, frozenset)):
            return [str(x).strip() for x in raw if str(x).strip()]
        raise AuthenticationError(f"Invalid claim format for roles/scopes: {type(raw).__name__}")

    def verify_bearer(
        self,
        authorization_header: str | None,
        *,
        session_id: str = "",
        channel: Channel = Channel.AGENT_MCP,
    ) -> CallerContext:
        if not authorization_header or not isinstance(authorization_header, str):
            raise AuthenticationError("Missing Authorization header")
        scheme, _, token = authorization_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthenticationError("Authorization header must use 'Bearer <token>' scheme")
        return self.verify_token(token.strip(), session_id=session_id, channel=channel)

    def verify_token(
        self,
        token: str,
        *,
        session_id: str = "",
        channel: Channel = Channel.AGENT_MCP,
    ) -> CallerContext:
        try:
            import jwt
        except ImportError as exc:
            raise ImportError("PyJWT is required for JWTAuthAdapter. Install with: pip install memverifier[jwt]") from exc

        try:
            signing_key = self._get_signing_key(token, jwt)
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=list(self.config.algorithms),
                audience=self.config.audience,
                issuer=self.config.issuer,
                leeway=self.config.leeway_seconds,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"JWT validation failed: {exc}") from exc

        tenant_id = claims.get(self.config.tenant_claim)
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise AuthenticationError(f"Token missing required tenant claim {self.config.tenant_claim!r}")

        principal_id = self._first_claim(claims, self.config.principal_claims)
        if not principal_id:
            raise AuthenticationError(f"Token missing required principal claim {self.config.principal_claims}")

        env_raw = claims.get(self.config.env_claim)
        environment_id = env_raw.strip() if isinstance(env_raw, str) and env_raw.strip() else self.config.environment_id

        roles = frozenset(self._parse_str_list(claims.get(self.config.roles_claim)))

        agent_id: str | None = None
        capabilities: frozenset[AgentCapability] | None = None
        tainted: bool | None = None

        if channel is Channel.AGENT_MCP:
            agent_id = self._first_claim(claims, self.config.agent_claims)
            if not agent_id:
                raise AuthenticationError(f"Agent token missing required agent claim {self.config.agent_claims}")

            raw_scopes = self._parse_str_list(claims.get(self.config.scopes_claim))
            # Fail closed: unknown or missing scopes yield an empty capability set (no default read/write)
            capabilities = frozenset(
                self.config.scope_map[s] for s in raw_scopes if s in self.config.scope_map
            )

            if self.config.tainted_claim and isinstance(claims.get(self.config.tainted_claim), bool):
                tainted = claims[self.config.tainted_claim]
            else:
                tainted = True  # Fail closed unless trusted host explicitly signs tainted=False
        else:
            tainted = False

        return CallerContext(
            tenant_id=tenant_id.strip(),
            environment_id=environment_id,
            principal_id=principal_id,
            channel=channel,
            agent_id=agent_id,
            roles=roles,
            agent_capabilities=capabilities,
            session_id=session_id or str(claims.get("sid") or claims.get("jti") or ""),
            tainted=tainted,
        )
