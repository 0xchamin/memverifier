from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from memverifier.models import (
    GENESIS_HASH,
    AgentCapability,
    AuditEvent,
    CallerContext,
    Channel,
    MemoryRecord,
    Scope,
    TrustState,
)
from memverifier.policy import PolicyEngine


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _compute_event_hash(payload: dict, prev_hash: str) -> str:
    canonical = json.dumps({**payload, "prev_hash": prev_hash}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class MemoryStore(Protocol):
    """Storage adapter protocol (SQLite default; swappable for Postgres/pgvector)."""

    policy: PolicyEngine

    def write(
        self,
        ctx: CallerContext,
        content: str,
        *,
        scope: Scope = Scope.PRIVATE,
        required_roles: Iterable[str] = (),
        tags: Iterable[str] = (),
        now: datetime | None = None,
    ) -> MemoryRecord: ...

    def search(
        self,
        ctx: CallerContext,
        query: str = "",
        *,
        limit: int = 10,
        now: datetime | None = None,
    ) -> list[MemoryRecord]: ...

    def search_for_agent(
        self,
        ctx: CallerContext,
        query: str = "",
        *,
        limit: int = 10,
        now: datetime | None = None,
    ) -> list[str]: ...

    def list_quarantined(self, ctx: CallerContext, *, now: datetime | None = None) -> list[MemoryRecord]: ...
    def promote(self, ctx: CallerContext, record_id: str, *, now: datetime | None = None) -> MemoryRecord: ...
    def reject(self, ctx: CallerContext, record_id: str, *, now: datetime | None = None) -> MemoryRecord: ...
    def rollback_session(self, ctx: CallerContext, session_id: str, *, now: datetime | None = None) -> list[str]: ...
    def get_audit_events(self) -> list[AuditEvent]: ...
    def verify_audit_chain(self) -> tuple[bool, str]: ...
    def close(self) -> None: ...


class SQLiteMemoryStore:
    """Thread-safe PEP backed by SQLite + FTS5 + SHA-256 hash-chained audit log."""

    def __init__(self, db_path: str | Path = ":memory:", policy: PolicyEngine | None = None):
        self.db_path = str(db_path)
        self.policy = policy or PolicyEngine()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteMemoryStore:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _init_schema(self):
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS memories (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    owner_principal_id TEXT NOT NULL,
                    content TEXT NOT NULL,
                    trust_state TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    required_roles_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    source_channel TEXT NOT NULL,
                    source_agent_id TEXT,
                    source_session_id TEXT NOT NULL,
                    tainted INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    promoted_by TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_mem_boundary
                    ON memories(tenant_id, environment_id, trust_state, expires_at);
                CREATE INDEX IF NOT EXISTS idx_mem_session
                    ON memories(tenant_id, environment_id, source_session_id);

                CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts
                    USING fts5(id UNINDEXED, content);

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    agent_id TEXT,
                    channel TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    record_id TEXT,
                    warnings_json TEXT NOT NULL,
                    content_sha256 TEXT,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
            """)

    def _append_audit(
        self,
        ctx: CallerContext,
        action: str,
        allowed: bool,
        reason: str,
        *,
        record_id: str | None = None,
        warnings: tuple[str, ...] = (),
        content_sha256: str | None = None,
        now: datetime | None = None,
    ) -> AuditEvent:
        now = now or datetime.now(timezone.utc)
        row = self._conn.execute("SELECT event_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["event_hash"] if row else GENESIS_HASH

        payload = {
            "event_id": uuid4().hex,
            "timestamp": now.isoformat(),
            "action": action,
            "allowed": bool(allowed),
            "reason": reason,
            "tenant_id": ctx.tenant_id,
            "environment_id": ctx.environment_id,
            "principal_id": ctx.principal_id,
            "agent_id": ctx.agent_id,
            "channel": str(ctx.channel),
            "session_id": ctx.session_id,
            "record_id": record_id,
            "warnings": list(warnings),
            "content_sha256": content_sha256,
        }
        event_hash = _compute_event_hash(payload, prev_hash)
        cur = self._conn.execute(
            """INSERT INTO audit_log (
                event_id, timestamp, action, allowed, reason,
                tenant_id, environment_id, principal_id, agent_id, channel,
                session_id, record_id, warnings_json, content_sha256, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                payload["event_id"], payload["timestamp"], payload["action"], int(payload["allowed"]),
                payload["reason"], payload["tenant_id"], payload["environment_id"], payload["principal_id"],
                payload["agent_id"], payload["channel"], payload["session_id"], payload["record_id"],
                json.dumps(payload["warnings"]), payload["content_sha256"], prev_hash, event_hash,
            ),
        )
        return AuditEvent(
            seq=cur.lastrowid, warnings=tuple(warnings), prev_hash=prev_hash, event_hash=event_hash,
            **{k: v for k, v in payload.items() if k != "warnings"},
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> MemoryRecord:
        return MemoryRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            environment_id=row["environment_id"],
            owner_principal_id=row["owner_principal_id"],
            content=row["content"],
            trust_state=TrustState(row["trust_state"]),
            scope=Scope(row["scope"]),
            required_roles=frozenset(json.loads(row["required_roles_json"])),
            tags=frozenset(json.loads(row["tags_json"])),
            source_channel=Channel(row["source_channel"]),
            source_agent_id=row["source_agent_id"],
            source_session_id=row["source_session_id"],
            tainted=bool(row["tainted"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
            promoted_by=row["promoted_by"],
        )

    def _count_session_writes(self, ctx: CallerContext) -> int:
        if not ctx.session_id:
            return 0
        row = self._conn.execute(
            """SELECT COUNT(*) AS n FROM memories
               WHERE tenant_id=? AND environment_id=? AND owner_principal_id=? AND source_session_id=?""",
            (ctx.tenant_id, ctx.environment_id, ctx.principal_id, ctx.session_id),
        ).fetchone()
        return row["n"]

    def _count_quarantined(self, ctx: CallerContext, now: datetime) -> int:
        row = self._conn.execute(
            """SELECT COUNT(*) AS n FROM memories
               WHERE tenant_id=? AND environment_id=? AND owner_principal_id=?
                 AND trust_state=? AND expires_at > ?""",
            (ctx.tenant_id, ctx.environment_id, ctx.principal_id, str(TrustState.QUARANTINED), now.isoformat()),
        ).fetchone()
        return row["n"]

    def write(
        self,
        ctx: CallerContext,
        content: str,
        *,
        scope: Scope = Scope.PRIVATE,
        required_roles: Iterable[str] = (),
        tags: Iterable[str] = (),
        now: datetime | None = None,
    ) -> MemoryRecord:
        now = now or datetime.now(timezone.utc)
        digest = _sha256_text(content) if isinstance(content, str) else None
        denied_err: PermissionError | None = None

        with self._tx():
            decision = self.policy.evaluate_write(
                ctx, content, scope=scope, required_roles=required_roles,
                session_write_count=self._count_session_writes(ctx),
                quarantined_count=self._count_quarantined(ctx, now),
            )
            if not decision.allowed:
                self._append_audit(ctx, "write", False, decision.reason, warnings=decision.warnings, content_sha256=digest, now=now)
                denied_err = PermissionError(decision.reason)
            else:
                rec = MemoryRecord(
                    tenant_id=ctx.tenant_id,
                    environment_id=ctx.environment_id,
                    owner_principal_id=ctx.principal_id,
                    content=content,
                    trust_state=decision.trust_state,
                    scope=scope,
                    required_roles=frozenset(required_roles),
                    tags=frozenset(tags),
                    source_channel=ctx.channel,
                    source_agent_id=ctx.agent_id,
                    source_session_id=ctx.session_id,
                    tainted=bool(ctx.tainted),
                    created_at=now,
                    expires_at=now + decision.ttl,
                    promoted_by=ctx.principal_id if (decision.trust_state is TrustState.TRUSTED and not ctx.tainted) else None,
                )
                self._conn.execute(
                    """INSERT INTO memories (
                        id, tenant_id, environment_id, owner_principal_id, content,
                        trust_state, scope, required_roles_json, tags_json,
                        source_channel, source_agent_id, source_session_id, tainted,
                        created_at, expires_at, promoted_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        rec.id, rec.tenant_id, rec.environment_id, rec.owner_principal_id, rec.content,
                        str(rec.trust_state), str(rec.scope), json.dumps(sorted(rec.required_roles)),
                        json.dumps(sorted(rec.tags)), str(rec.source_channel), rec.source_agent_id,
                        rec.source_session_id, int(rec.tainted), rec.created_at.isoformat(),
                        rec.expires_at.isoformat(), rec.promoted_by,
                    ),
                )
                self._conn.execute("INSERT INTO memories_fts (id, content) VALUES (?, ?)", (rec.id, rec.content))
                self._append_audit(
                    ctx, "write", True, decision.reason,
                    record_id=rec.id, warnings=decision.warnings, content_sha256=digest, now=now,
                )

        if denied_err:
            raise denied_err
        return rec

    def search(
        self,
        ctx: CallerContext,
        query: str = "",
        *,
        limit: int = 10,
        now: datetime | None = None,
    ) -> list[MemoryRecord]:
        now = now or datetime.now(timezone.utc)
        effective_limit = max(1, min(int(limit), self.policy.config.max_search_limit))
        denied_err: PermissionError | None = None
        allowed_recs: list[MemoryRecord] = []

        with self._tx():
            if ctx.channel is Channel.AGENT_MCP and AgentCapability.MEMORY_READ not in ctx.agent_capabilities:
                self._append_audit(ctx, "search", False, "Agent lacks memory:read capability", now=now)
                denied_err = PermissionError("Agent lacks memory:read capability")
            else:
                visible_states = (
                    (str(TrustState.TRUSTED),)
                    if (ctx.channel is Channel.AGENT_MCP and not self.policy.config.allow_agent_read_quarantined)
                    else (str(TrustState.TRUSTED), str(TrustState.QUARANTINED))
                )
                state_ph = ",".join("?" for _ in visible_states)
                tokens = re.findall(r"\w+", query)

                if tokens:
                    fts_query = " ".join(f'"{t}"' for t in tokens)
                    cur = self._conn.execute(
                        f"""SELECT m.* FROM memories m
                            JOIN memories_fts f ON m.id = f.id
                            WHERE m.tenant_id = ? AND m.environment_id = ?
                              AND m.expires_at > ?
                              AND m.trust_state IN ({state_ph})
                              AND (m.scope = ? OR m.owner_principal_id = ?)
                              AND memories_fts MATCH ?
                            ORDER BY bm25(memories_fts)""",
                        (
                            ctx.tenant_id, ctx.environment_id, now.isoformat(),
                            *visible_states, str(Scope.SHARED), ctx.principal_id, fts_query,
                        ),
                    )
                else:
                    cur = self._conn.execute(
                        f"""SELECT m.* FROM memories m
                            WHERE m.tenant_id = ? AND m.environment_id = ?
                              AND m.expires_at > ?
                              AND m.trust_state IN ({state_ph})
                              AND (m.scope = ? OR m.owner_principal_id = ?)
                            ORDER BY m.created_at DESC""",
                        (
                            ctx.tenant_id, ctx.environment_id, now.isoformat(),
                            *visible_states, str(Scope.SHARED), ctx.principal_id,
                        ),
                    )

                try:
                    for row in cur:
                        rec = self._row_to_record(row)
                        if self.policy.can_read(ctx, rec, now=now).allowed:
                            allowed_recs.append(rec)
                            if len(allowed_recs) >= effective_limit:
                                break
                finally:
                    cur.close()

                self._append_audit(ctx, "search", True, f"Returned {len(allowed_recs)} authorized record(s)", now=now)

        if denied_err:
            raise denied_err
        return allowed_recs

    def search_for_agent(
        self,
        ctx: CallerContext,
        query: str = "",
        *,
        limit: int = 10,
        now: datetime | None = None,
    ) -> list[str]:
        return [self.policy.format_for_agent(r) for r in self.search(ctx, query, limit=limit, now=now)]

    def list_quarantined(self, ctx: CallerContext, *, now: datetime | None = None) -> list[MemoryRecord]:
        now = now or datetime.now(timezone.utc)
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM memories
                   WHERE tenant_id = ? AND environment_id = ? AND trust_state = ? AND expires_at > ?
                   ORDER BY created_at ASC""",
                (ctx.tenant_id, ctx.environment_id, str(TrustState.QUARANTINED), now.isoformat()),
            ).fetchall()
        return [r for row in rows if self.policy.can_read(ctx, (r := self._row_to_record(row)), now=now).allowed]

    def list_records_for_report(
        self,
        tenant_id: str | None = None,
        environment_id: str | None = None,
    ) -> list[MemoryRecord]:
        """Return stored records (optionally scoped by tenant/env) for reporting/auditing."""
        clauses, params = [], []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if environment_id is not None:
            clauses.append("environment_id = ?")
            params.append(environment_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM memories {where} ORDER BY created_at ASC", params).fetchall()
        return [self._row_to_record(r) for r in rows]

    def promote(self, ctx: CallerContext, record_id: str, *, now: datetime | None = None) -> MemoryRecord:
        now = now or datetime.now(timezone.utc)
        err: Exception | None = None
        updated: MemoryRecord | None = None

        with self._tx():
            row = self._conn.execute("SELECT * FROM memories WHERE id = ?", (record_id,)).fetchone()
            if not row:
                self._append_audit(ctx, "promote", False, "Record not found", record_id=record_id, now=now)
                err = KeyError(f"Record not found: {record_id}")
            else:
                rec = self._row_to_record(row)
                decision = self.policy.can_promote(ctx, rec)
                if not decision.allowed:
                    self._append_audit(ctx, "promote", False, decision.reason, record_id=record_id, now=now)
                    err = PermissionError(decision.reason)
                else:
                    new_expires = (now + decision.ttl).isoformat()
                    self._conn.execute(
                        "UPDATE memories SET trust_state = ?, promoted_by = ?, expires_at = ? WHERE id = ?",
                        (str(TrustState.TRUSTED), ctx.principal_id, new_expires, record_id),
                    )
                    self._append_audit(ctx, "promote", True, decision.reason, record_id=record_id, now=now)
                    updated = self._row_to_record(
                        self._conn.execute("SELECT * FROM memories WHERE id = ?", (record_id,)).fetchone()
                    )

        if err:
            raise err
        return updated

    def reject(self, ctx: CallerContext, record_id: str, *, now: datetime | None = None) -> MemoryRecord:
        now = now or datetime.now(timezone.utc)
        err: Exception | None = None
        updated: MemoryRecord | None = None

        with self._tx():
            row = self._conn.execute("SELECT * FROM memories WHERE id = ?", (record_id,)).fetchone()
            if not row:
                self._append_audit(ctx, "reject", False, "Record not found", record_id=record_id, now=now)
                err = KeyError(f"Record not found: {record_id}")
            else:
                rec = self._row_to_record(row)
                decision = self.policy.can_promote(ctx, rec)
                if not decision.allowed:
                    self._append_audit(ctx, "reject", False, decision.reason, record_id=record_id, now=now)
                    err = PermissionError(decision.reason)
                else:
                    self._conn.execute("UPDATE memories SET trust_state = ? WHERE id = ?", (str(TrustState.REJECTED), record_id))
                    self._append_audit(ctx, "reject", True, "Rejected by human reviewer", record_id=record_id, now=now)
                    updated = self._row_to_record(
                        self._conn.execute("SELECT * FROM memories WHERE id = ?", (record_id,)).fetchone()
                    )

        if err:
            raise err
        return updated

    def rollback_session(self, ctx: CallerContext, session_id: str, *, now: datetime | None = None) -> list[str]:
        now = now or datetime.now(timezone.utc)
        err: PermissionError | None = None
        revoked_ids: list[str] = []

        with self._tx():
            if ctx.channel is not Channel.HUMAN_DIRECT:
                self._append_audit(ctx, "rollback", False, "Only HUMAN_DIRECT can roll back a session", now=now)
                err = PermissionError("Only HUMAN_DIRECT can roll back a session")
            else:
                active_states = (str(TrustState.QUARANTINED), str(TrustState.TRUSTED))
                is_admin = bool(ctx.roles & self.policy.config.admin_roles)
                if is_admin:
                    rows = self._conn.execute(
                        """SELECT id FROM memories
                           WHERE tenant_id = ? AND environment_id = ? AND source_session_id = ?
                             AND trust_state IN (?, ?)""",
                        (ctx.tenant_id, ctx.environment_id, session_id, *active_states),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """SELECT id FROM memories
                           WHERE tenant_id = ? AND environment_id = ? AND owner_principal_id = ?
                             AND source_session_id = ? AND trust_state IN (?, ?)""",
                        (ctx.tenant_id, ctx.environment_id, ctx.principal_id, session_id, *active_states),
                    ).fetchall()

                revoked_ids = [r["id"] for r in rows]
                if revoked_ids:
                    placeholders = ",".join("?" for _ in revoked_ids)
                    self._conn.execute(
                        f"UPDATE memories SET trust_state = ? WHERE id IN ({placeholders})",
                        (str(TrustState.REVOKED), *revoked_ids),
                    )
                self._append_audit(
                    ctx, "rollback", True,
                    f"Revoked {len(revoked_ids)} active record(s) from session {session_id}", now=now,
                )

        if err:
            raise err
        return revoked_ids

    def get_audit_events(self) -> list[AuditEvent]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
        return [
            AuditEvent(
                seq=r["seq"], event_id=r["event_id"], timestamp=r["timestamp"], action=r["action"],
                allowed=bool(r["allowed"]), reason=r["reason"], tenant_id=r["tenant_id"],
                environment_id=r["environment_id"], principal_id=r["principal_id"], agent_id=r["agent_id"],
                channel=r["channel"], session_id=r["session_id"], record_id=r["record_id"],
                warnings=tuple(json.loads(r["warnings_json"])), content_sha256=r["content_sha256"],
                prev_hash=r["prev_hash"], event_hash=r["event_hash"],
            )
            for r in rows
        ]

    def verify_audit_chain(self) -> tuple[bool, str]:
        events = self.get_audit_events()
        expected_prev = GENESIS_HASH
        for ev in events:
            if ev.prev_hash != expected_prev:
                return False, f"Broken chain at seq={ev.seq}: prev_hash mismatch"
            payload = {
                "event_id": ev.event_id, "timestamp": ev.timestamp, "action": ev.action,
                "allowed": ev.allowed, "reason": ev.reason, "tenant_id": ev.tenant_id,
                "environment_id": ev.environment_id, "principal_id": ev.principal_id,
                "agent_id": ev.agent_id, "channel": ev.channel, "session_id": ev.session_id,
                "record_id": ev.record_id, "warnings": list(ev.warnings),
                "content_sha256": ev.content_sha256,
            }
            if _compute_event_hash(payload, ev.prev_hash) != ev.event_hash:
                return False, f"Tampered payload at seq={ev.seq}: event_hash mismatch"
            expected_prev = ev.event_hash
        return True, f"Audit chain intact ({len(events)} events verified)"
