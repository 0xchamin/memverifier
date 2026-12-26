from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from memverifier.auth import LocalAuthAdapter
from memverifier.models import Scope
from memverifier.store import SQLiteMemoryStore


def _default_db_path() -> str:
    return os.environ.get("MEMVERIFIER_DB") or str(Path.home() / ".memverifier" / "memory.db")


def _csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="memverifier",
        description="Deterministic security, provenance, quarantine, and RBAC for AI agent memory.",
    )
    p.add_argument("--db", default=_default_db_path(), help="Path to SQLite database (default: ~/.memverifier/memory.db)")
    p.add_argument("--tenant", default="local", help="Tenant ID (default: local)")
    p.add_argument("--env", dest="environment", default="local", help="Environment ID (default: local)")
    p.add_argument("--user", default=None, help="Principal ID (default: current OS user)")
    p.add_argument("--roles", default="", help="Comma-separated roles for HUMAN_DIRECT context")

    sub = p.add_subparsers(dest="command", required=True)

    # write
    p_write = sub.add_parser("write", help="Write a trusted memory directly as a human")
    p_write.add_argument("content", help="Memory content text")
    p_write.add_argument("--shared", action="store_true", help="Mark memory as SHARED (requires --required-roles)")
    p_write.add_argument("--required-roles", default="", help="Comma-separated roles required to read SHARED memory")
    p_write.add_argument("--tags", default="", help="Comma-separated tags")

    # search
    p_search = sub.add_parser("search", help="Search authorized memories as a human")
    p_search.add_argument("query", nargs="?", default="", help="Search query")
    p_search.add_argument("--limit", type=int, default=10, help="Max results (default: 10)")

    # review
    p_rev = sub.add_parser("review", help="List, approve, or reject quarantined agent memories (out-of-band)")
    grp = p_rev.add_mutually_exclusive_group()
    grp.add_argument("--approve", metavar="RECORD_ID", help="Promote a quarantined record to TRUSTED")
    grp.add_argument("--reject", metavar="RECORD_ID", help="Reject a quarantined record")

    # rollback
    p_rb = sub.add_parser("rollback", help="Revoke all active memories written in a session")
    p_rb.add_argument("session_id", help="Session ID to roll back")

    # verify-audit
    sub.add_parser("verify-audit", help="Verify cryptographic SHA-256 integrity of the audit hash chain")

    # serve
    p_srv = sub.add_parser("serve", help="Run the FastMCP agent-facing memory server")
    p_srv.add_argument("--transport", choices=("stdio", "http"), default="stdio", help="MCP transport (default: stdio)")
    p_srv.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8000, help="HTTP bind port (default: 8000)")
    p_srv.add_argument("--agent-id", default="local-mcp-agent", help="Agent ID for local stdio mode")

    # report
    p_rep = sub.add_parser("report", help="Generate self-contained HTML security boundary & audit report")
    p_rep.add_argument("--out", default="memverifier-report.html", help="Output HTML file path")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    db_path = Path(args.db)
    if args.db != ":memory:":
        db_path.parent.mkdir(parents=True, exist_ok=True)

    adapter = LocalAuthAdapter(
        tenant_id=args.tenant,
        environment_id=args.environment,
        principal_id=args.user,
        roles=_csv(args.roles),
    )
    human_ctx = adapter.human_context()

    with SQLiteMemoryStore(args.db) as store:
        try:
            if args.command == "write":
                scope = Scope.SHARED if args.shared else Scope.PRIVATE
                rec = store.write(
                    human_ctx,
                    args.content,
                    scope=scope,
                    required_roles=_csv(args.required_roles),
                    tags=_csv(args.tags),
                )
                print(f"Wrote {rec.id} [{rec.trust_state}/{rec.scope}] expires={rec.expires_at.isoformat()}")
                return 0

            if args.command == "search":
                recs = store.search(human_ctx, args.query, limit=args.limit)
                if not recs:
                    print("No authorized memories found.")
                    return 0
                for r in recs:
                    print(f"[{r.trust_state}|{r.scope}] {r.id} ({r.created_at.isoformat()}): {r.content}")
                return 0

            if args.command == "review":
                if args.approve:
                    rec = store.promote(human_ctx, args.approve)
                    print(f"Approved {rec.id} -> {rec.trust_state} (promoted_by={rec.promoted_by})")
                    return 0
                if args.reject:
                    rec = store.reject(human_ctx, args.reject)
                    print(f"Rejected {rec.id} -> {rec.trust_state}")
                    return 0
                pending = store.list_quarantined(human_ctx)
                if not pending:
                    print("No quarantined memories pending review.")
                    return 0
                for r in pending:
                    print(
                        f"{r.id} | session={r.source_session_id or '-'} | agent={r.source_agent_id or '-'} "
                        f"| created={r.created_at.isoformat()}\n  {r.content}"
                    )
                return 0

            if args.command == "rollback":
                revoked = store.rollback_session(human_ctx, args.session_id)
                print(f"Rolled back session {args.session_id!r}: revoked {len(revoked)} active record(s).")
                return 0

            if args.command == "verify-audit":
                ok, msg = store.verify_audit_chain()
                print(("OK: " if ok else "TAMPERED: ") + msg)
                return 0 if ok else 1

            if args.command == "serve":
                from memverifier.mcp_server import create_fastmcp_server

                mcp = create_fastmcp_server(store, local_auth=adapter, agent_id=args.agent_id)
                if args.transport == "stdio":
                    mcp.run(transport="stdio")
                else:
                    mcp.run(transport="http", host=args.host, port=args.port)
                return 0

            if args.command == "report":
                from memverifier.report import generate_html_report

                html = generate_html_report(store)
                out_path = Path(args.out)
                out_path.write_text(html, encoding="utf-8")
                print(f"Wrote security boundary report to {out_path}")
                return 0

        except (PermissionError, KeyError, ValueError, ImportError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
