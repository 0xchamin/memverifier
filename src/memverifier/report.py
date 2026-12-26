from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from html import escape

from memverifier.models import (
    GENESIS_HASH,
    AuditEvent,
    CallerContext,
    Channel,
    MemoryRecord,
    TrustState,
)
from memverifier.store import SQLiteMemoryStore, _compute_event_hash


def _esc(val: object) -> str:
    return escape("" if val is None else str(val), quote=True)


def _short_hash(h: str | None) -> str:
    if not h:
        return "-"
    if h == GENESIS_HASH:
        return "GENESIS(0000…)"
    return h[:10] + "…"


def _redacted_preview(rec: MemoryRecord, include_content: bool) -> str:
    digest = hashlib.sha256(rec.content.encode("utf-8")).hexdigest()[:10]
    if not include_content:
        return f"[redacted · {len(rec.content)} chars · sha256:{digest}]"
    snippet = rec.content if len(rec.content) <= 90 else rec.content[:87] + "..."
    return snippet


def _find_tampered_seqs(events: Sequence[AuditEvent]) -> set[int]:
    bad: set[int] = set()
    expected_prev = GENESIS_HASH
    for ev in events:
        payload = {
            "event_id": ev.event_id,
            "timestamp": ev.timestamp,
            "action": ev.action,
            "allowed": ev.allowed,
            "reason": ev.reason,
            "tenant_id": ev.tenant_id,
            "environment_id": ev.environment_id,
            "principal_id": ev.principal_id,
            "agent_id": ev.agent_id,
            "channel": ev.channel,
            "session_id": ev.session_id,
            "record_id": ev.record_id,
            "warnings": list(ev.warnings),
            "content_sha256": ev.content_sha256,
        }
        computed = _compute_event_hash(payload, ev.prev_hash)
        if ev.prev_hash != expected_prev or computed != ev.event_hash:
            bad.add(ev.seq)
        expected_prev = ev.event_hash
    return bad


def _infer_principals(records: Sequence[MemoryRecord], events: Sequence[AuditEvent]) -> list[CallerContext]:
    seen: dict[tuple, CallerContext] = {}
    for ev in events:
        key = (ev.tenant_id, ev.environment_id, ev.principal_id, ev.channel, ev.agent_id)
        if key in seen:
            continue
        ch = Channel(ev.channel)
        if ch is Channel.AGENT_MCP and not ev.agent_id:
            continue
        seen[key] = CallerContext(
            tenant_id=ev.tenant_id,
            environment_id=ev.environment_id,
            principal_id=ev.principal_id,
            channel=ch,
            agent_id=ev.agent_id,
        )
    for rec in records:
        key = (rec.tenant_id, rec.environment_id, rec.owner_principal_id, str(Channel.HUMAN_DIRECT), None)
        if key not in seen:
            seen[key] = CallerContext(
                tenant_id=rec.tenant_id,
                environment_id=rec.environment_id,
                principal_id=rec.owner_principal_id,
                channel=Channel.HUMAN_DIRECT,
                roles=rec.required_roles,
            )
    # Add a synthetic cross-tenant probe to visually demonstrate hard tenant isolation
    if records or events:
        seen[("__probe_other_tenant__", "prod", "external-user", str(Channel.AGENT_MCP), "external-agent")] = CallerContext(
            tenant_id="other-tenant",
            environment_id="prod",
            principal_id="external-user",
            channel=Channel.AGENT_MCP,
            agent_id="external-agent",
        )
    return list(seen.values())[:12]


def _stride_dfd_svg() -> str:
    return """
<svg viewBox="0 0 920 330" width="100%" role="img" aria-label="STRIDE Data Flow Diagram with Trust Boundaries"
     style="background:#0f172a;border-radius:10px;border:1px solid #334155;">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
    </marker>
    <marker id="arrow-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399"/>
    </marker>
    <marker id="arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24"/>
    </marker>
  </defs>

  <!-- Trust Boundary 1: Untrusted External & LLM Zone -->
  <rect x="14" y="18" width="246" height="170" rx="10" fill="rgba(239,68,68,0.06)" stroke="#ef4444" stroke-width="2" stroke-dasharray="7 5"/>
  <text x="26" y="38" fill="#f87171" font-size="11" font-weight="700" font-family="monospace">TB1: UNTRUSTED / INJECTABLE ZONE</text>

  <!-- External Data -->
  <rect x="28" y="52" width="102" height="48" rx="4" fill="#1e293b" stroke="#f87171" stroke-width="1.5"/>
  <text x="79" y="72" text-anchor="middle" fill="#fecaca" font-size="11" font-weight="600" font-family="sans-serif">External Data</text>
  <text x="79" y="88" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">Invoices / Docs</text>

  <!-- LLM Agent -->
  <rect x="148" y="52" width="98" height="48" rx="22" fill="#1e293b" stroke="#fbbf24" stroke-width="1.5"/>
  <text x="197" y="72" text-anchor="middle" fill="#fde68a" font-size="11" font-weight="600" font-family="sans-serif">LLM Agent</text>
  <text x="197" y="88" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">AGENT_MCP</text>

  <line x1="130" y1="76" x2="146" y2="76" stroke="#fbbf24" stroke-width="1.5" marker-end="url(#arrow-amber)"/>

  <!-- Threat callout -->
  <text x="28" y="128" fill="#fca5a5" font-size="10" font-family="monospace">STRIDE: Tampering / ASI06</text>
  <text x="28" y="144" fill="#cbd5e1" font-size="10" font-family="sans-serif">Tool args treated as untrusted</text>
  <text x="28" y="159" fill="#cbd5e1" font-size="10" font-family="sans-serif">(zero self-attestation)</text>

  <!-- Human Out-of-Band Zone -->
  <rect x="14" y="206" width="246" height="106" rx="10" fill="rgba(16,185,129,0.06)" stroke="#10b981" stroke-width="2" stroke-dasharray="7 5"/>
  <text x="26" y="226" fill="#34d399" font-size="11" font-weight="700" font-family="monospace">TB2: OUT-OF-BAND HUMAN CHANNEL</text>

  <rect x="36" y="242" width="198" height="52" rx="4" fill="#1e293b" stroke="#34d399" stroke-width="1.5"/>
  <text x="135" y="264" text-anchor="middle" fill="#a7f3d0" font-size="11.5" font-weight="600" font-family="sans-serif">Human Reviewer / Admin</text>
  <text x="135" y="281" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">HUMAN_DIRECT (CLI / UI)</text>

  <!-- Trust Boundary 3: Deterministic memverifier Core -->
  <rect x="288" y="18" width="618" height="294" rx="10" fill="rgba(56,189,248,0.05)" stroke="#38bdf8" stroke-width="2" stroke-dasharray="7 5"/>
  <text x="302" y="38" fill="#38bdf8" font-size="11" font-weight="700" font-family="monospace">TB3: DETERMINISTIC MEMVERIFIER CORE (ZERO-LLM-KEY ENFORCEMENT)</text>

  <!-- Auth Adapter -->
  <rect x="308" y="56" width="142" height="58" rx="8" fill="#1e293b" stroke="#60a5fa" stroke-width="1.5"/>
  <text x="379" y="76" text-anchor="middle" fill="#bfdbfe" font-size="11" font-weight="600" font-family="sans-serif">Auth Adapter</text>
  <text x="379" y="92" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">JWT(iss,aud,tid,azp)</text>
  <text x="379" y="105" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">or LocalAdapter</text>

  <!-- FastMCP PEP -->
  <rect x="308" y="138" width="142" height="56" rx="8" fill="#1e293b" stroke="#fbbf24" stroke-width="1.5"/>
  <text x="379" y="160" text-anchor="middle" fill="#fde68a" font-size="11" font-weight="600" font-family="sans-serif">FastMCP PEP</text>
  <text x="379" y="176" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">write / search only</text>

  <!-- Human CLI PEP -->
  <rect x="308" y="238" width="142" height="56" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.5"/>
  <text x="379" y="260" text-anchor="middle" fill="#a7f3d0" font-size="11" font-weight="600" font-family="sans-serif">Human CLI PEP</text>
  <text x="379" y="276" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="monospace">review / rollback</text>

  <!-- PolicyEngine PDP -->
  <rect x="492" y="128" width="166" height="84" rx="10" fill="#172554" stroke="#38bdf8" stroke-width="2"/>
  <text x="575" y="150" text-anchor="middle" fill="#e0f2fe" font-size="12" font-weight="700" font-family="sans-serif">PolicyEngine (PDP)</text>
  <text x="575" y="168" text-anchor="middle" fill="#93c5fd" font-size="9.5" font-family="monospace">Biba Quarantine + SoD</text>
  <text x="575" y="182" text-anchor="middle" fill="#93c5fd" font-size="9.5" font-family="monospace">Retrieval RBAC (AND)</text>
  <text x="575" y="196" text-anchor="middle" fill="#93c5fd" font-size="9.5" font-family="monospace">Secrets / Quotas / Frame</text>

  <!-- SQLite Data Store -->
  <path d="M 706 100 L 882 100 M 706 176 L 882 176" stroke="#a78bfa" stroke-width="2"/>
  <rect x="706" y="100" width="176" height="76" fill="rgba(167,139,250,0.08)" stroke="none"/>
  <text x="794" y="122" text-anchor="middle" fill="#ddd6fe" font-size="11.5" font-weight="700" font-family="sans-serif">SQLite + FTS5 Store</text>
  <text x="794" y="140" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">tenant + env pre-filter</text>
  <text x="794" y="155" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">QUARANTINED | TRUSTED</text>
  <text x="794" y="169" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">REJECTED | REVOKED</text>

  <!-- Audit Chain Store -->
  <path d="M 706 212 L 882 212 M 706 280 L 882 280" stroke="#34d399" stroke-width="2"/>
  <rect x="706" y="212" width="176" height="68" fill="rgba(52,211,153,0.08)" stroke="none"/>
  <text x="794" y="234" text-anchor="middle" fill="#a7f3d0" font-size="11.5" font-weight="700" font-family="sans-serif">Audit Hash Chain</text>
  <text x="794" y="252" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">SHA-256(event + prev)</text>
  <text x="794" y="267" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">Redacted (digest only)</text>

  <!-- Arrows: Agent MUST cross Auth Adapter before FastMCP PEP -->
  <line x1="246" y1="78" x2="305" y2="78" stroke="#fbbf24" stroke-width="1.8" marker-end="url(#arrow-amber)"/>
  <line x1="379" y1="114" x2="379" y2="135" stroke="#60a5fa" stroke-width="1.8" marker-end="url(#arrow)"/>
  <line x1="234" y1="266" x2="305" y2="266" stroke="#34d399" stroke-width="1.8" marker-end="url(#arrow-green)"/>
  <line x1="450" y1="166" x2="489" y2="166" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#arrow)"/>
  <line x1="450" y1="266" x2="540" y2="214" stroke="#34d399" stroke-width="1.6" marker-end="url(#arrow-green)"/>
  <line x1="658" y1="154" x2="703" y2="140" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#arrow)"/>
  <line x1="658" y1="190" x2="703" y2="240" stroke="#34d399" stroke-width="1.6" marker-end="url(#arrow-green)"/>
</svg>
"""


def generate_html_report(
    store: SQLiteMemoryStore,
    *,
    principals: Sequence[CallerContext] | None = None,
    tenant_id: str | None = None,
    environment_id: str | None = None,
    include_content: bool = False,
    title: str = "memverifier — Security Boundary & Audit Report",
    now: datetime | None = None,
) -> str:
    """Render a self-contained HTML threat-modeling & security boundary report.

    Privacy-by-design: memory content is redacted to length + SHA-256 digest
    unless `include_content=True` is explicitly requested for local debugging.
    """
    now = now or datetime.now(timezone.utc)
    records = store.list_records_for_report(tenant_id=tenant_id, environment_id=environment_id)
    events = store.get_audit_events()
    if tenant_id is not None:
        events = [e for e in events if e.tenant_id == tenant_id]
    if environment_id is not None:
        events = [e for e in events if e.environment_id == environment_id]

    chain_ok, chain_msg = store.verify_audit_chain()
    tampered_seqs = _find_tampered_seqs(store.get_audit_events())

    # Funnel & summary stats
    state_counts = Counter(r.trust_state for r in records)
    blocked_writes = sum(1 for e in events if e.action == "write" and not e.allowed)
    denied_total = sum(1 for e in events if not e.allowed)
    warning_events = sum(1 for e in events if e.warnings)
    agent_direct_trusted = sum(
        1 for r in records
        if r.source_channel is Channel.AGENT_MCP and r.trust_state is TrustState.TRUSTED and not r.promoted_by
    )
    trusted_human_direct = sum(
        1 for r in records
        if r.trust_state is TrustState.TRUSTED and r.source_channel is Channel.HUMAN_DIRECT and not r.tainted
    )
    trusted_promoted = sum(
        1 for r in records
        if r.trust_state is TrustState.TRUSTED and (r.source_channel is Channel.AGENT_MCP or r.tainted)
    )
    boundaries = sorted({f"{r.tenant_id}/{r.environment_id}" for r in records} | {f"{e.tenant_id}/{e.environment_id}" for e in events})

    # Principal x Memory live PDP matrix
    matrix_principals = list(principals) if principals is not None else _infer_principals(records, events)
    matrix_records = records[:12]

    header_cols = []
    for r in matrix_records:
        roles_str = ", ".join(sorted(r.required_roles)) if r.required_roles else "owner-only"
        header_cols.append(
            f'<th title="{_esc(_redacted_preview(r, include_content))}">'
            f'<div class="mono">{_esc(r.id[:8])}</div>'
            f'<div class="sub">{_esc(r.tenant_id)}/{_esc(r.environment_id)}</div>'
            f'<div class="badge state-{_esc(r.trust_state)}">{_esc(r.trust_state)}</div>'
            f'<div class="sub">{_esc(r.scope)} ({_esc(roles_str)})</div>'
            f'</th>'
        )

    matrix_rows = []
    for ctx in matrix_principals:
        role_txt = ", ".join(sorted(ctx.roles)) if ctx.roles else "no roles"
        cap_txt = ", ".join(sorted(ctx.agent_capabilities)) if ctx.agent_capabilities else "human"
        w_dec = store.policy.evaluate_write(ctx, "Capability probe note")
        if not w_dec.allowed:
            w_cell = f'<td class="cell-deny" title="{_esc(w_dec.reason)}"><strong>DENY</strong><div class="reason">{_esc(w_dec.reason)}</div></td>'
        elif w_dec.trust_state is TrustState.QUARANTINED:
            w_cell = f'<td class="cell-warn" title="{_esc(w_dec.reason)}"><strong>QUARANTINE</strong><div class="reason">{_esc(w_dec.reason)}</div></td>'
        else:
            w_cell = f'<td class="cell-allow" title="{_esc(w_dec.reason)}"><strong>TRUSTED</strong><div class="reason">{_esc(w_dec.reason)}</div></td>'

        cells = [w_cell]
        for r in matrix_records:
            dec = store.policy.can_read(ctx, r, now=now)
            cls = "cell-allow" if dec.allowed else "cell-deny"
            lbl = "ALLOW" if dec.allowed else "DENY"
            cells.append(f'<td class="{cls}" title="{_esc(dec.reason)}"><strong>{lbl}</strong><div class="reason">{_esc(dec.reason)}</div></td>')
        matrix_rows.append(
            f'<tr>'
            f'<th class="row-hdr">'
            f'<div><strong>{_esc(ctx.principal_id)}</strong> <span class="badge ch-{_esc(ctx.channel)}">{_esc(ctx.channel)}</span></div>'
            f'<div class="sub">{_esc(ctx.tenant_id)}/{_esc(ctx.environment_id)}'
            f'{(" · agent=" + _esc(ctx.agent_id)) if ctx.agent_id else ""}</div>'
            f'<div class="sub">roles: {_esc(role_txt)} · caps: {_esc(cap_txt)}</div>'
            f'</th>'
            f'{"".join(cells)}'
            f'</tr>'
        )

    # Audit timeline rows
    audit_rows = []
    for ev in events:
        is_bad = ev.seq in tampered_seqs
        row_cls = "row-tampered" if is_bad else ("row-deny" if not ev.allowed else "")
        badge = '<span class="badge bad">TAMPERED</span>' if is_bad else (
            '<span class="badge ok">ALLOW</span>' if ev.allowed else '<span class="badge deny">DENY</span>'
        )
        warn_html = " ".join(f'<span class="badge warn">{_esc(w)}</span>' for w in ev.warnings) or "-"
        audit_rows.append(
            f'<tr class="{row_cls}">'
            f'<td class="mono">#{ev.seq}</td>'
            f'<td class="mono">{_esc(ev.timestamp[:19])}Z</td>'
            f'<td class="mono">{_esc(ev.action)}</td>'
            f'<td>{badge}</td>'
            f'<td><span class="badge ch-{_esc(ev.channel)}">{_esc(ev.channel)}</span></td>'
            f'<td class="mono">{_esc(ev.tenant_id)}/{_esc(ev.environment_id)}</td>'
            f'<td class="mono">{_esc(ev.principal_id)}{(" / " + _esc(ev.agent_id)) if ev.agent_id else ""}</td>'
            f'<td>{_esc(ev.reason)}</td>'
            f'<td>{warn_html}</td>'
            f'<td class="mono">{_esc(_short_hash(ev.prev_hash))} &rarr; {_esc(_short_hash(ev.event_hash))}</td>'
            f'</tr>'
        )

    # Record inventory table (redacted by default)
    record_rows = []
    for r in records:
        record_rows.append(
            f'<tr>'
            f'<td class="mono">{_esc(r.id[:10])}</td>'
            f'<td class="mono">{_esc(r.tenant_id)}/{_esc(r.environment_id)}</td>'
            f'<td class="mono">{_esc(r.owner_principal_id)}</td>'
            f'<td><span class="badge state-{_esc(r.trust_state)}">{_esc(r.trust_state)}</span></td>'
            f'<td class="mono">{_esc(r.scope)}{(" " + _esc(sorted(r.required_roles))) if r.required_roles else ""}</td>'
            f'<td class="mono">{_esc(r.source_channel)}{("/" + _esc(r.source_agent_id)) if r.source_agent_id else ""}</td>'
            f'<td class="mono">{_esc(r.promoted_by or "-")}</td>'
            f'<td class="mono">{_esc(r.source_session_id or "-")}</td>'
            f'<td>{_esc(_redacted_preview(r, include_content))}</td>'
            f'</tr>'
        )

    chain_banner_cls = "banner-ok" if chain_ok else "banner-bad"
    chain_banner_txt = f"INTEGRITY OK — {chain_msg}" if chain_ok else f"AUDIT CHAIN TAMPERED — {chain_msg}"
    biba_ok = agent_direct_trusted == 0
    biba_status = "0 unpromoted agent writes in TRUSTED (Biba invariant holds)" if biba_ok else f"VIOLATION: {agent_direct_trusted} unpromoted agent records!"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_esc(title)}</title>
<style>
  .mv-report {{
    --bg: #0b1120; --panel: #111827; --border: #1f2937; --text: #e5e7eb; --muted: #9ca3af;
    --green: #10b981; --red: #ef4444; --amber: #f59e0b; --blue: #38bdf8; --purple: #a78bfa;
    background: var(--bg); color: var(--text); padding: 24px; border-radius: 10px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.45;
  }}
  .mv-report *, .mv-report *::before, .mv-report *::after {{ box-sizing: border-box; }}
  .mv-report .wrap {{ max-width: 1280px; margin: 0 auto; }}
  .mv-report h1 {{ margin: 0 0 6px 0; font-size: 22px; color: #f8fafc; }}
  .mv-report h2 {{ margin: 28px 0 12px 0; font-size: 16px; color: #f8fafc; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  .mv-report .meta {{ color: var(--muted); font-size: 12.5px; margin-bottom: 16px; }}
  .mv-report .banner {{ padding: 12px 16px; border-radius: 8px; font-weight: 600; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }}
  .mv-report .banner-ok {{ background: rgba(16,185,129,0.12); border: 1px solid var(--green); color: #6ee7b7; }}
  .mv-report .banner-bad {{ background: rgba(239,68,68,0.18); border: 1px solid var(--red); color: #fca5a5; }}
  .mv-report .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .mv-report .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
  .mv-report .kpi .val {{ font-size: 22px; font-weight: 700; color: #f8fafc; }}
  .mv-report .kpi .lbl {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .mv-report .funnel {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; margin-top: 10px; }}
  .mv-report .stage {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px; text-align: center; }}
  .mv-report .stage .num {{ font-size: 24px; font-weight: 700; }}
  .mv-report .stage .name {{ font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); margin-top: 4px; }}
  .mv-report .scroll {{ overflow-x: auto; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; }}
  .mv-report table {{ width: 100%; border-collapse: collapse; font-size: 12px; color: var(--text); }}
  .mv-report th, .mv-report td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); border-right: 1px solid var(--border); text-align: left; vertical-align: top; }}
  .mv-report th {{ background: #162033; color: #cbd5e1; font-weight: 600; }}
  .mv-report .row-hdr {{ min-width: 220px; background: #131c2e; }}
  .mv-report .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }}
  .mv-report .sub {{ font-size: 10.5px; color: var(--muted); font-weight: 400; margin-top: 2px; }}
  .mv-report .badge {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10.5px; font-weight: 600; font-family: ui-monospace, monospace; }}
  .mv-report .badge.ok {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
  .mv-report .badge.deny, .mv-report .badge.bad {{ background: rgba(239,68,68,0.22); color: #fca5a5; }}
  .mv-report .badge.warn {{ background: rgba(245,158,11,0.22); color: #fcd34d; }}
  .mv-report .badge.ch-human_direct {{ background: rgba(16,185,129,0.18); color: #6ee7b7; }}
  .mv-report .badge.ch-agent_mcp {{ background: rgba(245,158,11,0.18); color: #fde68a; }}
  .mv-report .badge.state-trusted {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
  .mv-report .badge.state-quarantined {{ background: rgba(245,158,11,0.22); color: #fcd34d; }}
  .mv-report .badge.state-rejected {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .mv-report .badge.state-revoked {{ background: rgba(148,163,184,0.2); color: #cbd5e1; }}
  .mv-report .cell-allow {{ background: rgba(16,185,129,0.12); color: #6ee7b7; min-width: 130px; }}
  .mv-report .cell-warn {{ background: rgba(245,158,11,0.12); color: #fcd34d; min-width: 140px; }}
  .mv-report .cell-deny {{ background: rgba(239,68,68,0.10); color: #fca5a5; min-width: 130px; }}
  .mv-report .reason {{ font-size: 10.5px; color: #cbd5e1; margin-top: 3px; font-weight: 400; }}
  .mv-report tr.row-deny {{ background: rgba(239,68,68,0.06); }}
  .mv-report tr.row-tampered {{ background: rgba(239,68,68,0.22); outline: 1px solid var(--red); }}
  .mv-report .note {{ font-size: 12px; color: var(--muted); margin: 6px 0 10px 0; }}
  .mv-report code {{ background: #1e293b; padding: 1px 5px; border-radius: 4px; color: #93c5fd; font-size: 11.5px; }}
</style>
</head>
<body style="margin:0;background:#0b1120;">
<div class="mv-report">
<div class="wrap">
  <h1>{_esc(title)}</h1>
  <div class="meta">
    Generated UTC: <span class="mono">{_esc(now.isoformat())}</span> ·
    Boundaries observed: <span class="mono">{_esc(", ".join(boundaries) if boundaries else "none")}</span> ·
    Content mode: <span class="mono">{"OPT-IN SNIPPET" if include_content else "REDACTED (privacy-by-design)"}</span>
  </div>

  <div class="banner {chain_banner_cls}">
    <span>{_esc(chain_banner_txt)}</span>
    <span class="mono">{_esc(biba_status)}</span>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="val">{len(records)}</div><div class="lbl">Total Memory Records</div></div>
    <div class="kpi"><div class="val">{state_counts[TrustState.QUARANTINED]}</div><div class="lbl">Quarantined (Pending Review)</div></div>
    <div class="kpi"><div class="val">{state_counts[TrustState.TRUSTED]}</div><div class="lbl">Trusted Active</div></div>
    <div class="kpi"><div class="val">{denied_total}</div><div class="lbl">Denied Policy Decisions</div></div>
    <div class="kpi"><div class="val">{warning_events}</div><div class="lbl">Injection Signals Flagged</div></div>
    <div class="kpi"><div class="val">{len(events)}</div><div class="lbl">Hash-Chained Audit Events</div></div>
  </div>

  <h2>1. STRIDE Data Flow Diagram &amp; Trust Boundaries</h2>
  <p class="note">Dashed boxes denote trust boundaries. Every agent request passes through Auth verification before reaching FastMCP PEP and PolicyEngine (PDP).</p>
  {_stride_dfd_svg()}

  <h2>2. Provenance &amp; Quarantine Funnel</h2>
  <p class="note">Tracks how memory writes move through guardrails and out-of-band human review. Agents cannot promote quarantined records or bypass quarantine.</p>
  <div class="funnel">
    <div class="stage"><div class="num" style="color:#fca5a5">{blocked_writes}</div><div class="name">Blocked Writes (Secret/Quota/ACL)</div></div>
    <div class="stage"><div class="num" style="color:#fcd34d">{state_counts[TrustState.QUARANTINED]}</div><div class="name">Quarantined (Agent-Invisible)</div></div>
    <div class="stage"><div class="num" style="color:#6ee7b7">{trusted_human_direct}</div><div class="name">Trusted (Human Direct)</div></div>
    <div class="stage"><div class="num" style="color:#38bdf8">{trusted_promoted}</div><div class="name">Trusted (Human Promoted)</div></div>
    <div class="stage"><div class="num" style="color:#f87171">{state_counts[TrustState.REJECTED]}</div><div class="name">Rejected in Review</div></div>
    <div class="stage"><div class="num" style="color:#94a3b8">{state_counts[TrustState.REVOKED]}</div><div class="name">Revoked (Session Rollback)</div></div>
  </div>

  <h2>3. Live Principal &times; Memory Access Matrix (PDP Evaluation)</h2>
  <p class="note">Write column is evaluated live by <code>PolicyEngine.evaluate_write(ctx, probe)</code> (proving combined authority); record columns are evaluated by <code>PolicyEngine.can_read(ctx, record)</code> across tenant, environment, TTL, trust state, channel, capabilities, and logical-AND <code>required_roles</code>.</p>
  <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>CallerContext (Principal / Channel / Boundary)</th>
          <th><div class="mono">Write (PRIVATE)</div><div class="sub">Combined Authority</div><div class="sub">evaluate_write()</div></th>
          {"".join(header_cols) if header_cols else "<th>No records</th>"}
        </tr>
      </thead>
      <tbody>
        {"".join(matrix_rows) if matrix_rows else '<tr><td colspan="3">No principals or records to evaluate.</td></tr>'}
      </tbody>
    </table>
  </div>

  <h2>4. Tamper-Evident Audit Timeline (SHA-256 Hash Chain)</h2>
  <p class="note">Stores action decisions, warnings, and SHA-256 content digests—never raw secrets or plaintext payloads. Any altered or deleted row breaks the chain and highlights in red.</p>
  <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>Seq</th><th>UTC Time</th><th>Action</th><th>Decision</th><th>Channel</th>
          <th>Tenant/Env</th><th>Principal / Agent</th><th>Reason</th><th>Warnings</th><th>Hash Link (prev &rarr; event)</th>
        </tr>
      </thead>
      <tbody>
        {"".join(audit_rows) if audit_rows else '<tr><td colspan="10">No audit events recorded.</td></tr>'}
      </tbody>
    </table>
  </div>

  <h2>5. Memory Inventory (Redacted by Default)</h2>
  <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>ID</th><th>Tenant/Env</th><th>Owner</th><th>Trust State</th><th>Scope / Roles</th>
          <th>Source</th><th>Promoted By</th><th>Session</th><th>Content Preview</th>
        </tr>
      </thead>
      <tbody>
        {"".join(record_rows) if record_rows else '<tr><td colspan="9">No memory records stored.</td></tr>'}
      </tbody>
    </table>
  </div>
</div>
</div>
</body>
</html>
"""
