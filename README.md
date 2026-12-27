# memverifier

**Deterministic security, provenance, quarantine, retrieval-time RBAC, and tamper-evident rollback for AI agent memory.**

`memverifier` is a zero-dependency-core Python library, FastMCP server, and out-of-band human CLI built to defend persistent AI agent memory against **OWASP ASI06 (Memory & Context Poisoning)**, **OWASP ASI03 (Identity & Privilege Abuse)**, and cross-session **"Lethal Trifecta"** attacks.

## Why `memverifier`?

Without deterministic controls, writable agent memory turns transient indirect prompt injection into a cross-session persistence mechanism (**stored XSS for agents**), leaks data across tenants or environments (`sandbox` → `prod`), serves stale shared memories after RBAC downgrades, and enables flooding/eviction DoS.

`memverifier` moves enforcement out of prompts and into **deterministic Python code outside the LLM**:

- **Zero-LLM-key core:** Python standard library only (`SQLite + FTS5 + SHA-256`). Optional extras add FastMCP (`[mcp]`) and OIDC/JWT validation (`[jwt]`).
- **Immutable `CallerContext`:** Verified `tenant_id`, `environment_id`, `principal_id`, `agent_id`, `roles`, and `agent_capabilities` (`user ∩ agent`). MCP tool schemas accept **zero** spoofable identity or provenance parameters.
- **Biba Quarantine + Out-of-Band Human Promotion:** Agent writes via MCP land in `QUARANTINED` (invisible to agents) like a GitHub PR. Only a separate `HUMAN_DIRECT` channel (`memverifier review --approve`) can promote them to `TRUSTED`.
- **Retrieval-Time RBAC (`AND` semantics):** `SHARED` memories require callers to hold *all* `required_roles` on every lookup (e.g., `role:finance_mgr` AND `region:us`).
- **Defense-in-Depth Guardrails:** Pluggable `ContentScanner` (default regex hard-blocks secrets/API keys, flags & quarantines injection signals; swap in OWASP Agent Memory Guard or Presidio), write quotas, search caps, TTL expiry, and `<memory_data>` delimiter escaping.
- **Tamper-Evident Audit Chain & Rollback:** Every allow/deny event is linked in a SHA-256 hash chain (storing content digests, never raw secrets) with one-command `memverifier rollback <session_id>`.
- **HTML Security Boundary Visualizer:** `memverifier report` generates a self-contained HTML/SVG threat-modeling report (STRIDE DFD with trust boundaries, live Principal × Memory Access Matrix, Quarantine Funnel, and Audit Timeline).

## Architecture

```text
Local mode:      LocalAuthAdapter (OS user, "local") ──┐
                                                       ├──▶ CallerContext ──▶ PolicyEngine (PDP)
Enterprise mode: JWTAuthAdapter (OIDC tid/oid/azp)   ──┘                            │
                                                                                    ▼
   AI Agent (untrusted) ──▶ FastMCP Server (memory_write / memory_search) ──▶ SQLiteMemoryStore (PEP)
   Human    (trusted)   ──▶ Human CLI      (write / review / rollback)    ──▶ + SHA-256 Audit Chain
```

## Installation

### Install directly from GitHub

```bash
# Core library + CLI (zero third-party dependencies)
pip install "git+https://github.com/0xchamin/memverifier.git"

# With FastMCP server
pip install "memverifier[mcp] @ git+https://github.com/0xchamin/memverifier.git"

# Enterprise HTTP MCP + OIDC/JWT validation
pip install "memverifier[mcp,jwt] @ git+https://github.com/0xchamin/memverifier.git"
```

### Install from a local clone (development)

```bash
git clone https://github.com/0xchamin/memverifier.git
cd memverifier
python -m venv .venv && source .venv/bin/activate
pip install -e ".[all]"
```

> PyPI release (`pip install memverifier`) is planned for `v0.1.0`.

## Quickstart: Local Mode (CLI + Stdio MCP)

Run the agent-facing MCP server over stdio (for Claude Desktop, VS Code, Cursor):

```bash
memverifier serve --transport stdio
```

Manage memory out-of-band as the human reviewer:

```bash
# Write a trusted personal note directly
memverifier write "Always flag invoices over $10k from new vendors"

# Review quarantined notes proposed by an AI agent
memverifier review
memverifier review --approve <record_id>
memverifier review --reject <record_id>

# Roll back all active writes from a poisoned session
memverifier rollback <session_id>

# Verify cryptographic integrity of the audit hash chain
memverifier verify-audit

# Generate a self-contained HTML security boundary report
memverifier report --out report.html
```

## Enterprise Usage (Python Library + Any OIDC/JWT Provider)

Works with any OIDC/OAuth2 identity provider (Okta, Auth0, Keycloak, Microsoft Entra ID, Google Workspace) and any MCP-compatible agent:

```python
from memverifier import (
    JWTAuthAdapter,
    JWTConfig,
    SQLiteMemoryStore,
    create_fastmcp_server,
)

jwt_auth = JWTAuthAdapter(
    JWTConfig(
        issuer="https://idp.example.com/",
        audience="api://memverifier",          # Required: prevents token passthrough
        algorithms=("RS256",),                  # Pinned: rejects alg=none
        jwks_url="https://idp.example.com/.well-known/jwks.json",
        environment_id="prod",
    )
)

store = SQLiteMemoryStore("enterprise_memory.db")
mcp = create_fastmcp_server(store, jwt_auth=jwt_auth)
# mcp.run(transport="http", host="0.0.0.0", port=8000)
```

## Running the OWASP ASI06 Attack & Regression Suite

Runs in <100ms with zero API keys using either stdlib `unittest` or `pytest`:

```bash
python -m unittest discover -s tests -v
# or
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
