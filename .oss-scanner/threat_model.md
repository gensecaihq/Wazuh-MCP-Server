# Threat model: Wazuh MCP Server

## What this project does and where untrusted input enters

An HTTP server (FastAPI + uvicorn, `src/wazuh_mcp_server/`) that lets MCP clients (Claude, Open WebUI, other LLM agents) query a Wazuh SIEM and trigger Wazuh active response. It holds the Wazuh Manager API and Indexer credentials; clients never see them. It is usually deployed behind a TLS reverse proxy and is reachable by every user of the SOC's LLM tooling, sometimes from the internet (Claude custom connectors).

Untrusted input, from most to least exposed:

1. **Any network client, before authentication.** Every HTTP route: `/mcp` and `/` (MCP Streamable HTTP), `/auth/token`, `/oauth/*` (authorize, token, register, revoke, IdP callback), `/.well-known/*`, `/health`, `/ready`, `/metrics`. This covers request paths, headers (`Authorization`, `Origin`, `MCP-Session-Id`, `MCP-Protocol-Version`, `X-Correlation-ID`, `X-Forwarded-For`), query strings and bodies up to 1 MiB. The request filter, rate limiter, body reader and log redaction in `security.py` and `monitoring.py` all run here.
2. **Authenticated MCP clients.** Tool arguments in `tools/call`, which an LLM writes and which may be steered by prompt injection. Each tool's arguments are validated in `server.py` and `security.py`, then turned into Wazuh Manager API requests (`api/wazuh_client.py`: query parameters, `q` filters, active-response arguments) and Indexer queries (`api/wazuh_indexer.py`, `api/wcs.py`: OpenSearch query DSL).
3. **Data coming back from Wazuh.** Alerts, logs and inventory contain strings written by monitored hosts and by attackers (log lines, file paths, process names, package names). The server passes them to the LLM. It must not execute, interpolate into further queries unescaped, or log credentials from them.

Configuration (environment variables, `config/clusters.json`) is trusted: it is written by the operator.

## Security properties that matter

- **Authentication.** API keys (`wazuh_…`), bearer JWTs from `/auth/token`, and the OAuth 2.0 authorization server (PKCE, redirect-URI checks, code and refresh-token single use, revocation, API-key sign-in form, OpenID Connect sign-in with tenant, domain and group checks). `auth.py`, `oauth.py`.
- **Authorization.** The `wazuh:read` and `wazuh:write` scopes. A token without `wazuh:write` must neither see nor run the 14 state-changing tools. `WAZUH_TOOLSETS` / `WAZUH_DISABLED_TOOLS` must hide and refuse tools. In multi-cluster mode, `cluster_id` must only reach configured clusters.
- **Active-response safeguards** (`wazuh_block_ip`, `wazuh_isolate_host`, `wazuh_kill_process`, `wazuh_disable_user`, `wazuh_quarantine_file`, `wazuh_firewall_drop`, `wazuh_host_deny`, `wazuh_active_response`, `wazuh_restart`, and the rollbacks): the confirmation gate, protected IP targets, refusal of agent `000` and of fleet-wide actions unless opted in, quarantine path limits, argument sanitising before anything reaches an agent's script, and on Wazuh 5.x the request stream written to the Indexer.
- **Query integrity.** Tool arguments must not widen or rewrite a Wazuh API `q`/`search` filter or an Indexer query beyond what the tool means, read other indices, or reach other Manager endpoints.
- **Secrets.** Wazuh credentials, API keys, JWTs, OAuth codes and the signing secret must not appear in tool output, error messages, logs or the audit log.
- **Outbound connections.** The server connects only to the configured Wazuh hosts and, when `YDC_API_KEY` is set, to the You.com search API. A tool argument steering a request elsewhere is SSRF.
- **Availability against unauthenticated clients.** One unauthenticated client, or a handful of requests, must not stall or exhaust the server (see GHSA-cmrq-72r4-6g34: quadratic regexes on the request path).

## Components that matter most / least

- Most: `server.py` (routing, MCP transport, tool dispatch and argument validation), `auth.py`, `oauth.py`, `security.py`, `api/wazuh_client.py`, `api/wazuh_indexer.py`, `api/wcs.py`, `clusters.py`, `monitoring.py`.
- Less: `toolsets.py`, `config.py`, `resilience.py`, response formatting.
- Out of scope: `deploy.py` (local Docker helper run by the operator), `tools/` (maintainer scripts), `evals/` (offline model evaluation), `docs/`, `tests/`.

## How to exercise it

- Start the server without a Wazuh deployment; the HTTP, auth and OAuth layers work without one:
  ```
  WAZUH_HOST=127.0.0.1 WAZUH_USER=u WAZUH_PASS=p MCP_HOST=127.0.0.1 MCP_PORT=3000 \
  AUTH_MODE=bearer ENVIRONMENT=development \
  MCP_API_KEY=wazuh_$(python -c 'print("A"*43)') \
  AUTH_SECRET_KEY=$(python -c 'print("0"*64)') \
  python -m wazuh_mcp_server
  ```
  Then `POST /auth/token` with `{"api_key": "<MCP_API_KEY>"}` for a bearer token. `AUTH_MODE=oauth` with `OAUTH_ENABLE_DCR=true` enables the OAuth endpoints.
- Tool paths need a Wazuh backend. The tests fake one with `httpx.MockTransport`: `tests/integration/test_wazuh_v5.py` has a `Backend` class (Manager and Indexer, Wazuh 4.x or 5.x) and a `call()` helper that runs `tools/call` with chosen scopes. That is the quickest way to show what a tool sends to Wazuh for a given argument.
- `python -m pytest tests/` runs the suite (about 950 tests, under a minute).

## How you rate severity

- **Critical:** remote code execution on the server; an unauthenticated client running any active-response tool; authentication bypass that yields `wazuh:write`; theft of the Wazuh Manager or Indexer credentials by an unauthenticated client.
- **High:** authentication bypass that yields `wazuh:read`; a `wazuh:read` token running a write tool; bypass of an active-response safeguard (protected IP, confirmation, agent `000`, fleet-wide opt-in, quarantine paths); injection of arguments or commands into an active-response script; OAuth code or token theft or replay; leaking secrets to an authenticated client; SSRF; unauthenticated denial of service where one client stalls or exhausts the server with a few requests.
- **Medium:** query injection that widens what a read tool returns within the same scope; a tool reaching a cluster or Indexer index it should not; denial of service that needs a valid token; secrets written to logs; log injection that forges audit entries.
- **Low:** hardening gaps with no demonstrated impact (headers, verbose errors without secrets), container and compose hardening.

## Anything to leave alone

- Behaviour that requires an insecure setting the documentation warns about: `AUTH_MODE=none`, `WAZUH_ALLOW_SELF_SIGNED=true` or `WAZUH_VERIFY_SSL=false`, `MCP_HOST=0.0.0.0` without a proxy.
- The known limitations in `docs/security/README.md#known-limitations`: per-process OAuth, rate-limit and revocation state; no inbound TLS; IdP deprovisioning not being immediate; one shared Wazuh identity.
- An LLM choosing to call a tool its token allows, including after prompt injection from alert content. That is the model's decision and the reason write tools need a separate scope and a confirmation argument. A finding here must show a server-side safeguard being bypassed.
- Volumetric flooding (many requests or connections), which is the reverse proxy's job; slow-request and quadratic-cost issues are in scope.
- Vulnerabilities in Wazuh itself, or in dependencies without a path from this server's code.
