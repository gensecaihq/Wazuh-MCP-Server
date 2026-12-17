# Wazuh Compatibility

Which Wazuh versions this server works with, which Wazuh APIs it calls, and what each needs.

## Supported versions

| Wazuh version | Status |
|---|---|
| 4.8.0 – 4.14.11 | Supported. The Wazuh Indexer is required for alert, vulnerability and alert-backed compliance tools. |
| 5.x | Supported (beta, verified against 5.0.0-rc3). Auto-detected via `GET /` (`WAZUH_API_VERSION=auto`, or set `WAZUH_API_VERSION=5`). The Wazuh Indexer is required for findings, events, vulnerabilities, FIM, SCA, inventory (ports/processes), and Security Analytics rules. |
| 4.0 – 4.7 | Not supported. Vulnerability data lives in the Manager API on these versions, and this server only reads it from the Indexer. |
| < 4.0 | Not supported. |

What has been checked:

- Every Manager API endpoint the server calls (listed below), the query parameters it sends and
  the RBAC actions were compared with the published API specification of **every release from
  4.8.0 to 4.14.11**. They are the same in all of them, except that `PUT /manager/restart`
  answers 202 instead of 200 from 4.14.0; both are handled. `tools/check_wazuh_api.py` repeats
  the comparison, and a weekly workflow runs it against new 4.x releases.
- The index mappings of the fields the server queries: `wazuh-states-vulnerabilities-*` in 4.8.0,
  4.9.2, 4.10.5, 4.11.2, 4.12.0, 4.13.1, 4.14.0 and 4.14.11, and `wazuh-alerts-*` in 4.8.0,
  4.14.7 and 4.14.11. `vulnerability.under_evaluation` does not exist before 4.10 and is null there.
- Active-response dispatch (`!script` resolution, `alert.data.srcip`) in the 4.8.0 and 4.14.11
  source; delivery semantics and timeout handling in the 4.14 source.
- The Manager-backed read tools, manager restart and refusal of unknown agents were run against
  live standalone Managers 4.8.2, 4.14.7 and 4.14.11 (Docker, no Indexer).
- `firewall-drop` (IPv4 and IPv6), `host-deny` and `disable-account` took effect on enrolled Linux
  agents 4.14.7 and 4.14.11 under a 4.14.11 Manager. Scripts that are not part of a stock agent
  (`host-isolation`, `kill-process`, `quarantine`, `enable-account`) and other platforms were not run.

### Differences between versions

| Wazuh version | Change | What it means here |
|---|---|---|
| 4.14.0 | `PUT /manager/restart` answers 202 | Handled |
| 4.14.7 | Agents validate active-response IPs and usernames | `wazuh_disable_user` already refuses a leading `-`, and refuses `root` (ignored by the script on every version) |
| 4.14.7 – 4.14.8 | `netsh` and `route-null` fail on Windows agents | Wazuh bug, fixed in 4.14.9. The block tools send `firewall-drop` and `host-deny`, which are not Windows scripts |
| 4.14.9 | `disable-account` ignores usernames containing `@`, and no longer reports success when the account was not disabled | `wazuh_disable_user` refuses such names for agents from 4.14.9 |
| 4.14.10 | `disable-account` supports macOS; a full vulnerability re-scan covers only connected agents and those the Manager's start disconnected | Findings of other disconnected agents may be out of date |
| 4.14.11 | Firewall scripts no longer ignore failed commands; the snort decoder no longer truncates `srcip` or keeps the port in `dstip` | Snort alerts indexed by earlier versions may not match `srcip`/`dstip` filters |
| 5.0.0+ | Wazuh Common Schema (WCS), `wazuh-findings-v5-*` / `wazuh-events-v5-*`, and `wazuh-states-*` replace `wazuh-alerts-*` and legacy Manager endpoints (`/rules`, `/decoders`, `/lists`, `/syscollector`, `/syscheck`, `/sca`, `/manager/*`) | Auto-detected via `GET /` (or set `WAZUH_API_VERSION=5`). Alerts/findings, FIM, SCA, and inventory (ports/processes) are transparently routed to the Indexer (`wazuh.agent.id`, `wazuh.rule.*`, `@timestamp`); `/rules` queries OpenSearch Security Analytics (requires `cluster:admin/opensearch/securityanalytics/rule/search`); `/decoders` and `/lists` return a clear v5 removal error |

## Where data comes from

| Source | Setting | Data |
|---|---|---|
| Manager REST API (default port 55000) | `WAZUH_HOST`, `WAZUH_PORT`, `WAZUH_USER`, `WAZUH_PASS` | Agents, syscollector (processes, ports), FIM (syscheck), SCA, rules, manager logs and statistics, cluster, active response, restarts |
| Wazuh Indexer (default port 9200) | `WAZUH_INDEXER_HOST`, `WAZUH_INDEXER_PORT`, `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASS` | Alerts (`wazuh-alerts-*`) and vulnerability state (`wazuh-states-vulnerabilities-*`) |

The Manager API has no alerts or vulnerability endpoints in any release from 4.8.0 to 4.14.11,
so alert search, alert aggregation, vulnerability tools and the alert-backed parts of the
compliance and ISO 27001 tools need the Indexer. Without `WAZUH_INDEXER_HOST` those tools
return an "Indexer not configured" error instead of empty results.

## Manager API endpoints used

From `src/wazuh_mcp_server/api/wazuh_client.py`. RBAC actions are the `x-rbac-actions` values
from the Wazuh API specification; use them to build a least-privilege API user (see
[docs/security/README.md](docs/security/README.md#least-privilege-wazuh-accounts)).

| Method and path | RBAC action | Used for |
|---|---|---|
| `POST /security/user/authenticate` | none | Exchanging `WAZUH_USER`/`WAZUH_PASS` for a Wazuh JWT |
| `GET /` | none | Manager info, connection validation, `/ready` probe |
| `GET /agents` | `agent:read` | Agent listing, status and version; resolving active agents for SCA and risk tools |
| `GET /groups/{group_id}/configuration` | `group:read` | `get_agent_configuration` |
| `GET /syscollector/{agent_id}/processes` | `syscollector:read` | `get_agent_processes`, `wazuh_check_process` |
| `GET /syscollector/{agent_id}/ports` | `syscollector:read` | `get_agent_ports` |
| `GET /syscheck/{agent_id}` | `syscheck:read` | `wazuh_check_file_quarantine` |
| `GET /sca/{agent_id}` | `sca:read` | `run_compliance_check`, `perform_risk_assessment`, `generate_security_report`, ISO 27001 dashboard and control detail |
| `GET /sca/{agent_id}/checks/{policy_id}` | `sca:read` | `get_sca_policy_checks` |
| `GET /rules` | `rules:read` | `get_wazuh_rules_summary` |
| `GET /manager/logs` | `manager:read` | `search_wazuh_manager_logs`, `get_wazuh_manager_error_logs` (`limit` up to 500) |
| `GET /manager/stats` | `manager:read` | `get_wazuh_statistics` |
| `GET /manager/stats/weekly` | `manager:read` | `get_wazuh_weekly_stats` |
| `GET /manager/stats/analysisd` | `manager:read` | `get_wazuh_log_collector_stats`, ISO 27001 dashboard and control detail (deprecated, see below) |
| `GET /manager/stats/remoted` | `manager:read` | `get_wazuh_remoted_stats` (deprecated, see below) |
| `GET /cluster/healthcheck` | `cluster:read` | `get_wazuh_cluster_health` |
| `GET /cluster/nodes` | `cluster:read` | `get_wazuh_cluster_nodes` |
| `GET /cluster/status` | `cluster:status` | Telling a disabled cluster from one that is down, in the two tools above |
| `GET /manager/info` | `manager:read` | Version of a standalone Manager, in the same tools |
| `PUT /active-response` | `active-response:command` | Active-response write tools |
| `PUT /agents/{agent_id}/restart` | `agent:restart` | `wazuh_restart` on an agent |
| `PUT /manager/restart` | `manager:read`, `manager:restart` | `wazuh_restart` with `target=manager` (or `000`); needs `WAZUH_ALLOW_MANAGER_AR=true` |

`wazuh_client.py` also contains helpers for `GET /decoders`, `/lists`,
`/manager/configuration` and `/agents/{agent_id}/stats/{component}`; no tool calls them.

### Deprecated endpoints

`GET /manager/stats/analysisd` and `GET /manager/stats/remoted` are marked `deprecated: true`
in every specification from 4.8.0 to 4.14.11. They still respond in those versions. The
specification also defines `GET /manager/daemons/stats`; the server does not use it yet. If a
future Wazuh release removes the deprecated endpoints, the tools listed against them above
will fail.

### Active response request body

The `ActiveResponseBody` schema (4.8.0 to 4.14.11) accepts `command`, `arguments` and `alert.data`; target
agents go in the `agents_list` query parameter. The server builds the request that way and
strips a `custom` key from the body if a caller supplies one. Commands
dispatched through the API run as `!`-prefixed scripts; the agent ignores the configured
timeout for them, so the server refuses a positive `duration` rather than implying the block
will expire. A successful response means Wazuh delivered the command to the agent, not that
the script ran, so results report `execution_status: "dispatched"`.

`!firewall-drop` and `!host-deny` are sent only by `wazuh_block_ip`, `wazuh_firewall_drop`
and `wazuh_host_deny`, which refuse loopback, the Manager's address and `WAZUH_PROTECTED_IPS`;
the generic `wazuh_active_response` tool refuses both commands.

## Indexer indices used

From `src/wazuh_mcp_server/api/wazuh_indexer.py`. All access is `POST <index>/_search`.

| Index pattern | Used for |
|---|---|
| `wazuh-alerts-*` | Alert search, summaries, aggregations (`size=0`), threat and compliance evidence |
| `wazuh-states-vulnerabilities-*` | Vulnerability listing, critical vulnerabilities, summaries |

With `ccs_prefix` set on a cluster in `clusters.json`, the pattern becomes
`<prefix>:wazuh-alerts-*` for OpenSearch Cross-Cluster Search (`*` targets all remotes). The
Indexer account needs search access to these patterns only.

## Configuration

```bash
# Manager API
WAZUH_HOST=wazuh-manager.example.com
WAZUH_PORT=55000
WAZUH_USER=mcp-service
WAZUH_PASS=<password>
WAZUH_VERIFY_SSL=true
WAZUH_ALLOW_SELF_SIGNED=false   # default; true skips Manager certificate verification
WAZUH_CA_BUNDLE=/app/certs/ca.pem   # CA for the Manager and Indexer; replaces the system store

# Indexer (required for alert and vulnerability tools)
WAZUH_INDEXER_HOST=wazuh-indexer.example.com   # prefix with http:// for a plain-HTTP node
WAZUH_INDEXER_PORT=9200
WAZUH_INDEXER_USER=<user>
WAZUH_INDEXER_PASS=<password>
WAZUH_INDEXER_VERIFY_SSL=true
```

The stock Manager API certificate (`/var/ossec/api/configuration/ssl/server.crt`) is self-signed for
`CN=wazuh.com` with no subjectAltName, so it fails verification for any `WAZUH_HOST`. Reissue it
with a subjectAltName for the Manager's hostname or IP and point `WAZUH_CA_BUNDLE` at the signing
CA, or set `WAZUH_ALLOW_SELF_SIGNED=true` to connect without verification. See
[Manager TLS](docs/configuration.md#manager-tls).

See [docs/configuration.md](docs/configuration.md) for every setting and
[docs/MULTI_CLUSTER.md](docs/MULTI_CLUSTER.md) for per-cluster configuration.

## Verifying a deployment

```bash
# Manager API reachable, certificate valid for WAZUH_HOST, credentials accepted;
# GET / reports data.api_version. Drop --cacert to test against the system store.
TOKEN=$(curl -s --cacert "$WAZUH_CA_BUNDLE" -u "$WAZUH_USER:$WAZUH_PASS" -X POST \
  "https://$WAZUH_HOST:55000/security/user/authenticate?raw=true")
curl -s --cacert "$WAZUH_CA_BUNDLE" -H "Authorization: Bearer $TOKEN" "https://$WAZUH_HOST:55000/"

# Server liveness (does not contact Wazuh)
curl -s http://localhost:3000/health

# Readiness: Manager, Indexer and memory headroom; 503 when a check fails
curl -s http://localhost:3000/ready
```

The `validate_wazuh_connection` tool reports the Manager connection status from inside an MCP
session.

## References

- [Wazuh API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html)
- [Wazuh release notes](https://documentation.wazuh.com/current/release-notes/index.html)
- [Wazuh upgrade guide](https://documentation.wazuh.com/current/upgrade-guide/index.html)
