# Wazuh Compatibility

Which Wazuh versions this server works with, which Wazuh APIs it calls, and what each needs.

## Supported versions

| Wazuh version | Status |
|---|---|
| 4.8.0 – 4.14.11 | Supported. The Wazuh Indexer is required for alert, vulnerability and alert-backed compliance tools. |
| 5.0.0 | Supported. The Wazuh Indexer is required for most tools (see [Wazuh 5.x](#wazuh-5x)). Checked against the published 5.0.0 API specification and index templates. Run against a live 5.0.0-rc3 deployment: the read tools ([#164](https://github.com/alokemajumder/Wazuh-MCP-Server/pull/164#issuecomment-7820438101)), and in 5.2.0 agent and manager restarts and an active-response request through a monitor, from request to block to expiry ([results](https://github.com/alokemajumder/Wazuh-MCP-Server/pull/164#issuecomment-7842052667), [lifecycle](https://github.com/alokemajumder/Wazuh-MCP-Server/pull/164#issuecomment-7842480080)). Not yet run on 5.0.0 GA. |
| Later 5.x | Not yet checked. The weekly compatibility workflow fails when one is released, until it has been checked. |
| 4.0 – 4.7 | Not supported. Vulnerability data lives in the Manager API on these versions, and this server only reads it from the Indexer. |
| < 4.0 | Not supported. |

What has been checked:

- Every Manager API endpoint the server calls (listed below), the query parameters it sends and
  the RBAC actions were compared with the published API specification of **every release from
  4.8.0 to 4.14.11**. They are the same in all of them, except that `PUT /manager/restart`
  answers 202 instead of 200 from 4.14.0; both are handled. `tools/check_wazuh_api.py` repeats
  the comparison, and a weekly workflow runs it against new 4.x and 5.x releases. The endpoints
  the server calls on 5.x were compared the same way with the **5.0.0** specification. The tool
  also compares the `GET /agents` fields the server selects with the Manager's `Agent.fields`
  (`framework/wazuh/core/agent.py`) of each release.
- The 5.x index names and the WCS fields the server queries were taken from the 5.0.0 index
  templates (`wazuh-indexer-plugins`, tag `v5.0.0`) and the WCS field reference.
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
| 5.0.0 | New data model and API surface | See [Wazuh 5.x](#wazuh-5x) |

## Wazuh 5.x

The server reads the version from `GET /` (`data.api_version`) when it connects and switches its
queries to match. Set `WAZUH_API_VERSION=4` or `5` (or `api_version` on a cluster in
`clusters.json`) to skip the check. The version is read once, on the first tool call that
depends on it, and retried after 60 seconds if the Manager can't be reached. Meanwhile Manager
calls are made as on 4.x, and Indexer tools tell the versions apart by whether the
`wazuh-findings-v5*` data streams exist, so they keep working through a Manager outage as before. 4.x and 5.x clusters can be mixed in one `clusters.json`.

Wazuh 5.0 removed most of the Manager API that the 4.x tools read. The `syscollector`,
`syscheck`, `sca`, `rules`, `decoders`, `lists`, `active-response` and `/manager/*` endpoints
are gone. Their data is now in the Wazuh Indexer, and alerts became Wazuh Common Schema (WCS)
findings. On 5.x the tools read the Indexer instead and return the same response shape as on
4.x:

| Data | Wazuh 4.x | Wazuh 5.x |
|---|---|---|
| Alerts | `wazuh-alerts-*` | `wazuh-findings-v5*`; `wazuh.agent.*`, `wazuh.rule.*`, `@timestamp`, `source.ip`, `destination.ip` |
| FIM "deleted" evidence | FIM alerts in `wazuh-alerts-*` | FIM events in `wazuh-events-v5*` (`event.dataset: wazuh.fim`) |
| Vulnerabilities | `wazuh-states-vulnerabilities-*` | `wazuh-states-vulnerabilities`; agent fields under `wazuh.agent` |
| Processes, ports, packages | `GET /syscollector/{agent_id}/*` | `wazuh-states-inventory-processes`, `-ports`, `-packages` |
| SCA | `GET /sca/{agent_id}`, `/sca/{agent_id}/checks/{policy_id}` | `wazuh-states-sca`, aggregated per policy |
| Rules summary | `GET /rules` | `wazuh-threatintel-rules` |
| Manager logs | `GET /manager/logs` | `GET /cluster/{node_id}/logs` |
| Statistics | `GET /manager/stats`, `/stats/analysisd`, `/stats/remoted` | `GET /cluster/{node_id}/daemons/stats` |
| Manager restart | `PUT /manager/restart` | `PUT /cluster/restart?nodes_list=<this node>` |

What is different on 5.x:

- **Rule levels.** A 5.x rule has a severity name (`informational`, `low`, `medium`, `high`,
  `critical`) instead of a level from 0 to 15. Alerts report both: `rule.severity` is the name
  and `rule.level` is the highest 4.x level the name stands for (3, 6, 11, 14, 15). A level filter
  keeps its 4.x meaning, so `level=12` returns `high` and `critical` findings.
- **Rule groups.** 5.x rules have tags and a category instead of groups. `rule.groups` lists both,
  and the `rule_groups` filter matches either.
- **Rule IDs** are UUIDs, not numbers.
- **Agent fields.** 5.0 dropped `node_name`, `configSum`, `mergedSum` and a few other agent
  fields, and a `GET /agents` request that selects one fails with HTTP 400. The server doesn't
  select them on 5.x: `check_agent_health` returns `node_name` as null, and
  `get_agent_configuration` returns the agent without the two checksums.
- **Agent 000 is gone.** 5.0 doesn't monitor the Manager host unless an agent is installed on it,
  which gets a new agent ID.
- **No escalation rules.** 5.0 removed frequency and correlation rules (`frequency`,
  `if_matched_sid`). A brute force is many `low` findings, not one high-level alert, so a high
  level filter does not find it; aggregate the findings by rule and source instead.
- **Inventory after a migration.** The migration tool does not copy inventory, FIM, SCA or
  vulnerability data, and 4.14 agents connected to 5.0 send only log events and findings. The process, port,
  package, FIM, SCA and vulnerability tools return nothing for an agent until it runs 5.0.
- **Root `agent` and `rule` fields** of a WCS document describe what the log reports (for
  example a firewall's own rule). They are returned as `log_agent` and `log_rule`.
- **Active response.** 5.0 has no API to run one (`PUT /active-response` was removed with no
  replacement): responses run from Alerting monitors of the Active Response type on the Indexer.
  The action tools (`wazuh_block_ip`, `wazuh_isolate_host`, `wazuh_kill_process`,
  `wazuh_disable_user`, `wazuh_quarantine_file`, `wazuh_firewall_drop`, `wazuh_host_deny`) can
  request a response through such monitors once an administrator sets them up and sets
  `WAZUH_AR_REQUEST_STREAM`; without it they return an error and write nothing. See
  [Active response on Wazuh 5.x](docs/configuration.md#active-response-on-wazuh-5x). The rollback
  tools and the generic `wazuh_active_response` tool always return an error on 5.x, which reverts
  a response only when a stateful timeout expires. `wazuh_restart` works.
  `wazuh_check_blocked_ip`, `wazuh_check_agent_isolation` and `wazuh_check_user_status` read the
  `wazuh-active-responses` data stream on 5.x, whatever triggered the response.
  `wazuh_check_process` and `wazuh_check_file_quarantine` work.
- **Weekly statistics** (`get_wazuh_weekly_stats`) have no 5.x source and return an error. Use
  `get_alerts_aggregated` over 7 days instead. `get_wazuh_remoted_stats` and
  `get_wazuh_log_collector_stats` both return the node's daemon statistics, which hold the
  counters of the 5.x engine and `remoted`.
- **Alert history from 4.x.** The migration tool copies 4.x alerts into monthly
  `wazuh-legacy-4x-alerts-<YYYY.MM>` indices, with their fields under `legacy.alert`. The tools
  do not search them: alert searches leave out every index whose name contains `legacy-4x`.
- **Without the Indexer**, only the agent, cluster, log, statistics and restart tools work.

The Indexer account needs read access to `wazuh-findings-v5*`, `wazuh-events-v5*`,
`wazuh-states-*`, `wazuh-threatintel-rules` and `wazuh-active-responses*`, and, when
`WAZUH_AR_REQUEST_STREAM` is set, the `index` action group on that stream.

## Where data comes from

| Source | Setting | Data |
|---|---|---|
| Manager REST API (default port 55000) | `WAZUH_HOST`, `WAZUH_PORT`, `WAZUH_USER`, `WAZUH_PASS` | 4.x: agents, syscollector (processes, ports, packages), FIM (syscheck), SCA, rules, manager logs and statistics, cluster, active response, restarts. 5.x: agents, cluster, logs, statistics, restarts |
| Wazuh Indexer (default port 9200) | `WAZUH_INDEXER_HOST`, `WAZUH_INDEXER_PORT`, `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASS` | 4.x: alerts (`wazuh-alerts-*`) and vulnerability state (`wazuh-states-vulnerabilities-*`). 5.x: findings, events, inventory, FIM, SCA, vulnerabilities and rules (see [Indexer indices used](#indexer-indices-used)) |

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
| `GET /syscollector/{agent_id}/packages` | `syscollector:read` | `get_agent_packages` |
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

On Wazuh 5.x the server calls these instead (`tools/check_wazuh_api.py` checks them against the
5.x specifications):

| Method and path | RBAC action | Used for |
|---|---|---|
| `POST /security/user/authenticate` | none | Exchanging `WAZUH_USER`/`WAZUH_PASS` for a Wazuh JWT |
| `GET /` | none | Version detection, connection validation, `/ready` probe |
| `GET /agents` | `agent:read` | As on 4.x |
| `GET /groups/{group_id}/configuration` | `group:read` | `get_agent_configuration` |
| `GET /cluster/healthcheck` | `cluster:read` | `get_wazuh_cluster_health` |
| `GET /cluster/nodes` | `cluster:read` | `get_wazuh_cluster_nodes` |
| `GET /cluster/status` | `cluster:status` | As on 4.x |
| `GET /cluster/local/info` | `cluster:read` | Name of the node for the two endpoints below and for restarts |
| `GET /cluster/{node_id}/logs` | `cluster:read` | `search_wazuh_manager_logs`, `get_wazuh_manager_error_logs` |
| `GET /cluster/{node_id}/daemons/stats` | `cluster:read` | `get_wazuh_statistics`, `get_wazuh_remoted_stats`, `get_wazuh_log_collector_stats`, ISO 27001 tools |
| `PUT /agents/{agent_id}/restart` | `agent:restart` | `wazuh_restart` on an agent |
| `PUT /cluster/restart` | `cluster:read`, `cluster:restart` | `wazuh_restart` with `target=manager`, limited to this node with `nodes_list` |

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

From `src/wazuh_mcp_server/api/wazuh_indexer.py`. Queries are `POST <index>/_search`; `/ready` also calls `GET /_cluster/health`.

| Index pattern | Used for |
|---|---|
| `wazuh-alerts-*` | Alert search, summaries, aggregations (`size=0`), threat and compliance evidence |
| `wazuh-states-vulnerabilities-*` | Vulnerability listing, critical vulnerabilities, summaries |

On Wazuh 5.x:

| Index or data stream | Used for |
|---|---|
| `wazuh-findings-v5*` | Alert search, summaries, aggregations, threat and compliance evidence |
| `wazuh-events-v5*` | FIM "deleted" evidence for `wazuh_check_file_quarantine` |
| `wazuh-states-vulnerabilities` | Vulnerability tools |
| `wazuh-states-inventory-processes`, `-ports`, `-packages` | `get_agent_processes`, `get_agent_ports`, `get_agent_packages`, `wazuh_check_process` |
| `wazuh-states-sca` | SCA, compliance and ISO 27001 tools |
| `wazuh-threatintel-rules` | `get_wazuh_rules_summary` |
| `wazuh-active-responses*` | `wazuh_check_blocked_ip`, `wazuh_check_agent_isolation`, `wazuh_check_user_status`, with the events the responses refer to |
| `WAZUH_AR_REQUEST_STREAM` (a `wazuh-findings-v5-<name>` data stream) | The only index the server writes to: active-response requests (`PUT <stream>/_create/<id>`), when set |

The stateful indices are queried by their alias name. Wazuh rebuilds them behind the alias on a
schema change, and a `-*` pattern would also match the old index during the rebuild.

With `ccs_prefix` set on a cluster in `clusters.json`, the pattern becomes
`<prefix>:wazuh-alerts-*` for OpenSearch Cross-Cluster Search (`*` targets all remotes), and the
same prefix is added to the 5.x names. The Indexer account needs search access to these patterns,
and `cluster:monitor/health` for the `/ready` probe.

## Configuration

```bash
# Manager API
WAZUH_HOST=wazuh-manager.example.com
WAZUH_PORT=55000
WAZUH_USER=mcp-service
WAZUH_PASS=<password>
WAZUH_VERIFY_SSL=true
WAZUH_API_VERSION=auto          # default; 4 or 5 skips reading the version from GET /
WAZUH_ALLOW_SELF_SIGNED=false   # default; true skips Manager certificate verification
WAZUH_CA_BUNDLE=/app/certs/ca.pem   # CA for the Manager and Indexer; replaces the system store

# Indexer (required for alert and vulnerability tools on 4.x, and for most tools on 5.x)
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

# Wazuh 5.x: the Indexer account can read the indices the tools use
curl -s --cacert "$WAZUH_CA_BUNDLE" -u "$WAZUH_INDEXER_USER:$WAZUH_INDEXER_PASS" \
  "https://$WAZUH_INDEXER_HOST:9200/_cat/indices/wazuh-findings-v5*,wazuh-events-v5*,wazuh-states-*,wazuh-threatintel-rules,wazuh-active-responses*?v"
```

`data.api_version` from `GET /` is the version the server uses, unless `WAZUH_API_VERSION` is set.
The server logs the detected major version at startup.

The `validate_wazuh_connection` tool reports the Manager connection status from inside an MCP
session.

## References

- [Wazuh API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html)
- [Wazuh release notes](https://documentation.wazuh.com/current/release-notes/index.html)
- [Wazuh upgrade guide](https://documentation.wazuh.com/current/upgrade-guide/index.html)
- [Wazuh 5.0.0 release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)
- [Migrating from Wazuh 4.x to 5.0](https://documentation.wazuh.com/current/migration-guide/index.html)
- [Wazuh 5.0.0 API specification](https://github.com/wazuh/wazuh/blob/v5.0.0/api/api/spec/spec.yaml)
