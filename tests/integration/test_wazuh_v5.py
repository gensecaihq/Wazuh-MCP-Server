"""Wazuh 5.x support: version detection, WCS adapters, Indexer queries and Manager routing.

Field and index names follow the Wazuh 5.0.0 index templates and API specification.
"""

import os

os.environ.setdefault("WAZUH_HOST", "localhost")
os.environ.setdefault("WAZUH_USER", "test")
os.environ.setdefault("WAZUH_PASS", "test")
os.environ.setdefault("AUTH_MODE", "none")

import json  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402

import wazuh_mcp_server.api.wazuh_client as client_module  # noqa: E402
import wazuh_mcp_server.server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient, WazuhV5Unsupported  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import IndexerNotConfiguredError  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry, _cluster_config  # noqa: E402
from wazuh_mcp_server.config import (  # noqa: E402
    ConfigurationError,
    WazuhConfig,
    normalize_api_version,
    normalize_ar_request_stream,
)

EMPTY_HITS = {"hits": {"total": {"value": 0}, "hits": []}}
V5_FINDINGS_ONLY = [{"term": {"tags": wcs.AR_REQUEST_TAG}}, {"wildcard": {"_index": wcs.LEGACY_4X_INDICES}}]


def hits(*sources):
    return {"hits": {"total": {"value": len(sources)}, "hits": [{"_source": s} for s in sources]}}


class Backend:
    """A Manager and an Indexer behind httpx.MockTransport.

    manager maps a path to (status, data); indexer maps an index name to a search response.
    """

    def __init__(
        self, api_version="v5.0.0", manager=None, indexer=None, with_indexer=True, configured="auto", ar_stream=None
    ):
        self.manager = {"/": (200, {"api_version": api_version}), **(manager or {})}
        self.indexer = indexer or {}
        self.requests = []  # (method, path, params)
        self.searches = []  # (index, body)
        self.writes = []  # (index, id, document)
        self.write_status = 201
        self.client = WazuhClient(
            WazuhConfig(
                wazuh_host="localhost",
                wazuh_user="u",
                wazuh_pass="p",
                wazuh_indexer_host="localhost" if with_indexer else None,
                verify_ssl=False,
                wazuh_api_version=configured,
                wazuh_ar_request_stream=ar_stream,
            )
        )
        transport = httpx.MockTransport(self._handle)
        self.client.client = httpx.AsyncClient(transport=transport)
        self.client.token = "t"
        if self.client._indexer_client:
            self.client._indexer_client.client = httpx.AsyncClient(transport=transport)
            self.client._indexer_client._initialized = True

    def _handle(self, request):
        path = request.url.path
        if path.endswith("/_search"):
            index = path[1 : -len("/_search")]
            self.searches.append((index, json.loads(request.content)))
            return httpx.Response(200, json=self.indexer.get(index, EMPTY_HITS))
        if "/_create/" in path:
            index, doc_id = path[1:].split("/_create/")
            self.writes.append((index, doc_id, json.loads(request.content)))
            return httpx.Response(self.write_status, json={"_id": doc_id, "_index": f".ds-{index}-000001"})
        self.requests.append((request.method, path, dict(request.url.params)))
        status, data = self.manager.get(path, (404, {}))
        return httpx.Response(status, json={"data": data})

    def manager_paths(self):
        return [p for m, p, _ in self.requests if p != "/"]


async def call(monkeypatch, backend, name, arguments, scopes=("wazuh:read",)):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": backend.client}, "default", False))
    session = mcp_server.MCPSession("test", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=list(scopes)
    )
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments}, session)
    return result.get("isError", False), result["content"][0]["text"]


def payload(text):
    return json.loads(text.split("\n", 1)[1])


# ---------------------------------------------------------------------------
# Configuration and version detection
# ---------------------------------------------------------------------------


class TestApiVersionSetting:
    @pytest.mark.parametrize(
        "raw,expected",
        [(None, "auto"), ("", "auto"), ("AUTO", "auto"), ("4", "4"), ("5.x", "5"), ("v5.0.0", "5"), ("4.14.11", "4")],
    )
    def test_accepted_values(self, raw, expected):
        assert normalize_api_version(raw) == expected

    @pytest.mark.parametrize("raw", ["3", "6", "five", "5.0.0.1", "4.x.y"])
    def test_refused_values(self, raw):
        with pytest.raises(ConfigurationError):
            normalize_api_version(raw)

    def test_per_cluster_setting(self):
        config = _cluster_config(
            {"id": "eu", "wazuh_host": "h", "wazuh_user": "u", "wazuh_pass": "p", "api_version": "5"}
        )
        assert config.wazuh_api_version == "5"
        with pytest.raises(ValueError, match="api_version"):
            _cluster_config({"id": "eu", "wazuh_host": "h", "wazuh_user": "u", "wazuh_pass": "p", "api_version": "7"})


class TestVersionDetection:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("api_version,major", [("v5.0.0", 5), ("5.1.2", 5), ("v4.14.11", 4), (None, 4)])
    async def test_reads_get_root(self, api_version, major):
        backend = Backend(api_version=api_version)
        assert await backend.client.api_major_version() == major
        assert await backend.client.api_major_version() == major
        assert [p for _, p, _ in backend.requests] == ["/"]  # read once

    @pytest.mark.asyncio
    async def test_configured_version_skips_the_probe(self):
        backend = Backend(api_version="v4.14.11", configured="5")
        assert await backend.client.is_v5()
        assert backend.requests == []

    @pytest.mark.asyncio
    async def test_failed_probe_is_retried_after_the_window(self, monkeypatch):
        backend = Backend(manager={"/": (503, {})})
        now = [1000.0]
        monkeypatch.setattr(client_module.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(backend.client, "_request", _failing_then(backend))
        assert await backend.client.api_major_version() == 4
        assert await backend.client.api_major_version() == 4  # inside the window: no new probe
        assert backend.client._probe_calls == 1
        now[0] += client_module.VERSION_PROBE_RETRY_SECONDS + 1
        assert await backend.client.api_major_version() == 5
        assert backend.client._probe_calls == 2

    @pytest.mark.asyncio
    async def test_indexer_follows_the_manager(self):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: EMPTY_HITS})
        await backend.client.get_alerts(limit=5)
        assert backend.searches[0][0] == wcs.FINDINGS_INDEX


def _failing_then(backend):
    client = backend.client
    client._probe_calls = 0

    async def fake_request(method, endpoint, **kwargs):
        client._probe_calls += 1
        if client._probe_calls == 1:
            raise ConnectionError("Manager down")
        return {"data": {"api_version": "v5.0.0"}}

    return fake_request


# ---------------------------------------------------------------------------
# WCS adapters
# ---------------------------------------------------------------------------

FINDING = {
    "@timestamp": "2026-12-16T10:00:00.000Z",
    "message": "sudo: alice : COMMAND=/bin/ls",
    "agent": {"name": "fw-01"},  # what the log reports
    "rule": {"id": "fw-77"},
    "source": {"ip": "203.0.113.9", "port": 51000},
    "destination": {"ip": "10.0.0.5"},
    "wazuh": {
        "agent": {"id": "003", "name": "web-01"},
        "rule": {
            "id": "8784f095-729a-5912-9315-119722b444ed",
            "title": "Sudo command targeting a persistence path",
            "level": "high",
            "tags": ["attack.persistence"],
            "category": "Privilege Escalation",
            "mitre": {
                "technique": {"id": ["T1053"], "name": ["Scheduled Task/Job"]},
                "tactic": {"name": ["Persistence"]},
            },
            "compliance": {"pci_dss": ["10.2.5"]},
        },
    },
}


class TestFindingAdapter:
    def test_4x_fields(self):
        alert = wcs.finding_to_alert(FINDING)
        assert alert["timestamp"] == FINDING["@timestamp"]
        assert alert["agent"] == {"id": "003", "name": "web-01"}
        rule = alert["rule"]
        assert rule["id"] == FINDING["wazuh"]["rule"]["id"]
        assert rule["description"] == "Sudo command targeting a persistence path"
        assert (rule["level"], rule["severity"]) == (14, "high")
        assert rule["groups"] == ["attack.persistence", "Privilege Escalation"]
        assert rule["mitre"] == {"id": ["T1053"], "technique": ["Scheduled Task/Job"], "tactic": ["Persistence"]}
        assert rule["pci_dss"] == ["10.2.5"]
        assert alert["data"] == {"srcip": "203.0.113.9", "srcport": 51000, "dstip": "10.0.0.5"}
        assert alert["full_log"] == FINDING["message"]

    def test_log_agent_and_rule_are_kept_apart(self):
        alert = wcs.finding_to_alert(FINDING)
        assert alert["log_agent"] == {"name": "fw-01"} and alert["log_rule"] == {"id": "fw-77"}
        assert FINDING["agent"] == {"name": "fw-01"}  # input untouched

    def test_fim_event(self):
        event = {"event": {"dataset": "wazuh.fim", "action": "created"}, "file": {"path": "/etc/x"}}
        assert wcs.finding_to_alert(event)["syscheck"] == {"path": "/etc/x", "event": "added"}

    def test_null_fields(self):
        alert = wcs.finding_to_alert({"wazuh": None, "data": None})
        assert alert["agent"] == {"id": None, "name": None} and "rule" not in alert

    @pytest.mark.parametrize(
        "min_level,expected",
        [
            (0, ["informational", "low", "medium", "high", "critical"]),
            (7, ["medium", "high", "critical"]),
            (12, ["high", "critical"]),
            (15, ["critical"]),
            (16, []),
        ],
    )
    def test_level_threshold(self, min_level, expected):
        assert wcs.severities_at_or_above(min_level) == expected

    def test_sca_summary_scores_applicable_checks(self):
        row = wcs.sca_policy_summary({"id": "cis", "name": "CIS"}, {"Passed": 6, "Failed": 2, "Not applicable": 2}, 10)
        assert (row["pass"], row["fail"], row["invalid"], row["score"]) == (6, 2, 2, 75)


# ---------------------------------------------------------------------------
# Indexer queries on 5.x
# ---------------------------------------------------------------------------


class TestAlertQueries:
    @pytest.mark.asyncio
    async def test_filters_use_wcs_fields(self):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: hits(FINDING)})
        result = await backend.client._indexer_client.get_alerts(
            limit=10,
            rule_id="r1",
            level="12",
            agent_id="003",
            srcip="203.0.113.9",
            dstip="10.0.0.5",
            timestamp_start="now-1d",
            rule_groups=["attack.persistence"],
        )
        index, body = backend.searches[0]
        assert index == wcs.FINDINGS_INDEX
        assert body["query"]["bool"]["must_not"] == V5_FINDINGS_ONLY
        must = body["query"]["bool"]["must"][0]["bool"]["must"]
        assert {"term": {"wazuh.rule.id": "r1"}} in must
        assert {"term": {"wazuh.agent.id": "003"}} in must
        assert {"terms": {"wazuh.rule.level": ["high", "critical"]}} in must
        assert {"term": {"source.ip": "203.0.113.9"}} in must
        assert {"term": {"destination.ip": "10.0.0.5"}} in must
        assert {"range": {"@timestamp": {"gte": "now-1d"}}} in must
        groups = next(c for c in must if "bool" in c)["bool"]["should"]
        assert {"terms": {"wazuh.rule.tags": ["attack.persistence"]}} in groups
        assert body["sort"] == [{"@timestamp": {"order": "desc"}}]
        assert result["data"]["affected_items"][0]["rule"]["level"] == 14

    @pytest.mark.asyncio
    async def test_tool_output_is_the_4x_shape(self, monkeypatch):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: hits(FINDING)})
        error, text = await call(monkeypatch, backend, "get_wazuh_alerts", {"limit": 5})
        assert not error, text
        alert = payload(text)["data"]["affected_items"][0]
        assert alert["agent"] == {"id": "003", "name": "web-01"}
        assert alert["rule"]["level"] == 14 and alert["srcip"] == "203.0.113.9"

    @pytest.mark.asyncio
    async def test_aggregation(self):
        agg = {
            "hits": {"total": {"value": 9}},
            "aggregations": {
                "by_rule": {
                    "buckets": [{"key": "r1", "doc_count": 9, "info": {"hits": {"hits": [{"_source": FINDING}]}}}]
                },
                "by_level": {"buckets": [{"key": "high", "doc_count": 9}]},
                "by_agent": {"buckets": [{"key": "web-01", "doc_count": 9}]},
            },
        }
        backend = Backend(indexer={wcs.FINDINGS_INDEX: agg})
        result = await backend.client.get_alerts_aggregated()
        aggs = backend.searches[0][1]["aggs"]
        assert aggs["by_rule"]["terms"]["field"] == "wazuh.rule.id"
        assert aggs["by_level"]["terms"]["field"] == "wazuh.rule.level"
        assert aggs["by_agent"]["terms"]["field"] == "wazuh.agent.name"
        assert result["by_level"] == [{"level": 14, "severity": "high", "count": 9}]
        assert result["top_rules"][0]["description"] == "Sudo command targeting a persistence path"

    @pytest.mark.asyncio
    async def test_fim_deleted_evidence_comes_from_events(self):
        event = {
            "@timestamp": "2026-12-16T11:00:00Z",
            "event": {"dataset": "wazuh.fim", "action": "deleted"},
            "file": {"path": "/tmp/x"},
            "wazuh": {"agent": {"id": "003"}},
        }
        backend = Backend(indexer={wcs.EVENTS_INDEX: hits(event)})
        result = await backend.client.check_file_quarantine("003", "/tmp/x")
        index, body = backend.searches[0]
        assert index == wcs.EVENTS_INDEX
        assert {"term": {"event.action": "deleted"}} in body["query"]["bool"]["filter"]
        assert result["data"]["quarantined"] and result["data"]["removed_at"] == "2026-12-16T11:00:00Z"


class TestVulnerabilityQueries:
    @pytest.mark.asyncio
    async def test_alias_and_agent_fields(self):
        source = {"vulnerability": {"id": "CVE-1", "severity": "High"}, "wazuh": {"agent": {"id": "003", "name": "w"}}}
        backend = Backend(indexer={wcs.VULNERABILITY_INDEX: hits(source)})
        result = await backend.client.get_vulnerabilities(agent_id="003")
        index, body = backend.searches[0]
        assert index == "wazuh-states-vulnerabilities"
        assert {"term": {"wazuh.agent.id": "003"}} in body["query"]["bool"]["must"]
        assert result["data"]["affected_items"][0]["agent"] == {"id": "003", "name": "w"}

    @pytest.mark.asyncio
    async def test_summary_and_grouping(self):
        backend = Backend()
        await backend.client._indexer_client.get_vulnerability_summary(agent_id="003")
        await backend.client.get_vulnerabilities(group_by="agent")
        (summary_index, summary), (group_index, grouped) = backend.searches
        assert summary_index == group_index == "wazuh-states-vulnerabilities"
        assert summary["aggs"]["by_agent"]["cardinality"]["field"] == "wazuh.agent.id"
        assert grouped["aggs"]["groups"]["terms"]["field"] == "wazuh.agent.id"


# ---------------------------------------------------------------------------
# Manager API replacements on 5.x
# ---------------------------------------------------------------------------

PROCESS = {
    "process": {"pid": 4242, "name": "sshd", "command_line": "/usr/sbin/sshd -D", "parent": {"pid": 1}, "state": "S"},
    "state": {"modified_at": "2026-12-16T09:00:00Z"},
    "wazuh": {"agent": {"id": "003"}},
}
PORT = {
    "source": {"ip": "0.0.0.0", "port": 22},
    "destination": {"ip": "0.0.0.0", "port": 0},
    "network": {"transport": "tcp"},
    "interface": {"state": "listening"},
    "process": {"pid": 4242, "name": "sshd"},
    "wazuh": {"agent": {"id": "003"}},
}


def package(arch, version="5.2.21-2ubuntu4"):
    return {
        "package": {"name": "bash", "version": version, "architecture": arch, "type": "deb", "vendor": "Ubuntu"},
        "state": {"modified_at": "2026-12-16T08:00:00Z"},
        "wazuh": {"agent": {"id": "003"}},
    }


class TestInventory:
    @pytest.mark.asyncio
    async def test_processes_and_ports(self):
        backend = Backend(
            indexer={"wazuh-states-inventory-processes": hits(PROCESS), "wazuh-states-inventory-ports": hits(PORT)}
        )
        processes = (await backend.client.get_agent_processes("003", 10))["data"]["affected_items"]
        ports = (await backend.client.get_agent_ports("003", 10))["data"]["affected_items"]
        assert processes[0]["pid"] == 4242 and processes[0]["ppid"] == 1 and processes[0]["cmd"] == "/usr/sbin/sshd -D"
        assert processes[0]["scan"] == {"time": "2026-12-16T09:00:00Z"}
        assert ports[0]["local"] == {"ip": "0.0.0.0", "port": 22} and ports[0]["protocol"] == "tcp"
        assert backend.manager_paths() == []

    @pytest.mark.asyncio
    async def test_check_process_filters_by_pid(self):
        backend = Backend(indexer={"wazuh-states-inventory-processes": hits(PROCESS)})
        result = await backend.client.check_process("003", 4242)
        assert result["data"]["running"] and result["data"]["inventory_scan_time"] == "2026-12-16T09:00:00Z"
        assert {"term": {"process.pid": 4242}} in backend.searches[0][1]["query"]["bool"]["filter"]

    @pytest.mark.asyncio
    async def test_needs_the_indexer(self):
        backend = Backend(with_indexer=False)
        with pytest.raises(IndexerNotConfiguredError, match="Wazuh 5.x"):
            await backend.client.get_agent_processes("003", 10)


class TestSca:
    @pytest.mark.asyncio
    async def test_policy_summary(self):
        agg = {
            "aggregations": {
                "policies": {
                    "buckets": [
                        {
                            "key": "cis_ubuntu24",
                            "doc_count": 10,
                            "info": {"hits": {"hits": [{"_source": {"policy": {"name": "CIS Ubuntu 24.04"}}}]}},
                            "results": {
                                "buckets": [{"key": "Passed", "doc_count": 7}, {"key": "Failed", "doc_count": 3}]
                            },
                        }
                    ]
                }
            }
        }
        backend = Backend(indexer={"wazuh-states-sca": agg})
        items = (await backend.client._sca_policies("003"))["data"]["affected_items"]
        assert items == [
            {
                "policy_id": "cis_ubuntu24",
                "name": "CIS Ubuntu 24.04",
                "description": None,
                "references": None,
                "pass": 7,
                "fail": 3,
                "invalid": 0,
                "total_checks": 10,
                "score": 70,
            }
        ]

    @pytest.mark.asyncio
    async def test_policy_checks_use_4x_result_values(self):
        checks = [
            {"check": {"id": "1", "name": "a", "result": "Passed"}, "policy": {"id": "cis"}},
            {"check": {"id": "2", "name": "b", "result": "Failed", "remediation": "fix"}, "policy": {"id": "cis"}},
        ]
        backend = Backend(indexer={"wazuh-states-sca": hits(*checks)})
        result = (await backend.client.get_sca_policy_checks("003", "cis"))["data"]
        assert (result["passed"], result["failed"], result["score"]) == (1, 1, 50)
        assert result["failed_checks"][0]["remediation"] == "fix"


class TestManagerEndpoints:
    NODE = {"/cluster/local/info": (200, {"affected_items": [{"node": "master-node", "type": "master"}]})}

    @pytest.mark.asyncio
    async def test_logs_go_to_the_local_node(self):
        backend = Backend(manager={**self.NODE, "/cluster/master-node/logs": (200, {"affected_items": []})})
        await backend.client.get_manager_error_logs(50)
        await backend.client.search_manager_logs("sshd", 10)
        assert backend.manager_paths() == [
            "/cluster/local/info",
            "/cluster/master-node/logs",
            "/cluster/master-node/logs",
        ]
        assert backend.requests[-1][2] == {"search": "sshd", "limit": "10"}

    @pytest.mark.asyncio
    async def test_statistics(self):
        backend = Backend(manager={**self.NODE, "/cluster/master-node/daemons/stats": (200, {"affected_items": []})})
        await backend.client.get_wazuh_statistics()
        await backend.client.get_log_collector_stats()
        await backend.client.get_remoted_stats()
        assert backend.manager_paths()[1:] == ["/cluster/master-node/daemons/stats"] * 3
        with pytest.raises(WazuhV5Unsupported, match="weekly"):
            await backend.client.get_weekly_stats()

    @pytest.mark.asyncio
    async def test_manager_restart_is_limited_to_this_node(self):
        backend = Backend(manager={**self.NODE, "/cluster/restart": (200, {"affected_items": ["master-node"]})})
        await backend.client.restart_service("manager")
        assert backend.requests[-1] == ("PUT", "/cluster/restart", {"nodes_list": "master-node"})

    @pytest.mark.asyncio
    async def test_agent_restart_is_unchanged(self):
        backend = Backend(manager={"/agents/003/restart": (200, {"affected_items": ["003"]})})
        await backend.client.restart_service("003")
        assert backend.requests[-1][:2] == ("PUT", "/agents/003/restart")

    @pytest.mark.asyncio
    async def test_rules_summary_reads_the_ruleset_index(self):
        agg = {
            "hits": {"total": {"value": 3}},
            "aggregations": {
                "by_level": {"buckets": [{"key": "high", "doc_count": 2}, {"key": "low", "doc_count": 1}]},
                "by_tag": {"buckets": [{"key": "attack.t1059", "doc_count": 2}]},
            },
        }
        backend = Backend(indexer={"wazuh-threatintel-rules": agg})
        data = (await backend.client.get_rules_summary())["data"]
        assert data["total_rules"] == 3
        assert data["by_severity"] == {"high": 2, "low": 1} and data["by_level"] == {14: 2, 6: 1}
        assert data["top_groups"] == {"attack.t1059": 2}
        assert backend.manager_paths() == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("method", ["get_rules", "get_decoders", "get_cdb_lists"])
    async def test_removed_helpers_say_so(self, method):
        with pytest.raises(WazuhV5Unsupported, match="removed in Wazuh 5.0"):
            await getattr(Backend().client, method)()


STREAM = "wazuh-findings-v5-mcp-requests"
AGENT_003 = {"/agents": (200, {"affected_items": [{"id": "003", "name": "web-01", "status": "active"}]})}
NO_AGENT = {"/agents": (200, {"affected_items": []})}


def ar_doc(executable, event_id, location="local", agent="003", kind="stateless", timeout=None, ts=None, name=None):
    response = {"name": name or f"mcp-{executable}", "executable": executable, "location": location, "type": kind}
    if location == "defined-agent":
        response["agent_id"] = agent
    if timeout is not None:
        response["stateful_timeout"] = timeout
    return {
        "@timestamp": ts or datetime.now(timezone.utc).isoformat(),
        "event": {"index": ".ds-wazuh-findings-v5-mcp-requests-000001", "doc_id": event_id},
        "wazuh": {"active_response": response, "agent": {"id": agent}},
    }


def ar_hits(*docs):
    return {"hits": {"total": {"value": len(docs)}, "hits": [{"_source": d} for d in docs]}}


def event_hits(**events):
    return {"hits": {"hits": [{"_id": i, "_source": src} for i, src in events.items()]}}


EVENT_INDEX = ".ds-wazuh-findings-v5-mcp-requests-000001"


class TestActiveResponse:
    """5.0 has no active-response API: requests go through an Active Response monitor, history
    comes from the wazuh-active-responses data stream."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tool,arguments",
        [
            ("wazuh_block_ip", {"ip_address": "203.0.113.9", "agent_id": "003"}),
            ("wazuh_isolate_host", {"agent_id": "003"}),
            ("wazuh_active_response", {"command": "restart-wazuh", "agent_id": "003"}),
        ],
    )
    async def test_refused_without_a_request_stream(self, monkeypatch, tool, arguments):
        backend = Backend(manager=AGENT_003)
        error, text = await call(monkeypatch, backend, tool, arguments, scopes=("wazuh:read", "wazuh:write"))
        assert error and "Wazuh 5.0 removed PUT /active-response" in text
        assert not any(p == "/active-response" for _, p, _ in backend.requests)
        assert backend.writes == []

    @pytest.mark.asyncio
    async def test_block_ip_writes_one_request(self, monkeypatch):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        error, text = await call(
            monkeypatch,
            backend,
            "wazuh_block_ip",
            {"ip_address": "203.0.113.9", "agent_id": "003"},
            scopes=("wazuh:read", "wazuh:write"),
        )
        assert not error, text
        [(index, doc_id, doc)] = backend.writes
        assert index == STREAM
        assert doc["event"]["action"] == "block-ip"
        assert doc["source"] == {"ip": "203.0.113.9"}
        assert doc["wazuh"] == {"agent": {"id": "003"}}
        assert doc["tags"] == [wcs.AR_REQUEST_TAG]
        result = payload(text)["data"]
        assert result["execution_status"] == "requested" and result["request_id"] == doc_id
        assert not any(p == "/active-response" for _, p, _ in backend.requests)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method,args,action,fields",
        [
            ("block_ip", ("203.0.113.9", None, True), "block-ip-all", {"source": {"ip": "203.0.113.9"}}),
            ("firewall_drop", ("003", "203.0.113.9"), "block-ip", {"source": {"ip": "203.0.113.9"}}),
            ("host_deny", ("003", "203.0.113.9"), "block-ip", {"source": {"ip": "203.0.113.9"}}),
            ("disable_user", ("003", "alice"), "disable-account", {"user": {"name": "alice"}}),
            ("kill_process", ("003", 4242), "kill-process", {"process": {"pid": 4242}}),
            ("quarantine_file", ("003", "/tmp/x.sh"), "quarantine-file", {"file": {"path": "/tmp/x.sh"}}),
            ("isolate_host", ("003",), "isolate-host", {}),
        ],
    )
    async def test_each_action(self, method, args, action, fields):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        await getattr(backend.client, method)(*args)
        [(_, _, doc)] = backend.writes
        assert doc["event"]["action"] == action
        for key, value in fields.items():
            assert doc[key] == value
        assert ("wazuh" in doc) == (action != "block-ip-all")

    @pytest.mark.asyncio
    async def test_unknown_agent_writes_nothing(self):
        backend = Backend(manager=NO_AGENT, ar_stream=STREAM)
        with pytest.raises(ValueError, match="not found"):
            await backend.client.isolate_host("042")
        assert backend.writes == []

    @pytest.mark.asyncio
    async def test_guards_still_apply(self):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        with pytest.raises(ValueError, match="protected"):
            await backend.client.block_ip("127.0.0.1", "003")
        with pytest.raises(ValueError, match="explicit target"):
            await backend.client.block_ip("203.0.113.9")
        assert backend.writes == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method,args",
        [
            ("run_active_response", ("003", "restart-wazuh")),
            ("firewall_allow", ("003", "203.0.113.9")),
            ("restore_file", ("003", "/tmp/x.sh")),
        ],
    )
    async def test_no_5x_equivalent_is_refused(self, method, args):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        backend.client._ar_firewall_undo_command = "!undo"
        with pytest.raises(WazuhV5Unsupported, match="no Wazuh 5.x equivalent"):
            await getattr(backend.client, method)(*args)
        assert backend.writes == []

    @pytest.mark.asyncio
    async def test_a_write_that_already_landed_counts_as_written(self):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        backend.write_status = 409
        result = await backend.client.isolate_host("003")
        assert result["data"]["execution_status"] == "requested"

    @pytest.mark.asyncio
    async def test_a_refused_write_says_what_to_grant(self):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        backend.write_status = 403
        with pytest.raises(ValueError, match="'index' action group"):
            await backend.client.isolate_host("003")

    @pytest.mark.asyncio
    async def test_no_writes_through_cross_cluster_search(self):
        backend = Backend(manager=AGENT_003, ar_stream=STREAM)
        backend.client._indexer_client.ccs_prefix = "eu"
        with pytest.raises(ValueError, match="cross-cluster"):
            await backend.client.isolate_host("003")
        assert backend.writes == []

    # --- history -----------------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_blocked_ip_from_the_response_stream(self):
        backend = Backend(
            indexer={
                wcs.ACTIVE_RESPONSES_INDEX: ar_hits(ar_doc("block-ip", "e1"), ar_doc("block-ip", "e2")),
                EVENT_INDEX: event_hits(
                    e1={"source": {"ip": "203.0.113.9"}, "tags": [wcs.AR_REQUEST_TAG]},
                    e2={"source": {"ip": "198.51.100.1"}},
                ),
            }
        )
        result = (await backend.client.check_blocked_ip("203.0.113.9", agent_id="003"))["data"]
        assert result["blocked"] is True and result["matching_responses"] == 1
        assert result["responses"][0]["event_id"] == "e1"
        index, body = backend.searches[0]
        assert index == wcs.ACTIVE_RESPONSES_INDEX
        assert {"range": {"@timestamp": {"gte": "now-24h"}}} in body["query"]["bool"]["filter"]
        assert backend.searches[1][0] == EVENT_INDEX
        assert body["sort"] == [{"@timestamp": {"order": "desc"}}]

    @pytest.mark.asyncio
    async def test_an_expired_stateful_block_is_not_active(self):
        old = "2026-01-01T00:00:00.123456789Z"
        backend = Backend(
            indexer={
                wcs.ACTIVE_RESPONSES_INDEX: ar_hits(ar_doc("block-ip", "e1", kind="stateful", timeout=180, ts=old)),
                EVENT_INDEX: event_hits(e1={"source": {"ip": "203.0.113.9"}}),
            }
        )
        result = (await backend.client.check_blocked_ip("203.0.113.9"))["data"]
        assert result["blocked"] is False and result["matching_responses"] == 1
        assert result["responses"][0]["expires_at"].startswith("2026-01-01T00:03:00")

    @pytest.mark.asyncio
    async def test_no_response_is_not_blocked(self):
        backend = Backend()
        result = (await backend.client.check_blocked_ip("203.0.113.9"))["data"]
        assert result["blocked"] is False and result["matching_responses"] == 0

    @pytest.mark.asyncio
    async def test_unanswered_requests_are_pending(self):
        backend = Backend(
            ar_stream=STREAM,
            indexer={STREAM: {"hits": {"hits": [{"_id": "r1"}, {"_id": "r2"}]}}},
        )
        result = (await backend.client.check_blocked_ip("203.0.113.9", agent_id="003"))["data"]
        assert result["blocked"] is False and result["pending_requests"] == 4  # block-ip and block-ip-all

    @pytest.mark.asyncio
    async def test_event_indices_the_manager_would_refuse_are_not_read(self):
        doc = ar_doc("block-ip", "e1")
        doc["event"]["index"] = "wazuh-alerts-4.x-2026.01.01"
        backend = Backend(indexer={wcs.ACTIVE_RESPONSES_INDEX: ar_hits(doc)})
        result = (await backend.client.check_blocked_ip("203.0.113.9"))["data"]
        assert result["matching_responses"] == 0
        assert [i for i, _ in backend.searches] == [wcs.ACTIVE_RESPONSES_INDEX]

    @pytest.mark.asyncio
    async def test_user_status(self):
        old = "2026-01-01T00:00:00Z"
        backend = Backend(
            indexer={
                wcs.ACTIVE_RESPONSES_INDEX: ar_hits(
                    ar_doc("disable-account", "e1", kind="stateful", timeout=600, ts=old),
                    ar_doc("disable-account", "e2"),
                ),
                EVENT_INDEX: event_hits(e1={"user": {"name": "alice"}}, e2={"user": {"name": "bob"}}),
            }
        )
        result = (await backend.client.check_user_status("003", "alice"))["data"]
        assert result["disable_action_found"] and result["enable_action_found"]
        assert result["likely_disabled"] is False

    @pytest.mark.asyncio
    async def test_isolation(self):
        backend = Backend(
            manager=AGENT_003,
            indexer={wcs.ACTIVE_RESPONSES_INDEX: ar_hits(ar_doc("isolate.sh", "e1", location="defined-agent"))},
        )
        result = (await backend.client.check_agent_isolation("003"))["data"]
        assert result["isolation_confirmed"] is True and result["status"] == "active"
        agent_filter = backend.searches[0][1]["query"]["bool"]["filter"][-1]["bool"]["should"]
        assert {"term": {"wazuh.active_response.agent_id": "003"}} in agent_filter
        assert {"term": {"wazuh.active_response.location": "all"}} in agent_filter

    @pytest.mark.asyncio
    async def test_history_needs_the_indexer(self):
        backend = Backend(manager=AGENT_003, with_indexer=False)
        for check in (
            backend.client.check_blocked_ip("203.0.113.9"),
            backend.client.check_agent_isolation("003"),
            backend.client.check_user_status("003", "alice"),
        ):
            with pytest.raises(IndexerNotConfiguredError):
                await check

    @pytest.mark.asyncio
    async def test_aggregations_leave_out_requests(self):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: {"hits": {"total": {"value": 0}}, "aggregations": {}}})
        await backend.client._indexer_client.aggregate_alerts()
        assert backend.searches[0][1]["query"]["bool"]["must_not"] == V5_FINDINGS_ONLY


class TestRequestStreamSetting:
    @pytest.mark.parametrize("raw,expected", [(None, None), ("", None), ("  ", None), (STREAM, STREAM)])
    def test_accepted(self, raw, expected):
        assert normalize_ar_request_stream(raw) == expected

    @pytest.mark.parametrize(
        "raw", ["wazuh-events-v5-mcp", "wazuh-findings-v5*", "wazuh-findings-v5-", "Wazuh-Findings-v5-x", "x/../y"]
    )
    def test_refused(self, raw):
        with pytest.raises(ConfigurationError):
            normalize_ar_request_stream(raw)

    def test_per_cluster(self):
        base = {"id": "c", "wazuh_host": "m", "wazuh_user": "u", "wazuh_pass": "p"}
        assert _cluster_config({**base, "ar_request_stream": STREAM}).wazuh_ar_request_stream == STREAM
        assert _cluster_config(base).wazuh_ar_request_stream is None
        with pytest.raises(ValueError, match="ar_request_stream"):
            _cluster_config({**base, "ar_request_stream": "wazuh-alerts-x"})


# ---------------------------------------------------------------------------
# get_agent_packages (#161)
# ---------------------------------------------------------------------------


class TestAgentPackages:
    @pytest.mark.asyncio
    async def test_v5_exact_match_keeps_every_architecture(self, monkeypatch):
        backend = Backend(
            indexer={"wazuh-states-inventory-packages": hits(package("amd64"), package("i386", "5.2.21-2ubuntu3"))}
        )
        error, text = await call(monkeypatch, backend, "get_agent_packages", {"agent_id": "8", "package_name": "bash"})
        assert not error, text
        data = payload(text)["data"]
        assert data["status"] == "installed" and data["agent_id"] == "008"
        assert [(p["version"], p["architecture"]) for p in data["packages"]] == [
            ("5.2.21-2ubuntu4", "amd64"),
            ("5.2.21-2ubuntu3", "i386"),
        ]
        assert data["inventory_scan_time"] == "2026-12-16T08:00:00Z"
        filters = backend.searches[0][1]["query"]["bool"]["filter"]
        assert {"term": {"wazuh.agent.id": "008"}} in filters and {"term": {"package.name": "bash"}} in filters

    @pytest.mark.asyncio
    async def test_v4_uses_syscollector_packages(self, monkeypatch):
        item = {"name": "bash", "version": "5.1-6ubuntu1.1", "architecture": "amd64", "format": "deb"}
        backend = Backend(
            api_version="v4.14.11",
            manager={
                "/syscollector/008/packages": (
                    200,
                    {
                        "affected_items": [
                            {**item, "scan": {"time": "2026-12-15T00:00:00Z"}},
                            {**item, "name": "bash-completion"},
                        ]
                    },
                )
            },
        )
        error, text = await call(
            monkeypatch,
            backend,
            "get_agent_packages",
            {"agent_id": "008", "package_name": "bash", "architecture": "amd64"},
        )
        assert not error, text
        data = payload(text)["data"]
        assert data["packages"] == [item]  # a partial-name match is dropped
        assert backend.requests[-1][2] == {"name": "bash", "limit": "100", "architecture": "amd64"}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "name, term",
        [
            ("QEMU guest agent (x64)", "QEMU guest agent (x64)"),
            (
                "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135",
                "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135",
            ),
            ("Microsoft Windows Desktop Runtime - 8.0.11 (x64)", "Microsoft Windows Desktop Runtime - 8.0.11 (x64)"),
            ("AT&T Global Network Client", "T Global Network Client"),
            ("Adobe Acrobat® Reader", "Adobe Acrobat® Reader"),
            ("- -Acme (x64)", "Acme (x64)"),
        ],
    )
    async def test_v4_name_the_name_filter_refuses_goes_through_search(self, monkeypatch, name, term):
        """#172: 4.x answers HTTP 400 to `name` values outside [\\w,-.+\\s:]."""
        item = {"name": name, "version": "1.0", "architecture": "x86_64", "format": "win"}
        backend = Backend(
            api_version="v4.14.11",
            manager={
                "/syscollector/001/packages": (
                    200,
                    {"affected_items": [item, {**item, "name": name + " Update"}], "total_affected_items": 2},
                )
            },
        )
        error, text = await call(monkeypatch, backend, "get_agent_packages", {"agent_id": "001", "package_name": name})
        assert not error, text
        data = payload(text)["data"]
        assert data["status"] == "installed" and data["packages"] == [item]
        params = backend.requests[-1][2]
        assert "name" not in params and params["search"] == term and params["offset"] == "0"

    @pytest.mark.asyncio
    async def test_v4_search_reads_every_page(self, monkeypatch):
        name = "QEMU guest agent (x64)"
        backend = Backend(api_version="v4.14.11")
        handle = backend._handle

        def paged(request):
            if request.url.path != "/syscollector/001/packages":
                return handle(request)
            backend.requests.append((request.method, request.url.path, dict(request.url.params)))
            offset = int(request.url.params["offset"])
            other = {"name": "QEMU guest agent tools", "version": "1"}
            items = [other] * 500 if offset == 0 else [{"name": name, "version": "2"}]
            return httpx.Response(200, json={"data": {"affected_items": items, "total_affected_items": 501}})

        backend.client.client = httpx.AsyncClient(transport=httpx.MockTransport(paged))
        error, text = await call(monkeypatch, backend, "get_agent_packages", {"agent_id": "001", "package_name": name})
        assert not error, text
        assert payload(text)["data"]["packages"] == [{"name": name, "version": "2"}]
        assert [p["offset"] for _, path, p in backend.requests if path.endswith("/packages")] == ["0", "500"]

    @pytest.mark.asyncio
    async def test_v4_search_past_the_cap_is_an_error(self, monkeypatch):
        backend = Backend(api_version="v4.14.11")
        handle = backend._handle

        def endless(request):
            if request.url.path != "/syscollector/001/packages":
                return handle(request)
            items = [{"name": "A tool", "version": "1"}] * 500
            return httpx.Response(200, json={"data": {"affected_items": items, "total_affected_items": 50_000}})

        backend.client.client = httpx.AsyncClient(transport=httpx.MockTransport(endless))
        error, text = await call(monkeypatch, backend, "get_agent_packages", {"agent_id": "001", "package_name": "A&B"})
        assert error and "too broad" in text

    @pytest.mark.asyncio
    async def test_v5_unknown_agent_is_an_error(self, monkeypatch):
        backend = Backend(manager={"/agents": (200, {"affected_items": []})})
        error, text = await call(
            monkeypatch, backend, "get_agent_packages", {"agent_id": "999", "package_name": "bash"}
        )
        assert error and "Agent 999 not found" in text

    @pytest.mark.asyncio
    async def test_not_found(self, monkeypatch):
        backend = Backend(manager={"/agents": (200, {"affected_items": [{"id": "008"}]})})
        error, text = await call(
            monkeypatch, backend, "get_agent_packages", {"agent_id": "008", "package_name": "Bash"}
        )
        data = payload(text)["data"]
        assert not error and data["status"] == "not_found" and data["packages"] == []

    @pytest.mark.asyncio
    async def test_unavailable_inventory_is_an_error(self, monkeypatch):
        backend = Backend(api_version="v4.14.11", manager={"/syscollector/008/packages": (403, {})})
        error, _ = await call(monkeypatch, backend, "get_agent_packages", {"agent_id": "008", "package_name": "bash"})
        assert error

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments",
        [
            {"agent_id": "008"},
            {"agent_id": "008", "package_name": " "},
            {"agent_id": "008", "package_name": "bash", "architecture": "amd64; rm"},
            {"package_name": "bash"},
        ],
    )
    async def test_validation(self, monkeypatch, arguments):
        backend = Backend()
        error, _ = await call(monkeypatch, backend, "get_agent_packages", arguments)
        assert error and backend.searches == []

    def test_registered_as_a_read_tool(self):
        from wazuh_mcp_server.toolsets import TOOLSETS

        assert "get_agent_packages" in mcp_server.READ_SCOPE_TOOLS
        assert "get_agent_packages" in TOOLSETS["agents"]


# ---------------------------------------------------------------------------
# Review follow-ups: cold start, unknown version, severity bands
# ---------------------------------------------------------------------------


class TestColdStart:
    """The default auto setting on a client whose HTTP connection does not exist yet."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("api_version", ["v4.14.11", "v5.0.0"])
    async def test_first_call_detects_without_deadlock(self, monkeypatch, api_version):
        import asyncio

        backend = Backend(api_version=api_version, indexer={})
        transport = httpx.MockTransport(backend._handle)
        real = httpx.AsyncClient
        monkeypatch.setattr(client_module.httpx, "AsyncClient", lambda *a, **k: real(transport=transport))
        backend.manager["/security/user/authenticate"] = (200, {"token": "t"})
        backend.manager["/syscollector/001/processes"] = (200, {"affected_items": []})
        client = backend.client
        client.client = None
        client.token = None
        await asyncio.wait_for(client.get_agent_processes("001", 10), timeout=5)
        assert client._detected_major == int(api_version[1])


class TestUnknownVersion:
    """The Manager can't be reached: Indexer tools read the layout from the indices."""

    @staticmethod
    def _manager_down(monkeypatch, backend):
        async def down(*args, **kwargs):
            raise ConnectionError("Manager down")

        monkeypatch.setattr(backend.client, "_request", down)

    @pytest.mark.asyncio
    async def test_4x_indexer_keeps_working(self, monkeypatch):
        backend = Backend(indexer={"wazuh-alerts-*": EMPTY_HITS})
        self._manager_down(monkeypatch, backend)
        await backend.client.get_alerts(limit=5)
        await backend.client.check_blocked_ip("203.0.113.9")
        assert [i for i, _ in backend.searches] == [wcs.FINDINGS_INDEX, "wazuh-alerts-*", "wazuh-alerts-*"]

    @pytest.mark.asyncio
    async def test_5x_findings_are_found(self, monkeypatch):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: {**EMPTY_HITS, "_shards": {"total": 3}}})
        self._manager_down(monkeypatch, backend)
        await backend.client.get_alerts(limit=5)
        await backend.client.check_blocked_ip("203.0.113.9")
        assert [i for i, _ in backend.searches] == [wcs.FINDINGS_INDEX, wcs.FINDINGS_INDEX, wcs.ACTIVE_RESPONSES_INDEX]

    @pytest.mark.asyncio
    async def test_without_an_indexer_the_check_refuses(self, monkeypatch):
        backend = Backend(with_indexer=False)
        self._manager_down(monkeypatch, backend)
        with pytest.raises(client_module.WazuhVersionUnknown):
            await backend.client._ar_history_is_v5()

    @pytest.mark.asyncio
    async def test_a_set_version_needs_no_manager(self, monkeypatch):
        backend = Backend(configured="4", indexer={"wazuh-alerts-*": EMPTY_HITS})
        self._manager_down(monkeypatch, backend)
        await backend.client.get_alerts(limit=5)
        assert backend.searches[0][0] == "wazuh-alerts-*"


class TestSeverityBands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("severity,risk", [("medium", "medium"), ("high", "high"), ("low", "low")])
    async def test_ioc_risk_uses_the_band(self, severity, risk):
        finding = {**FINDING, "wazuh": {**FINDING["wazuh"], "rule": {**FINDING["wazuh"]["rule"], "level": severity}}}
        backend = Backend(indexer={wcs.FINDINGS_INDEX: hits(finding)})
        result = await backend.client.check_ioc_reputation("203.0.113.9", "ip")
        assert result["data"]["risk"] == risk

    def test_missing_level_is_zero(self):
        assert wcs.finding_to_alert({"wazuh": {"rule": {"id": "x"}}})["rule"]["level"] == 0

    def test_port_queues_and_inode(self):
        item = wcs.port_item(
            {"host": {"network": {"egress": {"queue": 1}, "ingress": {"queue": 2}}}, "file": {"inode": 77}}
        )
        assert (item["tx_queue"], item["rx_queue"], item["inode"]) == (1, 2, 77)


class TestRuleIdOn5x:
    @pytest.mark.asyncio
    async def test_uuid_rule_id_filters_findings(self, monkeypatch):
        backend = Backend(indexer={wcs.FINDINGS_INDEX: EMPTY_HITS})
        rule = "8784f095-729a-5912-9315-119722b444ed"
        error, text = await call(monkeypatch, backend, "get_wazuh_alerts", {"rule_id": rule})
        assert not error, text
        assert {"term": {"wazuh.rule.id": rule}} in backend.searches[0][1]["query"]["bool"]["must"][0]["bool"]["must"]

    @pytest.mark.parametrize("bad", ["8784f095", "1234567", "abc", "8784f095-729a-5912-9315-119722b444ed; x"])
    def test_other_formats_are_refused(self, bad):
        from wazuh_mcp_server.security import ToolValidationError, validate_rule_id

        with pytest.raises(ToolValidationError):
            validate_rule_id(bad)


# ---------------------------------------------------------------------------
# GET /agents fields
# ---------------------------------------------------------------------------

AGENT = {"id": "001", "name": "web", "status": "active", "group": ["default"]}


class TestAgentFields:
    """Wazuh 5.0 dropped node_name, configSum and mergedSum; selecting one is error 1724 (HTTP 400)."""

    @staticmethod
    def _selected(backend):
        return [set(p["select"].split(",")) for m, path, p in backend.requests if path == "/agents"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("method", ["check_agent_health", "get_agent_configuration"])
    async def test_not_selected_on_v5(self, method):
        backend = Backend(manager={"/agents": (200, {"affected_items": [AGENT]})})
        await getattr(backend.client, method)("001")
        [selected] = self._selected(backend)
        assert not selected & client_module.V4_ONLY_AGENT_FIELDS
        assert {"id", "name", "status", "group"} <= selected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method,fields",
        [("check_agent_health", {"node_name"}), ("get_agent_configuration", {"configSum", "mergedSum"})],
    )
    async def test_still_selected_on_v4(self, method, fields):
        backend = Backend(api_version="v4.14.11", manager={"/agents": (200, {"affected_items": [AGENT]})})
        await getattr(backend.client, method)("001")
        [selected] = self._selected(backend)
        assert fields <= selected

    @pytest.mark.asyncio
    async def test_health_without_node_name(self):
        backend = Backend(manager={"/agents": (200, {"affected_items": [AGENT]})})
        result = await backend.client.check_agent_health("001")
        assert result["data"]["health"] == "healthy" and result["data"]["node_name"] is None


class TestLegacyAlerts:
    @pytest.mark.asyncio
    async def test_alert_search_skips_migrated_4x_alerts(self):
        backend = Backend()
        await backend.client.get_alerts(limit=5)
        must_not = backend.searches[0][1]["query"]["bool"]["must_not"]
        assert {"wildcard": {"_index": "*legacy-4x*"}} in must_not
