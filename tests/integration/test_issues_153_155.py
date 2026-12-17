"""Regression tests for #153 (wildcard search), #154 (standalone Manager) and #155 (vulnerability group_by)."""

import os

os.environ.setdefault("WAZUH_HOST", "localhost")
os.environ.setdefault("WAZUH_USER", "test")
os.environ.setdefault("WAZUH_PASS", "test")
os.environ.setdefault("AUTH_MODE", "none")

import json  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402

import wazuh_mcp_server.server as mcp_server  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402


class Backend:
    """A Manager and an Indexer behind httpx.MockTransport."""

    def __init__(self, manager=None, indexer=None):
        self.manager = manager or {}
        self.indexer = indexer or {}
        self.searches = []
        self.paths = []
        self.expire_once = False
        self.client = WazuhClient(
            WazuhConfig(
                wazuh_host="localhost",
                wazuh_user="u",
                wazuh_pass="p",
                wazuh_indexer_host="localhost",
                verify_ssl=False,
                wazuh_api_version="4",
            )
        )
        transport = httpx.MockTransport(self._handle)
        self.client.client = httpx.AsyncClient(transport=transport)
        self.client.token = "stale"
        indexer_client = self.client._indexer_client
        indexer_client.client = httpx.AsyncClient(transport=transport)
        indexer_client._initialized = True

    def _handle(self, request):
        path = request.url.path
        self.paths.append(path)
        if path.endswith("/_search"):
            self.searches.append((path, json.loads(request.content)))
            return httpx.Response(200, json=self.indexer)
        if path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "fresh"}})
        if self.expire_once and request.headers["Authorization"] == "Bearer stale":
            return httpx.Response(401, json={})
        status, data = self.manager.get(path, (404, {}))
        return httpx.Response(status, json={"data": data})


async def call(monkeypatch, backend, name, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": backend.client}, "default", False))
    session = mcp_server.MCPSession("test", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments}, session)
    return result.get("isError", False), result["content"][0]["text"]


class TestWildcardSearch:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("query", ["*", "**", " * ", "?"])
    async def test_wildcard_leaves_only_the_filters(self, monkeypatch, query):
        backend = Backend(indexer={"hits": {"total": {"value": 0}, "hits": []}})
        error, _ = await call(monkeypatch, backend, "search_security_events", {"query": query, "rule_id": "23502"})
        assert not error
        clauses = backend.searches[0][1]["query"]["bool"]["must"]
        assert {"term": {"rule.id": "23502"}} in clauses
        assert not any("simple_query_string" in c for c in clauses)

    @pytest.mark.asyncio
    async def test_text_queries_are_unchanged(self, monkeypatch):
        backend = Backend(indexer={"hits": {"total": {"value": 0}, "hits": []}})
        await call(monkeypatch, backend, "search_security_events", {"query": "sshd AND fail*"})
        clauses = backend.searches[0][1]["query"]["bool"]["must"]
        assert [c["simple_query_string"]["query"] for c in clauses if "simple_query_string" in c] == ["sshd + fail*"]


DISABLED = {"enabled": "no", "running": "no"}
CLUSTER_TOOLS = [
    ("get_wazuh_cluster_nodes", "/cluster/nodes"),
    ("get_wazuh_cluster_health", "/cluster/healthcheck"),
]


class TestStandaloneManager:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool,path", CLUSTER_TOOLS)
    @pytest.mark.parametrize("expired_token", [False, True])
    async def test_disabled_cluster_reports_the_manager(self, monkeypatch, tool, path, expired_token):
        backend = Backend(
            {
                path: (400, {}),
                "/cluster/status": (200, DISABLED),
                "/manager/info": (200, {"affected_items": [{"version": "v4.14.1", "type": "server", "path": "/x"}]}),
                "/": (200, {"hostname": "wazuh.manager"}),
            }
        )
        backend.expire_once = expired_token
        error, text = await call(monkeypatch, backend, tool, {})
        assert not error, text
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["cluster"] == "disabled"
        assert data["affected_items"] == [{"name": "wazuh.manager", "version": "v4.14.1", "type": "server"}]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool,path", CLUSTER_TOOLS)
    async def test_disabled_cluster_without_manager_read(self, monkeypatch, tool, path):
        backend = Backend(
            {
                path: (400, {}),
                "/cluster/status": (200, DISABLED),
                "/manager/info": (403, {}),
                "/": (403, {}),
            }
        )
        error, text = await call(monkeypatch, backend, tool, {})
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert not error and data["cluster"] == "disabled" and data["affected_items"] == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool,path", CLUSTER_TOOLS)
    @pytest.mark.parametrize(
        "status,cluster_status",
        [
            (400, (200, {"enabled": "yes", "running": "no"})),  # an enabled cluster that is down is an outage
            (400, (403, {})),
            (403, (200, DISABLED)),  # not the "cluster disabled" answer
        ],
    )
    async def test_other_failures_stay_errors(self, monkeypatch, tool, path, status, cluster_status):
        backend = Backend({path: (status, {}), "/cluster/status": cluster_status})
        error, text = await call(monkeypatch, backend, tool, {})
        assert error and path in text

    @pytest.mark.asyncio
    async def test_client_error_after_reauth_counts_as_alive(self):
        backend = Backend({"/cluster/nodes": (400, {})})
        backend.expire_once = True
        with pytest.raises(ValueError) as exc:
            await backend.client._execute_request("GET", "/cluster/nodes")
        assert exc.value._service_alive and exc.value._http_status == 400

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [429, 503])
    async def test_retryable_error_after_reauth_propagates(self, monkeypatch, status):
        waits = []

        async def fake_sleep(seconds):
            waits.append(seconds)

        monkeypatch.setattr("wazuh_mcp_server.api.wazuh_client.asyncio.sleep", fake_sleep)
        backend = Backend({"/cluster/nodes": (status, {})})
        backend.expire_once = True
        with pytest.raises(httpx.HTTPStatusError):
            await backend.client._execute_request("GET", "/cluster/nodes")
        assert bool(waits) == (status == 429)  # Retry-After is honoured


def _agg(*buckets, total_groups=1):
    return {
        "hits": {"total": {"value": 24000}, "hits": []},
        "aggregations": {
            "groups": {"buckets": list(buckets)},
            "total_groups": {"value": total_groups},
            "total_agents": {"value": 134},
        },
    }


class TestVulnerabilityGroupBy:
    @pytest.mark.asyncio
    async def test_group_by_cve(self, monkeypatch):
        bucket = {
            "key": "CVE-2024-5535",
            "doc_count": 90,
            "agents": {"value": 80},
            "max_score": {"value": 9.100000381469727},
            "severity": {"buckets": [{"key": "Critical"}]},
            "packages": {"buckets": [{"key": "openssl"}, {"key": "libssl3"}]},
        }
        backend = Backend(indexer=_agg(bucket, total_groups=300))
        arguments = {"group_by": "cve", "min_score": 9, "agent_id": "1", "package_name": "openssl", "limit": 1}
        error, text = await call(monkeypatch, backend, "get_wazuh_critical_vulnerabilities", arguments)
        assert not error, text
        result = json.loads(text.split("\n", 1)[1])
        assert result["data"]["total_findings"] == 24000 and result["data"]["affected_agents"] == 134
        assert result["data"]["groups"] == [
            {
                "cve": "CVE-2024-5535",
                "severity": "Critical",
                "findings": 90,
                "affected_agents": 80,
                "max_score": 9.1,
                "top_packages": ["openssl", "libssl3"],
            }
        ]
        assert "1 of about 300 groups" in result["_warning"]

        path, body = backend.searches[0]
        assert path == "/wazuh-states-vulnerabilities-*/_search" and body["size"] == 0
        assert body["aggs"]["groups"]["terms"] == {
            "field": "vulnerability.id",
            "size": 1,
            "shard_size": 5000,
            "order": [{"agents": "desc"}, {"_count": "desc"}],
        }
        assert body["query"]["bool"]["must"] == [
            {"term": {"agent.id": "001"}},
            {"term": {"vulnerability.severity": "Critical"}},
            {"term": {"package.name": "openssl"}},
            {"range": {"vulnerability.score.base": {"gte": 9.0}}},
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "group_by,field,expected",
        [
            (
                "package",
                "package.name",
                {"package": "k", "findings": 5, "affected_agents": 2, "unique_cves": 3, "max_score": None},
            ),
            (
                "agent",
                "agent.id",
                {
                    "agent": {"id": "k", "name": "web-01"},
                    "findings": 5,
                    "unique_cves": 3,
                    "max_score": None,
                    "top_packages": [],
                },
            ),
        ],
    )
    async def test_other_groupings(self, monkeypatch, group_by, field, expected):
        bucket = {
            "key": "k",
            "doc_count": 5,
            "agents": {"value": 2},
            "cves": {"value": 3},
            "max_score": {"value": None},
            "name": {"buckets": [{"key": "web-01"}]},
        }
        backend = Backend(indexer=_agg(bucket))
        error, text = await call(monkeypatch, backend, "get_wazuh_vulnerabilities", {"group_by": group_by})
        result = json.loads(text.split("\n", 1)[1])
        assert not error and result["data"]["groups"] == [expected] and "_warning" not in result
        body = backend.searches[0][1]
        terms = body["aggs"]["groups"]["terms"]
        assert terms["field"] == field and body["query"] == {"match_all": {}}
        # every sub-aggregation used for ordering must exist, or OpenSearch answers 400
        for clause in terms.get("order", []):
            for key in clause:
                assert key == "_count" or key in body["aggs"]["groups"]["aggs"]

    @pytest.mark.asyncio
    async def test_warns_when_the_estimate_misses_omitted_groups(self, monkeypatch):
        response = _agg({"key": "k", "doc_count": 5})
        response["aggregations"]["groups"]["sum_other_doc_count"] = 3
        _, text = await call(monkeypatch, Backend(indexer=response), "get_wazuh_vulnerabilities", {"group_by": "cve"})
        assert "_warning" in json.loads(text.split("\n", 1)[1])

    @pytest.mark.asyncio
    async def test_filters_apply_to_record_mode(self, monkeypatch):
        backend = Backend(indexer={"hits": {"total": {"value": 0}, "hits": []}})
        arguments = {"min_score": 0, "package_name": "Microsoft Edge"}
        error, _ = await call(monkeypatch, backend, "get_wazuh_vulnerabilities", arguments)
        assert not error
        assert backend.searches[0][1]["query"]["bool"]["must"] == [
            {"term": {"package.name": "Microsoft Edge"}},
            {"range": {"vulnerability.score.base": {"gte": 0.0}}},
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool", ["get_wazuh_vulnerabilities", "get_wazuh_critical_vulnerabilities"])
    @pytest.mark.parametrize(
        "name,value",
        [
            ("group_by", "host"),
            ("group_by", ["cve"]),
            ("min_score", 11),
            ("min_score", -1),
            ("min_score", True),
            ("min_score", "nan"),
            ("package_name", 5),
            ("package_name", "a\nb"),
            ("package_name", "x" * 257),
        ],
    )
    async def test_invalid_values_refused(self, monkeypatch, tool, name, value):
        backend = Backend()
        error, text = await call(monkeypatch, backend, tool, {name: value})
        assert error and name in text and not backend.searches
