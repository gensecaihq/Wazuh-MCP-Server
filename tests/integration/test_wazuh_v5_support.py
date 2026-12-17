"""Unit tests for dual-mode Wazuh 4.x / 5.x support."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from wazuh_mcp_server.api.wazuh_client import WazuhClient
from wazuh_mcp_server.api.wazuh_indexer import (
    ALERTS_INDEX,
    EVENTS_INDEX_V5,
    FINDINGS_INDEX_V5,
    STATES_FIM_INDEX_V5,
    STATES_PORTS_INDEX_V5,
    STATES_PROCESSES_INDEX_V5,
    STATES_SCA_INDEX_V5,
    WazuhIndexerClient,
)
from wazuh_mcp_server.config import ConfigurationError, WazuhConfig, normalize_api_version


class TestNormalizeApiVersion:
    def test_valid_versions(self):
        assert normalize_api_version(None) == "auto"
        assert normalize_api_version("auto") == "auto"
        assert normalize_api_version("4") == "4"
        assert normalize_api_version("4.x") == "4"
        assert normalize_api_version("4.14.1") == "4"
        assert normalize_api_version("5") == "5"
        assert normalize_api_version("5.x") == "5"
        assert normalize_api_version("5.0.0") == "5"

    def test_invalid_version_raises(self):
        with pytest.raises(ConfigurationError):
            normalize_api_version("3.x")


class TestWazuhIndexerV5:
    @pytest.mark.asyncio
    async def test_get_alerts_v5_uses_wcs_and_findings_index(self):
        indexer = WazuhIndexerClient(host="indexer.local", api_major_version=5)
        indexer._search = AsyncMock(
            return_value={
                "hits": {
                    "total": {"value": 1},
                    "hits": [{"_source": {"@timestamp": "2026-12-16T00:00:00Z", "rule": {"id": "sigma-1"}}}],
                }
            }
        )

        res = await indexer.get_alerts(
            limit=10,
            rule_id="sigma-1",
            level="10",
            agent_id="001",
            timestamp_start="now-1h",
            srcip="10.0.0.1",
            dstip="10.0.0.2",
            rule_groups=["authentication"],
        )

        assert res["data"]["total_affected_items"] == 1
        index_arg, query_arg = indexer._search.call_args.args[:2]
        assert index_arg == FINDINGS_INDEX_V5
        assert indexer._search.call_args.kwargs["sort"] == [{"@timestamp": {"order": "desc"}}]
        must = query_arg["bool"]["must"]
        assert {"range": {"event.severity": {"gte": 10}}} in must
        assert {"term": {"source.ip": "10.0.0.1"}} in must
        assert {"term": {"destination.ip": "10.0.0.2"}} in must
        assert {"range": {"@timestamp": {"gte": "now-1h"}}} in must

    @pytest.mark.asyncio
    async def test_get_alerts_v4_unchanged(self):
        indexer = WazuhIndexerClient(host="indexer.local", api_major_version=4)
        indexer._search = AsyncMock(return_value={"hits": {"total": {"value": 0}, "hits": []}})

        await indexer.get_alerts(srcip="10.0.0.1", level="8")

        index_arg, query_arg = indexer._search.call_args.args[:2]
        assert index_arg == ALERTS_INDEX
        must = query_arg["bool"]["must"]
        assert {"term": {"data.srcip": "10.0.0.1"}} in must
        assert {"range": {"rule.level": {"gte": 8}}} in must

    @pytest.mark.asyncio
    async def test_latest_fim_event_v5(self):
        indexer = WazuhIndexerClient(host="indexer.local", api_major_version=5)
        indexer._search = AsyncMock(
            return_value={
                "hits": {"hits": [{"_source": {"@timestamp": "2026-12-16T01:02:03Z", "file": {"path": "/etc/passwd"}}}]}
            }
        )

        hit = await indexer.latest_fim_event("001", "/etc/passwd", "modified")
        assert hit["file"] == {"path": "/etc/passwd"}
        assert hit["timestamp"] == "2026-12-16T01:02:03Z"
        index_arg, query_arg = indexer._search.call_args.args[:2]
        assert index_arg == EVENTS_INDEX_V5
        assert {"term": {"wazuh.agent.id": "001"}} in query_arg["bool"]["filter"]
        assert {"term": {"file.path": "/etc/passwd"}} in query_arg["bool"]["filter"]
        assert {"term": {"event.action": "modified"}} in query_arg["bool"]["filter"]

    @pytest.mark.asyncio
    async def test_state_queries(self):
        indexer = WazuhIndexerClient(host="indexer.local", api_major_version=5)
        indexer._search = AsyncMock(
            return_value={
                "hits": {
                    "total": {"value": 1},
                    "hits": [
                        {
                            "_source": {
                                "process": {
                                    "pid": 4321,
                                    "name": "sshd",
                                    "state": "S",
                                    "command_line": "/usr/sbin/sshd",
                                },
                                "check": {"id": 100, "name": "Ensure SSH", "result": "passed"},
                                "policy": {"id": "cis_ubuntu", "name": "CIS Ubuntu"},
                            }
                        }
                    ],
                }
            }
        )

        await indexer.get_fim_state("001", path="/etc/hosts")
        assert indexer._search.call_args.args[0] == STATES_FIM_INDEX_V5

        sca_checks = await indexer.get_sca_state("001", policy_id="cis_ubuntu")
        assert indexer._search.call_args.args[0] == STATES_SCA_INDEX_V5
        assert sca_checks["data"]["affected_items"][0]["result"] == "passed"
        assert sca_checks["data"]["affected_items"][0]["title"] == "Ensure SSH"

        await indexer.get_ports_state("001")
        assert indexer._search.call_args.args[0] == STATES_PORTS_INDEX_V5

        procs = await indexer.get_processes_state("001", pid=4321)
        assert indexer._search.call_args.args[0] == STATES_PROCESSES_INDEX_V5
        assert {"term": {"process.pid": 4321}} in indexer._search.call_args.args[1]["bool"]["filter"]
        assert procs["data"]["affected_items"][0]["pid"] == 4321
        assert procs["data"]["affected_items"][0]["name"] == "sshd"

    @pytest.mark.asyncio
    async def test_sca_policy_summary_aggregation_v5(self):
        indexer = WazuhIndexerClient(host="indexer.local", api_major_version=5)
        indexer._initialized = True
        indexer._execute_body = AsyncMock(
            return_value={
                "aggregations": {
                    "by_policy": {
                        "buckets": [
                            {
                                "key": "cis_ubuntu",
                                "doc_count": 10,
                                "info": {"hits": {"hits": [{"_source": {"policy": {"name": "CIS Ubuntu"}}}]}},
                                "by_result": {
                                    "buckets": [
                                        {"key": "passed", "doc_count": 7},
                                        {"key": "failed", "doc_count": 3},
                                    ]
                                },
                            }
                        ]
                    }
                }
            }
        )

        res = await indexer.get_sca_state("001")
        policies = res["data"]["affected_items"]
        assert len(policies) == 1
        assert policies[0]["policy_id"] == "cis_ubuntu"
        assert policies[0]["name"] == "CIS Ubuntu"
        assert policies[0]["pass"] == 7
        assert policies[0]["fail"] == 3
        assert policies[0]["total_checks"] == 10
        assert policies[0]["score"] == 70.0


class TestWazuhClientV5Routing:
    def _make_client(self, version: str = "5") -> WazuhClient:
        cfg = WazuhConfig(
            wazuh_host="wazuh.local",
            wazuh_user="wazuh-wui",
            wazuh_pass="secret",
            wazuh_api_version=version,
            wazuh_indexer_host="indexer.local",
            wazuh_indexer_user="admin",
            wazuh_indexer_pass="secret",
        )
        return WazuhClient(cfg)

    @pytest.mark.asyncio
    async def test_auto_detect_v5_updates_indexer(self):
        client = self._make_client(version="auto")
        assert client.api_major_version == 4
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"data": {"api_version": "5.0.0"}}
        client.client = MagicMock()
        client.client.get = AsyncMock(return_value=mock_resp)
        client.token = "jwt-token"

        await client._detect_api_version()
        assert client.is_v5 is True
        assert client._indexer_client.is_v5 is True

    @pytest.mark.asyncio
    async def test_v5_routes_removed_endpoints_to_indexer(self):
        client = self._make_client(version="5")
        expected = {"data": {"affected_items": [{"id": "1"}], "total_affected_items": 1}}
        client._indexer_client.get_security_analytics_rules = AsyncMock(return_value=expected)
        client._indexer_client.get_processes_state = AsyncMock(return_value=expected)
        client._indexer_client.get_ports_state = AsyncMock(return_value=expected)
        client._indexer_client.get_fim_state = AsyncMock(return_value=expected)
        client._indexer_client.get_sca_state = AsyncMock(return_value=expected)

        assert await client._route_v5_request("GET", "/rules", params={"limit": 20, "offset": 40}) == expected
        client._indexer_client.get_security_analytics_rules.assert_awaited_with(limit=20, offset=40, query_text=None)
        assert (
            await client._route_v5_request("GET", "/syscollector/001/processes", params={"q": "pid=123", "limit": 1})
            == expected
        )
        client._indexer_client.get_processes_state.assert_awaited_with("001", limit=1, pid=123)
        assert await client._route_v5_request("GET", "/syscollector/001/ports", params={"limit": 10}) == expected
        assert await client._route_v5_request("GET", "/syscheck/001", params={"q": "file=/etc/passwd"}) == expected
        assert await client._route_v5_request("GET", "/sca/001") == expected
        assert await client._route_v5_request("GET", "/sca/001/checks/cis") == expected
        # /agents still goes to Manager API (returns None from v5 router)
        assert await client._route_v5_request("GET", "/agents") is None

    @pytest.mark.asyncio
    async def test_v5_removed_decoders_and_lists_raise_clear_error(self):
        client = self._make_client(version="5")
        with pytest.raises(ValueError, match="removed in Wazuh 5.x"):
            await client._route_v5_request("GET", "/decoders")
        with pytest.raises(ValueError, match="removed in Wazuh 5.x"):
            await client._route_v5_request("GET", "/lists")
