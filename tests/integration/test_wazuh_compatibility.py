"""Behaviour that differs between Wazuh 4.8.0 and 4.14.11, and the API check tool."""

import copy
import importlib.util
import os
import re
from pathlib import Path

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server.api import wazuh_client as client_module  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("check_wazuh_api", ROOT / "tools" / "check_wazuh_api.py")
check_wazuh_api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_wazuh_api)


def _client(handler):
    client = WazuhClient(WazuhConfig(wazuh_host="localhost", wazuh_user="u", wazuh_pass="p", wazuh_api_version="4"))
    client.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client.token = "t"
    return client


class TestDisableUser:
    def _manager(self, version, sent):
        def handle(request):
            if request.url.path == "/agents":
                if version is None:
                    return httpx.Response(403, json={})
                items = [{"id": "001", "version": version}] if version else [{"id": "001"}]
                return httpx.Response(200, json={"data": {"affected_items": items}})
            sent.append(request)
            return httpx.Response(200, json={"data": {"total_affected_items": 1, "total_failed_items": 0}})

        return _client(handle)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", ["Wazuh v4.14.9", "Wazuh v4.14.10", "Wazuh v4.14.11"])
    async def test_at_sign_refused_where_the_agent_ignores_it(self, version):
        sent = []
        with pytest.raises(ValueError, match="Nothing was dispatched"):
            await self._manager(version, sent).disable_user("001", "bob@corp")
        assert not sent

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", ["Wazuh v4.8.0", "Wazuh v4.9.2", "Wazuh v4.14.8"])
    async def test_at_sign_still_works_on_older_agents(self, version):
        sent = []
        result = await self._manager(version, sent).disable_user("001", "bob@corp")
        assert len(sent) == 1 and "_warning" not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", [None, ""])
    async def test_unknown_version_dispatches_with_a_warning(self, version):
        sent = []
        result = await self._manager(version, sent).disable_user("001", "bob@corp")
        assert len(sent) == 1 and "4.14.9" in result["_warning"]

    @pytest.mark.asyncio
    async def test_plain_name_needs_no_lookup(self):
        paths = []

        def handle(request):
            paths.append(request.url.path)
            return httpx.Response(200, json={"data": {"total_affected_items": 1, "total_failed_items": 0}})

        await _client(handle).disable_user("001", "bob")
        assert paths == ["/active-response"]

    @pytest.mark.asyncio
    async def test_root_refused(self):
        sent = []
        with pytest.raises(ValueError, match="root"):
            await self._manager("Wazuh v4.8.0", sent).disable_user("001", "root")
        assert not sent


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 202])  # 202 from Wazuh 4.14.0
async def test_manager_restart_status(status):
    client = _client(lambda request: httpx.Response(status, json={"data": {"affected_items": ["manager"]}}))
    assert (await client.restart_service("manager"))["data"]["affected_items"] == ["manager"]


@pytest.mark.asyncio
async def test_vulnerability_without_under_evaluation():
    """The field does not exist before Wazuh 4.10."""
    client = WazuhClient(
        WazuhConfig(
            wazuh_host="localhost",
            wazuh_user="u",
            wazuh_pass="p",
            wazuh_indexer_host="localhost",
            wazuh_api_version="4",
        )
    )
    source = {"vulnerability": {"id": "CVE-1", "severity": "High"}, "agent": {"id": "001"}, "package": {"name": "x"}}

    async def search(*args, **kwargs):
        return {"hits": {"total": {"value": 1}, "hits": [{"_source": source}]}}

    client._indexer_client._search = search
    item = (await client.get_vulnerabilities())["data"]["affected_items"][0]
    assert item["under_evaluation"] is None and item["cvss_score"] is None


class TestApiCheckTool:
    # Helpers no tool calls
    UNUSED = {"/decoders", "/lists", "/manager/configuration", "/agents/{}/stats/{}"}

    def test_covers_every_endpoint_of_the_client(self):
        source = Path(client_module.__file__).read_text(encoding="utf-8")
        calls = re.findall(r'_request\(\s*"(GET|PUT|POST|DELETE)",\s*f?"(/[^"]*)"', source)
        calls += [("GET", path) for path in re.findall(r'_get_cached\(cache_key, "(/[^"]*)"', source)]
        assert len(calls) > 30

        def shape(path):
            return re.sub(r"\{.*?\}(?=/|$)", "{}", path)

        endpoints = {**check_wazuh_api.ENDPOINTS, **check_wazuh_api.ENDPOINTS_V5}
        known = {(method.upper(), shape(path)) for method, path in endpoints}
        unknown = {(m, shape(p)) for m, p in calls if shape(p) not in self.UNUSED} - known
        assert not unknown

    def test_compatibility_document_lists_every_endpoint(self):
        text = (ROOT / "WAZUH_COMPATIBILITY.md").read_text(encoding="utf-8")
        for method, path in {**check_wazuh_api.ENDPOINTS, **check_wazuh_api.ENDPOINTS_V5}:
            assert f"| `{method.upper()} {path}` |" in text, (method, path)
        assert check_wazuh_api.documented_maximum("4")
        assert check_wazuh_api.documented_maximum("5")

    def test_covers_every_agent_field_the_client_selects(self):
        source = Path(client_module.__file__).read_text(encoding="utf-8")
        selects = re.findall(r'"select": (?:await self\._agent_select\(\s*)?"([^"]+)"', source)
        selected = {f for s in selects if s != "level,groups" for f in s.split(",")}  # level,groups: GET /rules
        assert selected == check_wazuh_api.AGENT_SELECT
        assert check_wazuh_api.V4_ONLY_AGENT_FIELDS == client_module.V4_ONLY_AGENT_FIELDS

    def test_reads_agent_fields(self):
        v4 = "class Agent:\n    fields = {'id': 'id', 'os.name': 'os_name',\n              'node_name': 'node_name'}\n"
        v5 = 'class Agent:\n    fields = {\n        "id": "id",\n        "ip": "coalesce(ip,register_ip)",\n    }\n'
        assert check_wazuh_api.agent_fields(v4) == {"id", "os.name", "node_name"}
        assert check_wazuh_api.agent_fields(v5) == {"id", "ip"}
        assert check_wazuh_api.check_agent_select(check_wazuh_api.AGENT_SELECT, v5=False) == []
        v5_fields = check_wazuh_api.AGENT_SELECT - check_wazuh_api.V4_ONLY_AGENT_FIELDS
        assert check_wazuh_api.check_agent_select(v5_fields, v5=True) == []
        assert check_wazuh_api.check_agent_select(v5_fields, v5=False) == [
            "GET /agents: select field 'configSum' is gone",
            "GET /agents: select field 'mergedSum' is gone",
            "GET /agents: select field 'node_name' is gone",
        ]

    def _spec(self):
        paths = {}
        for (method, path), (params, rbac) in check_wazuh_api.ENDPOINTS.items():
            paths.setdefault(path, {})[method] = {
                "parameters": [{"name": p, "in": "query"} for p in params],
                "x-rbac-actions": [{"$ref": f"#/x-rbac-catalog/actions/{a}"} for a in rbac],
            }
        body = {"properties": {"command": {}, "arguments": {}, "alert": {}}}
        return {"paths": paths, "components": {"schemas": {"ActiveResponseBody": body}}}

    def test_reports_differences(self):
        good = self._spec()
        assert check_wazuh_api.check_spec(good) == []
        bad = copy.deepcopy(good)
        del bad["paths"]["/rules"]
        bad["paths"]["/agents"]["get"]["parameters"].pop()
        bad["paths"]["/cluster/nodes"]["get"]["x-rbac-actions"] = []
        bad["paths"]["/manager/info"]["get"]["parameters"] = [{"name": "new", "in": "query", "required": True}]
        del bad["components"]["schemas"]["ActiveResponseBody"]["properties"]["alert"]
        assert len(check_wazuh_api.check_spec(bad)) == 5
