#!/usr/bin/env python3
"""Check the Manager API endpoints this server calls against Wazuh's published API specifications.

    python tools/check_wazuh_api.py                 # newest 4.x and 5.x releases
    python tools/check_wazuh_api.py 4.8.0 5.0.0     # these releases
    python tools/check_wazuh_api.py --all           # every release from 4.8.0

4.x releases are checked against ENDPOINTS, 5.x releases against ENDPOINTS_V5 (Wazuh 5.0 removed
the syscollector, syscheck, SCA, rules, /manager/* and active-response endpoints; the server
reads that data from the Indexer and uses the /cluster/{node_id}/* equivalents).

Also checks the GET /agents fields the server selects against the Manager's Agent.fields: a field
the Manager doesn't have fails the whole request with error 1724 (HTTP 400).

Exits 1 when an endpoint, a query parameter we send, an agent field we select, or the RBAC action
we document is missing or different, or when the newest release is outside the range in
WAZUH_COMPATIBILITY.md.
Needs PyYAML.
"""

import argparse
import http.client
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

SPEC_URL = "https://raw.githubusercontent.com/wazuh/wazuh/v{}/api/api/spec/spec.yaml"
AGENT_SOURCE_URL = "https://raw.githubusercontent.com/wazuh/wazuh/v{}/framework/wazuh/core/agent.py"
TAGS_URL = "https://api.github.com/repos/wazuh/wazuh/git/matching-refs/tags/v"
MIN_VERSION = (4, 8, 0)

# (method, path): (query parameters the server sends, RBAC actions documented for the endpoint).
# Keep in step with WAZUH_COMPATIBILITY.md; a test checks it covers wazuh_client.py.
ENDPOINTS = {
    ("post", "/security/user/authenticate"): ((), ()),
    ("get", "/"): ((), ()),
    ("get", "/agents"): (("agents_list", "limit", "select", "status"), ("agent:read",)),
    ("get", "/groups/{group_id}/configuration"): ((), ("group:read",)),
    ("get", "/syscollector/{agent_id}/processes"): (("limit", "q"), ("syscollector:read",)),
    ("get", "/syscollector/{agent_id}/ports"): (("limit",), ("syscollector:read",)),
    ("get", "/syscollector/{agent_id}/packages"): (("architecture", "limit", "name"), ("syscollector:read",)),
    ("get", "/syscheck/{agent_id}"): (("q",), ("syscheck:read",)),
    ("get", "/sca/{agent_id}"): ((), ("sca:read",)),
    ("get", "/sca/{agent_id}/checks/{policy_id}"): ((), ("sca:read",)),
    ("get", "/rules"): (("limit", "offset", "select"), ("rules:read",)),
    ("get", "/manager/info"): ((), ("manager:read",)),
    ("get", "/manager/logs"): (("level", "limit", "search"), ("manager:read",)),
    ("get", "/manager/stats"): ((), ("manager:read",)),
    ("get", "/manager/stats/weekly"): ((), ("manager:read",)),
    ("get", "/manager/stats/analysisd"): ((), ("manager:read",)),
    ("get", "/manager/stats/remoted"): ((), ("manager:read",)),
    ("get", "/cluster/healthcheck"): ((), ("cluster:read",)),
    ("get", "/cluster/nodes"): ((), ("cluster:read",)),
    ("get", "/cluster/status"): ((), ("cluster:status",)),
    ("put", "/active-response"): (("agents_list",), ("active-response:command",)),
    ("put", "/agents/{agent_id}/restart"): ((), ("agent:restart",)),
    ("put", "/manager/restart"): ((), ("manager:read", "manager:restart")),
}

# Endpoints the server calls on a Wazuh 5.x Manager
ENDPOINTS_V5 = {
    ("post", "/security/user/authenticate"): ((), ()),
    ("get", "/"): ((), ()),
    ("get", "/agents"): (("agents_list", "limit", "select", "status"), ("agent:read",)),
    ("get", "/groups/{group_id}/configuration"): ((), ("group:read",)),
    ("get", "/cluster/healthcheck"): ((), ("cluster:read",)),
    ("get", "/cluster/nodes"): ((), ("cluster:read",)),
    ("get", "/cluster/status"): ((), ("cluster:status",)),
    ("get", "/cluster/local/info"): ((), ("cluster:read",)),
    ("get", "/cluster/{node_id}/logs"): (("level", "limit", "search"), ("cluster:read",)),
    ("get", "/cluster/{node_id}/daemons/stats"): ((), ("cluster:read",)),
    ("put", "/agents/{agent_id}/restart"): ((), ("agent:restart",)),
    ("put", "/cluster/restart"): (("nodes_list",), ("cluster:read", "cluster:restart")),
}

# GET /agents?select= fields the server sends on 4.x. On 5.x it leaves out V4_ONLY_AGENT_FIELDS,
# which Wazuh 5.0 dropped (wazuh_client.V4_ONLY_AGENT_FIELDS). A test checks this covers wazuh_client.py.
AGENT_SELECT = {
    "id", "name", "status", "ip", "os.name", "os.version", "version", "lastKeepAlive", "dateAdd", "group",
    "node_name", "configSum", "mergedSum",
}  # fmt: skip
V4_ONLY_AGENT_FIELDS = {"node_name", "configSum", "mergedSum"}

# Keys of the PUT /active-response body
ACTIVE_RESPONSE_BODY = {"command", "arguments", "alert"}


def check_spec(spec: dict, endpoints: dict = None) -> list:
    """Return the differences between a parsed specification and what the server relies on.

    `endpoints` defaults to the table for the specification's major version.
    """
    if endpoints is None:
        major = str((spec.get("info") or {}).get("version", "4")).lstrip("v").split(".")[0]
        endpoints = ENDPOINTS_V5 if major == "5" else ENDPOINTS

    def resolve(node: dict) -> dict:
        while "$ref" in node:
            target = spec
            for part in node["$ref"].lstrip("#/").split("/"):
                target = target[part]
            node = target
        return node

    problems = []
    for (method, path), (params, rbac) in endpoints.items():
        item = spec["paths"].get(path, {})
        operation = item.get(method)
        name = f"{method.upper()} {path}"
        if not operation:
            problems.append(f"{name}: not in the specification")
            continue
        declared = [resolve(p) for p in item.get("parameters", []) + operation.get("parameters", [])]
        names = {p["name"] for p in declared}
        for param in params:
            if param not in names:
                problems.append(f"{name}: parameter '{param}' is gone")
        for param in declared:
            if param.get("required") and param["in"] != "path" and param["name"] not in params:
                problems.append(f"{name}: parameter '{param['name']}' is now required")
        actions = {a["$ref"].split("/")[-1] for a in operation.get("x-rbac-actions") or []}
        if actions != set(rbac):
            problems.append(f"{name}: RBAC actions are {sorted(actions)}, documented {sorted(rbac)}")
    if ("put", "/active-response") not in endpoints:
        return problems
    body = set(resolve(spec["components"]["schemas"].get("ActiveResponseBody", {})).get("properties", {}))
    if not ACTIVE_RESPONSE_BODY <= body:
        problems.append(f"PUT /active-response: body accepts {sorted(body)}")
    return problems


def agent_fields(source: str) -> set:
    """Keys of `Agent.fields` in framework/wazuh/core/agent.py: what GET /agents?select= accepts."""
    match = re.search(r"^class Agent\b.*?^    fields = \{(.*?)\}", source, re.S | re.M)
    if not match:
        raise ValueError("Agent.fields not found")
    return set(re.findall(r"""['"]([\w.]+)['"]\s*:""", match[1]))


def check_agent_select(fields: set, v5: bool) -> list:
    """The agent fields the server selects that the Manager does not have."""
    selected = AGENT_SELECT - V4_ONLY_AGENT_FIELDS if v5 else AGENT_SELECT
    return [f"GET /agents: select field '{field}' is gone" for field in sorted(selected - fields)]


def _version(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def _get(url: str) -> bytes:
    headers = {"User-Agent": "wazuh-api-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
                return response.read()
        except (OSError, http.client.IncompleteRead):
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))
    raise AssertionError("unreachable")


def released_versions() -> list:
    refs = [r["ref"].removeprefix("refs/tags/v") for r in json.loads(_get(TAGS_URL))]
    versions = sorted(_version(r) for r in refs if re.fullmatch(r"[45]\.\d+\.\d+", r))
    return [".".join(map(str, v)) for v in versions if v >= MIN_VERSION]


def documented_maximum(major: str = "4") -> str:
    """Newest release of a major version in WAZUH_COMPATIBILITY.md's support table."""
    text = (Path(__file__).resolve().parent.parent / "WAZUH_COMPATIBILITY.md").read_text(encoding="utf-8")
    match = re.search(rf"\| ({major}\.\d+\.\d+)(?: – ({major}\.\d+\.\d+))? \| Supported", text)
    if not match:
        raise ValueError(f"No supported {major}.x row in the WAZUH_COMPATIBILITY.md support table")
    return match[2] or match[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the Wazuh API endpoints this server calls")
    parser.add_argument("versions", nargs="*")
    parser.add_argument("--all", action="store_true", help="every release from 4.8.0")
    args = parser.parse_args()

    import yaml  # after argparse, so --help works without PyYAML

    failed = False
    versions = args.versions
    if not versions:
        released = released_versions()
        newest = {major: [v for v in released if v.startswith(f"{major}.")][-1:] for major in ("4", "5")}
        versions = released if args.all else newest["4"] + newest["5"]
        for major, latest in newest.items():
            if latest and _version(latest[0]) > _version(documented_maximum(major)):
                print(f"Wazuh {latest[0]} is out; WAZUH_COMPATIBILITY.md stops at {documented_maximum(major)}")
                failed = True
    for version in versions:
        spec = yaml.load(_get(SPEC_URL.format(version)), getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        problems = check_spec(spec, ENDPOINTS_V5 if version.startswith("5.") else ENDPOINTS)
        fields = agent_fields(_get(AGENT_SOURCE_URL.format(version)).decode("utf-8"))
        problems += check_agent_select(fields, version.startswith("5."))
        print(f"{version}: {'ok' if not problems else ''}")
        for problem in problems:
            print(f"  {problem}")
        failed = failed or bool(problems)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
