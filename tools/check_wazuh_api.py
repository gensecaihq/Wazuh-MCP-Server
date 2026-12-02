#!/usr/bin/env python3
"""Check the Manager API endpoints this server calls against Wazuh's published API specifications.

    python tools/check_wazuh_api.py                 # newest 4.x release
    python tools/check_wazuh_api.py 4.8.0 4.14.11   # these releases
    python tools/check_wazuh_api.py --all           # every release from 4.8.0

Exits 1 when an endpoint, a query parameter we send, or the RBAC action we document is missing
or different, or when the newest release is outside the range in WAZUH_COMPATIBILITY.md.
Needs PyYAML.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

SPEC_URL = "https://raw.githubusercontent.com/wazuh/wazuh/v{}/api/api/spec/spec.yaml"
TAGS_URL = "https://api.github.com/repos/wazuh/wazuh/git/matching-refs/tags/v4."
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

# Keys of the PUT /active-response body
ACTIVE_RESPONSE_BODY = {"command", "arguments", "alert"}


def check_spec(spec: dict) -> list:
    """Return the differences between a parsed specification and what the server relies on."""

    def resolve(node: dict) -> dict:
        while "$ref" in node:
            target = spec
            for part in node["$ref"].lstrip("#/").split("/"):
                target = target[part]
            node = target
        return node

    problems = []
    for (method, path), (params, rbac) in ENDPOINTS.items():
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
    body = set(resolve(spec["components"]["schemas"].get("ActiveResponseBody", {})).get("properties", {}))
    if not ACTIVE_RESPONSE_BODY <= body:
        problems.append(f"PUT /active-response: body accepts {sorted(body)}")
    return problems


def _version(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def _get(url: str) -> bytes:
    headers = {"User-Agent": "wazuh-api-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
        return response.read()


def released_versions() -> list:
    refs = [r["ref"].removeprefix("refs/tags/v") for r in json.loads(_get(TAGS_URL))]
    versions = sorted(_version(r) for r in refs if re.fullmatch(r"4\.\d+\.\d+", r))
    return [".".join(map(str, v)) for v in versions if v >= MIN_VERSION]


def documented_maximum() -> str:
    text = (Path(__file__).resolve().parent.parent / "WAZUH_COMPATIBILITY.md").read_text(encoding="utf-8")
    return re.search(r"\| 4\.8\.0 – (4\.\d+\.\d+) \|", text)[1]


def main() -> int:
    import yaml

    parser = argparse.ArgumentParser(description="Check the Wazuh API endpoints this server calls")
    parser.add_argument("versions", nargs="*")
    parser.add_argument("--all", action="store_true", help="every release from 4.8.0")
    args = parser.parse_args()

    failed = False
    versions = args.versions
    if not versions:
        released = released_versions()
        versions = released if args.all else released[-1:]
        if _version(released[-1]) > _version(documented_maximum()):
            print(f"Wazuh {released[-1]} is out; WAZUH_COMPATIBILITY.md stops at {documented_maximum()}")
            failed = True
    for version in versions:
        spec = yaml.load(_get(SPEC_URL.format(version)), getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        problems = check_spec(spec)
        print(f"{version}: {'ok' if not problems else ''}")
        for problem in problems:
            print(f"  {problem}")
        failed = failed or bool(problems)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
