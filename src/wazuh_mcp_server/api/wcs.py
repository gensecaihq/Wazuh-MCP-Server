"""Wazuh 5.x support: index names, Wazuh Common Schema (WCS) fields and adapters.

Wazuh 5.0 replaced the 4.x alert documents with WCS findings, moved syscollector, FIM and SCA
data from the Manager API to stateful indices, and moved agent fields under ``wazuh.agent``.
The tools were written against the 4.x shapes, so this module converts 5.x documents to them
instead of teaching every tool two formats. Each adapter keeps the 4.x field names the tools
read and adds the 5.x values that have no 4.x equivalent (for example the rule severity name).

Sources: the Wazuh 5.0.0 index templates (wazuh-indexer-plugins, tag v5.0.0) and the WCS
field reference at documentation.wazuh.com.
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

# Findings and events are data streams (wazuh-findings-v5-<category>, wazuh-events-v5-<category>).
FINDINGS_INDEX = "wazuh-findings-v5*"
EVENTS_INDEX = "wazuh-events-v5*"
# Indices of 4.x alerts and archives loaded by the migration tool (wazuh-legacy-4x-alerts-<YYYY.MM>)
LEGACY_4X_INDICES = "*legacy-4x*"

# Stateful indices are write aliases over a "<name>-a" index, which a schema upgrade rebuilds
# as another index and switches the alias to. Query the alias: a "<name>-*" pattern would also
# match the old index during a rebuild and count every document twice.
VULNERABILITY_INDEX = "wazuh-states-vulnerabilities"
SCA_INDEX = "wazuh-states-sca"
FIM_FILES_INDEX = "wazuh-states-fim-files"
INVENTORY_INDEX = {
    "processes": "wazuh-states-inventory-processes",
    "ports": "wazuh-states-inventory-ports",
    "packages": "wazuh-states-inventory-packages",
}
RULES_INDEX = "wazuh-threatintel-rules"

# Active responses (5.x): an Alerting monitor of the Active Response type writes one document
# per response to this data stream, and every Manager node turns those into agent tasks. There
# is no API to trigger one. Sources: wazuh/wazuh docs/ref/modules/active-response and
# framework/wazuh/core/indexer/active_response.py at v5.0.0.
ACTIVE_RESPONSES_INDEX = "wazuh-active-responses*"
# What the Manager accepts as the event a response refers to (EVENT_INDEX_PATTERN in its source)
AR_EVENT_INDEX = re.compile(r"^(?:\.ds-)?wazuh-(?:events|findings)-v5-[a-z0-9][a-z0-9._-]*\Z")
# Active Response monitors may only watch findings indices (RestIndexMonitorAction in
# wazuh-indexer-alerting), so this server's response requests go to a findings data stream.
AR_REQUEST_STREAM = re.compile(r"^wazuh-findings-v5-[a-z0-9][a-z0-9._-]*\Z")
# Tag on every request document; the alert tools leave these documents out.
AR_REQUEST_TAG = "wazuh-mcp-ar-request"

AGENT_ID = "wazuh.agent.id"
AGENT_NAME = "wazuh.agent.name"
RULE_ID = "wazuh.rule.id"
RULE_LEVEL = "wazuh.rule.level"
TIMESTAMP = "@timestamp"

# 5.x rules have a severity name instead of the 4.x level (0-15). Each name stands for the 4.x
# levels the Wazuh dashboard grouped under it; the number is the highest of them, so a 4.x
# threshold keeps its meaning: "level 12 or higher" selects high and critical.
SEVERITY_LEVELS: Dict[str, int] = {"informational": 3, "low": 6, "medium": 11, "high": 14, "critical": 15}
# Labels and risk ratings that bucket the 4.x number would shift a band up (medium's 11 reads as
# "high"); these rate a 5.x severity by its band: its label, and a level from the band's middle.
SEVERITY_BUCKETS: Dict[str, str] = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
SEVERITY_RISK_LEVELS: Dict[str, int] = {"informational": 2, "low": 4, "medium": 9, "high": 13, "critical": 15}

# A 4.x FIM event ("added") and its 5.x event.action ("created")
FIM_ACTIONS = {"added": "created", "modified": "modified", "deleted": "deleted"}
_FIM_ACTIONS_4X = {v: k for k, v in FIM_ACTIONS.items()}

# 4.x rule fields for compliance mappings, from wazuh.rule.compliance.*
_COMPLIANCE_KEYS = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc")


def engine_counter(daemon_stats: Dict[str, Any], name: str) -> int:
    """A counter from a 5.x engine daemon's stats ({"global": [{"name", "value"}, ...]}), else 0."""
    for metric in daemon_stats.get("global") or []:
        if isinstance(metric, dict) and metric.get("name") == name and isinstance(metric.get("value"), int):
            return metric["value"]
    return 0


def severities_at_or_above(min_level: int) -> List[str]:
    """Severity names whose 4.x levels reach `min_level` (a 4.x "level >= N" filter)."""
    return [name for name, level in SEVERITY_LEVELS.items() if level >= min_level]


def severity_level(severity: Any) -> Optional[int]:
    """4.x level for a 5.x severity name, None when it is not one."""
    return SEVERITY_LEVELS.get(str(severity).lower()) if severity is not None else None


def _get(doc: Any, dotted: str) -> Any:
    """Value at a dotted path, or None. Tolerates explicit nulls on the way."""
    for part in dotted.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _scan(source: Dict[str, Any]) -> Dict[str, Any]:
    """4.x `scan.time` from a state document's last-modified time."""
    modified = _get(source, "state.modified_at")
    return {"time": modified} if modified else {}


def finding_to_alert(source: Dict[str, Any]) -> Dict[str, Any]:
    """A 5.x finding (or event) with the 4.x alert fields the tools read added.

    The root `agent` and `rule` of a WCS document describe what the log reports (for example a
    firewall's own rule), not the Wazuh agent and rule; they move to `log_agent` and `log_rule`
    so the 4.x names can hold the Wazuh values.
    """
    alert = dict(source)
    if "agent" in alert:
        alert["log_agent"] = alert.pop("agent")
    if "rule" in alert:
        alert["log_rule"] = alert.pop("rule")
    alert["timestamp"] = source.get(TIMESTAMP)

    wagent = _get(source, "wazuh.agent") or {}
    alert["agent"] = {"id": wagent.get("id"), "name": wagent.get("name")}

    wrule = _get(source, "wazuh.rule") or {}
    if wrule:
        severity = wrule.get("level")
        groups = [g for g in _as_list(wrule.get("tags")) if g]
        if wrule.get("category") and wrule["category"] not in groups:
            groups.append(wrule["category"])
        rule: Dict[str, Any] = {
            "id": wrule.get("id"),
            "description": wrule.get("title") or wrule.get("description") or wrule.get("name"),
            "level": severity_level(severity) or 0,
            "severity": severity,
            "groups": groups,
        }
        mitre = wrule.get("mitre") or {}
        technique_ids = _as_list(_get(mitre, "technique.id")) + _as_list(_get(mitre, "subtechnique.id"))
        if technique_ids:
            rule["mitre"] = {
                "id": technique_ids,
                "technique": _as_list(_get(mitre, "technique.name")) + _as_list(_get(mitre, "subtechnique.name")),
                "tactic": _as_list(_get(mitre, "tactic.name")),
            }
        compliance = wrule.get("compliance") or {}
        for key in _COMPLIANCE_KEYS:
            if compliance.get(key):
                rule[key] = _as_list(compliance[key])
        alert["rule"] = rule

    data = dict(source.get("data") or {}) if isinstance(source.get("data"), dict) else {}
    for key, path in (
        ("srcip", "source.ip"),
        ("dstip", "destination.ip"),
        ("srcport", "source.port"),
        ("dstport", "destination.port"),
        ("srcuser", "user.name"),
    ):
        value = _get(source, path)
        if value is not None and key not in data:
            data[key] = value
    if data:
        alert["data"] = data

    if _get(source, "event.dataset") == "wazuh.fim" and _get(source, "file.path"):
        action = _get(source, "event.action")
        alert["syscheck"] = {"path": _get(source, "file.path"), "event": _FIM_ACTIONS_4X.get(action, action)}

    log = _get(source, "event.original") or source.get("message")
    if log and "full_log" not in alert:
        alert["full_log"] = log
    return alert


def vulnerability_agent(source: Dict[str, Any]) -> Dict[str, Any]:
    """Agent of a vulnerability state document: wazuh.agent in 5.x, agent in 4.x."""
    agent = _get(source, "wazuh.agent") or source.get("agent") or {}
    return {"id": agent.get("id"), "name": agent.get("name")}


def process_item(source: Dict[str, Any]) -> Dict[str, Any]:
    """A wazuh-states-inventory-processes document in the GET /syscollector/{id}/processes shape."""
    proc = source.get("process") or {}
    parent = proc.get("parent") or {}
    return {
        "agent_id": _get(source, AGENT_ID),
        "pid": proc.get("pid"),
        "ppid": parent.get("pid"),
        "name": proc.get("name"),
        "cmd": proc.get("command_line"),
        "argvs": proc.get("args"),
        "state": proc.get("state"),
        "start_time": proc.get("start"),
        "scan": _scan(source),
    }


def port_item(source: Dict[str, Any]) -> Dict[str, Any]:
    """A wazuh-states-inventory-ports document in the GET /syscollector/{id}/ports shape."""
    return {
        "agent_id": _get(source, AGENT_ID),
        "local": {"ip": _get(source, "source.ip"), "port": _get(source, "source.port")},
        "remote": {"ip": _get(source, "destination.ip"), "port": _get(source, "destination.port")},
        "protocol": _get(source, "network.transport"),
        "state": _get(source, "interface.state"),
        "pid": _get(source, "process.pid"),
        "process": _get(source, "process.name"),
        "tx_queue": _get(source, "host.network.egress.queue"),
        "rx_queue": _get(source, "host.network.ingress.queue"),
        "inode": _get(source, "file.inode"),
        "scan": _scan(source),
    }


def package_item(source: Dict[str, Any]) -> Dict[str, Any]:
    """A wazuh-states-inventory-packages document in the GET /syscollector/{id}/packages shape."""
    package = source.get("package") or {}
    return {
        "agent_id": _get(source, AGENT_ID),
        "name": package.get("name"),
        "version": package.get("version"),
        "architecture": package.get("architecture"),
        "format": package.get("type"),
        "vendor": package.get("vendor"),
        "description": package.get("description"),
        "install_time": package.get("installed"),
        "scan": _scan(source),
    }


def fim_file_item(source: Dict[str, Any]) -> Dict[str, Any]:
    """A wazuh-states-fim-files document in the GET /syscheck/{id} shape."""
    file = source.get("file") or {}
    hashes = file.get("hash") or {}
    return {
        "file": file.get("path"),
        "type": "file",
        "size": file.get("size"),
        "md5": hashes.get("md5"),
        "sha1": hashes.get("sha1"),
        "sha256": hashes.get("sha256"),
        "mtime": file.get("mtime"),
        "perm": file.get("permissions"),
        "uid": file.get("uid"),
        "gid": file.get("gid"),
        "uname": file.get("owner"),
        "gname": file.get("group"),
        "date": _get(source, "state.modified_at"),
    }


def sca_check_item(source: Dict[str, Any]) -> Dict[str, Any]:
    """A wazuh-states-sca document in the GET /sca/{id}/checks/{policy} shape.

    5.x writes results capitalised ("Passed"); the tools compare against the 4.x lower case.
    """
    check = source.get("check") or {}
    result = check.get("result")
    return {
        "policy_id": _get(source, "policy.id"),
        "id": check.get("id"),
        "title": check.get("name"),
        "description": check.get("description"),
        "rationale": check.get("rationale"),
        "remediation": check.get("remediation"),
        "result": str(result).lower() if result is not None else None,
        "reason": check.get("reason"),
        "compliance": check.get("compliance"),
        "references": check.get("references"),
    }


def sca_policy_summary(policy: Dict[str, Any], result_counts: Dict[str, int], total: int) -> Dict[str, Any]:
    """A GET /sca/{id} policy row built from per-result check counts.

    The score counts applicable checks only, as the Manager does: passed / (passed + failed).
    """
    counts = {str(k).lower(): v for k, v in result_counts.items()}
    passed = counts.get("passed", 0)
    failed = counts.get("failed", 0)
    invalid = total - passed - failed
    return {
        "policy_id": policy.get("id"),
        "name": policy.get("name") or policy.get("id"),
        "description": policy.get("description"),
        "references": policy.get("references"),
        "pass": passed,
        "fail": failed,
        "invalid": max(invalid, 0),
        "total_checks": total,
        "score": int(passed * 100 / (passed + failed)) if (passed + failed) else 0,
    }


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        # date_nanos may carry more than the 6 fractional digits fromisoformat reads
        match = re.match(r"^(.*T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", value)
        if not match:
            return None
        head, fraction, zone = match.groups()
        try:
            parsed = datetime.fromisoformat(f"{head}.{(fraction or '0')[:6]}{zone.replace('Z', '+00:00')}")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def active_response_record(
    source: Dict[str, Any], event: Optional[Dict[str, Any]], now: Optional[datetime] = None
) -> Dict[str, Any]:
    """One wazuh-active-responses document, with the fields of the event it responded to.

    ``active`` is False once a stateful response's timeout has passed (the agent ran the script
    again with "disable"), True before that, and None for a stateless one, which is never reverted.
    The time is when the response was queued: the agent runs it on its next check-in.
    """
    now = now or datetime.now(timezone.utc)
    ar = _get(source, "wazuh.active_response") or {}
    location = ar.get("location")
    if location == "defined-agent":
        target = ar.get("agent_id")
    elif location == "all":
        target = "all"
    else:
        target = _get(source, AGENT_ID)
    requested = _parse_time(source.get(TIMESTAMP))
    expires = None
    active: Optional[bool] = None
    if ar.get("type") == "stateful" and requested is not None:
        expires = requested + timedelta(seconds=int(ar.get("stateful_timeout") or 0))
        active = now < expires
    event = event or {}
    return {
        "timestamp": source.get(TIMESTAMP),
        "name": ar.get("name"),
        "executable": ar.get("executable"),
        "extra_arguments": ar.get("extra_arguments"),
        "type": ar.get("type"),
        "location": location,
        "target_agent": target,
        "expires_at": expires.isoformat() if expires else None,
        "active": active,
        "event_index": _get(source, "event.index"),
        "event_id": _get(source, "event.doc_id"),
        "source_ip": _get(event, "source.ip"),
        "user_name": _get(event, "user.name"),
        "process_pid": _get(event, "process.pid"),
        "file_path": _get(event, "file.path"),
        "requested_by_this_server": AR_REQUEST_TAG in _as_list(event.get("tags")),
    }
