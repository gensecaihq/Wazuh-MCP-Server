"""
Wazuh Indexer client for alert and vulnerability queries.

Wazuh stores alerts and vulnerability data in the Wazuh Indexer
(Elasticsearch/OpenSearch), not the Manager API. This client queries:
  - wazuh-alerts-* — alert data (alerts have never had a Manager API endpoint)
  - wazuh-states-vulnerabilities-* — vulnerability data (removed from Manager API in 4.8.0)

On Wazuh 5.x it queries the WCS findings, events and state indices instead (see wcs.py) and
returns the 4.x document shapes, so callers need not know which version answered.
"""

import asyncio
import json
import logging
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional, Union

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.config import tls_verify

logger = logging.getLogger(__name__)

# Index patterns for Wazuh 4.x
ALERTS_INDEX = "wazuh-alerts-*"
VULNERABILITY_INDEX = "wazuh-states-vulnerabilities-*"


_QUOTED = re.compile(r'("[^"]*")')


def _to_simple_query_syntax(query: str) -> str:
    """Map AND/OR/NOT to simple_query_string's +, |, - operators (outside quoted phrases).

    simple_query_string has no word operators: "sshd AND fail*" searched for the literal term
    "AND" and, with default_operator=AND, required it in every hit, silently emptying results.
    The tool description advertises AND/OR/NOT, so translate them.
    """
    parts = _QUOTED.split(query)
    for i in range(0, len(parts), 2):  # even indexes are outside quotes
        seg = re.sub(r"\bNOT\s+", "-", parts[i])
        seg = re.sub(r"\bAND\b", "+", seg)
        parts[i] = re.sub(r"\bOR\b", "|", seg)
    return "".join(parts)


class WazuhIndexerClient:
    """
    Client for querying the Wazuh Indexer (Elasticsearch/OpenSearch).

    Required for vulnerability queries in Wazuh 4.8.0 and later.
    """

    def __init__(
        self,
        host: str,
        port: int = 9200,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: Union[bool, str] = True,
        timeout: int = 30,
        use_ssl: bool = True,
        ccs_prefix: str = "",
    ):
        # Detect scheme from the host prefix before stripping it; an explicit http://
        # prefix wins over use_ssl so an OpenSearch node served over plain HTTP works.
        detected_scheme = self._detect_scheme(host)
        # Normalize host (strip protocol if user included it)
        self.host = self._normalize_host(host)
        self.port = port
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.scheme = detected_scheme or ("https" if use_ssl else "http")
        self.client: Optional[httpx.AsyncClient] = None
        self._initialized = False
        self._init_lock = asyncio.Lock()
        self._circuit_breaker = None  # Initialized lazily to avoid import-time fastapi dependency
        # Cross-Cluster Search: prefix index patterns with a remote cluster name
        # (e.g. "eu" → "eu:wazuh-alerts-*", "*" → all configured remote clusters)
        self.ccs_prefix = ccs_prefix.strip().rstrip(":") if ccs_prefix else ""
        # Wazuh major version of the data: set directly, or by a resolver the Manager client
        # installs (it reads the version from the Manager). Unknown means 4.x.
        self.api_major_version: Optional[int] = None
        self._version_resolver: Optional[Callable[[], Awaitable[Optional[int]]]] = None
        self._layout_major: Optional[int] = None  # from the indices, while the Manager can't say

    def set_version_resolver(self, resolver: Callable[[], Awaitable[Optional[int]]]) -> None:
        """Install the coroutine that returns the Wazuh major version before each query."""
        self._version_resolver = resolver

    async def _is_v5(self) -> bool:
        """True when the data is in the Wazuh 5.x layout."""
        if self._version_resolver is not None:
            try:
                major = await self._version_resolver()
            except ConnectionError:
                # The Manager can't say (down at startup): the indices can. Indexer tools kept
                # working through a Manager outage before 5.x support and still should.
                major = await self._layout_from_indices()
            if major is not None:
                self.api_major_version = major
        return (self.api_major_version or 4) >= 5

    async def _layout_from_indices(self) -> int:
        """5 when the 5.x findings data streams exist, else 4. Errors when the Indexer can't be read."""
        if self._layout_major is not None:
            return self._layout_major
        await self._ensure_initialized()
        url = f"{self.base_url}/{self._qualified(wcs.FINDINGS_INDEX)}/_search"
        response = await self.client.post(
            url,
            params={"allow_no_indices": "true", "ignore_unavailable": "true"},
            json={"size": 0, "track_total_hits": False},
            headers={"Content-Type": "application/json"},
        )
        if response.status_code in (401, 403, 404):
            major = 4  # no 5.x indices this account can see
        else:
            response.raise_for_status()
            major = 5 if ((response.json().get("_shards") or {}).get("total") or 0) > 0 else 4
        logger.info(f"Wazuh Manager version unknown; Indexer has the Wazuh {major}.x layout")
        self._layout_major = major
        return major

    def _qualified(self, index: str) -> str:
        """Qualify an index pattern (or a comma-separated list) with the CCS remote-cluster prefix."""
        if not self.ccs_prefix:
            return index
        return ",".join(f"{self.ccs_prefix}:{part}" for part in index.split(","))

    @staticmethod
    def _normalize_host(host: str) -> str:
        """Strip protocol prefix from host if present."""
        if not host:
            return host
        for prefix in ("https://", "http://"):
            if host.lower().startswith(prefix):
                host = host[len(prefix) :]
                break
        return host.rstrip("/")

    @staticmethod
    def _detect_scheme(host: str) -> Optional[str]:
        """Return 'http' or 'https' if the host includes an explicit scheme, else None."""
        if not host:
            return None
        lowered = host.lower()
        if lowered.startswith("http://"):
            return "http"
        if lowered.startswith("https://"):
            return "https"
        return None

    @staticmethod
    def _total_hits(hits: Dict[str, Any], default: int = 0) -> int:
        """Read hits.total tolerating both the object ({'value': N}) and legacy int forms."""
        total = hits.get("total", default)
        if isinstance(total, dict):
            return total.get("value", default)
        return total if isinstance(total, int) else default

    @property
    def base_url(self) -> str:
        """Get the base URL for the Wazuh Indexer."""
        return f"{self.scheme}://{self.host}:{self.port}"

    async def initialize(self):
        """Initialize the HTTP client and circuit breaker."""
        # Close existing client to prevent resource leak on re-initialization
        if self.client:
            try:
                await self.client.aclose()
            except Exception:
                pass

        auth = None
        if self.username and self.password:
            auth = (self.username, self.password)

        self.client = httpx.AsyncClient(
            verify=tls_verify(self.verify_ssl),
            timeout=self.timeout,
            auth=auth,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )

        # Initialize circuit breaker (deferred to avoid import-time fastapi dependency)
        if self._circuit_breaker is None:
            from wazuh_mcp_server.resilience import CircuitBreaker, CircuitBreakerConfig

            self._circuit_breaker = CircuitBreaker(
                CircuitBreakerConfig(
                    failure_threshold=5,
                    recovery_timeout=60,
                    expected_exception=(
                        ConnectionError,
                        httpx.ConnectError,
                        httpx.TimeoutException,
                        httpx.HTTPStatusError,
                    ),
                )
            )

        self._initialized = True
        logger.info(f"WazuhIndexerClient initialized for {self.base_url} (verify_ssl={self.verify_ssl})")

    async def close(self):
        """Close the HTTP client."""
        try:
            if self.client:
                await self.client.aclose()
        except Exception:
            pass  # Best-effort close
        finally:
            self.client = None
            self._initialized = False

    async def _ensure_initialized(self):
        """Ensure client is initialized (thread-safe)."""
        if self._initialized:
            return
        async with self._init_lock:
            if not self._initialized:
                await self.initialize()

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(
            (httpx.RequestError, httpx.HTTPStatusError, httpx.ConnectError, httpx.TimeoutException)
        ),
        reraise=True,
    )
    async def _search(
        self, index: str, query: Dict[str, Any], size: int = 100, sort: Optional[list] = None
    ) -> Dict[str, Any]:
        """
        Execute a search query against the Wazuh Indexer with retry + circuit breaker.

        Args:
            index: Index pattern to search
            query: Elasticsearch query DSL
            size: Maximum number of results
            sort: Optional sort specification

        Returns:
            Search results from the indexer
        """
        if self._circuit_breaker is not None:
            return await self._circuit_breaker._call(self._execute_search, index, query, size, sort)
        # Fallback if circuit breaker not yet initialized (shouldn't happen in normal flow)
        return await self._execute_search(index, query, size, sort)

    async def _execute_search(
        self, index: str, query: Dict[str, Any], size: int = 100, sort: Optional[list] = None
    ) -> Dict[str, Any]:
        """Execute the actual search request (called within circuit breaker)."""
        await self._ensure_initialized()

        url = f"{self.base_url}/{self._qualified(index)}/_search"
        # track_total_hits=true so hits.total is the true match count, not the default 10k cap.
        # The summary tools (alert summary, pattern analysis, top threats, IOC reputation) report
        # this as the exact total; without it they silently plateau at "10000" on a busy SIEM.
        body: Dict[str, Any] = {"query": query, "size": size, "track_total_hits": True}
        if sort:
            body["sort"] = sort

        try:
            response = await self.client.post(url, json=body, headers={"Content-Type": "application/json"})
            response.raise_for_status()
            try:
                return response.json()
            except (json.JSONDecodeError, ValueError):
                raise ValueError(f"Invalid JSON response from Wazuh Indexer: {index}")

        except httpx.HTTPStatusError as e:
            logger.error(f"Indexer search failed: {e.response.status_code} - {e.response.text}")
            if e.response.status_code in (401, 403):
                raise ValueError(
                    "Wazuh Indexer authentication failed (HTTP "
                    f"{e.response.status_code}). Check WAZUH_INDEXER_USER / WAZUH_INDEXER_PASS."
                )
            if e.response.status_code >= 500:
                # Let server errors propagate so tenacity retry can see them
                raise
            raise ValueError(f"Indexer query failed: {e.response.status_code}")
        except httpx.ConnectError:
            # Let connection errors propagate for retry
            raise
        except httpx.TimeoutException:
            # Let timeout errors propagate for retry
            raise

    async def _execute_body(self, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a search with an arbitrary request body (e.g. aggregations).

        Shares the same error handling as _execute_search so server errors propagate for
        retry while client errors surface as ValueError. Call via the circuit breaker.
        """
        await self._ensure_initialized()

        url = f"{self.base_url}/{self._qualified(index)}/_search"
        try:
            response = await self.client.post(url, json=body, headers={"Content-Type": "application/json"})
            response.raise_for_status()
            try:
                return response.json()
            except (json.JSONDecodeError, ValueError):
                raise ValueError(f"Invalid JSON response from Wazuh Indexer: {index}")
        except httpx.HTTPStatusError as e:
            logger.error(f"Indexer aggregation failed: {e.response.status_code} - {e.response.text}")
            if e.response.status_code >= 500:
                raise
            raise ValueError(f"Indexer query failed: {e.response.status_code}")
        except (httpx.ConnectError, httpx.TimeoutException):
            raise

    async def aggregate_alerts(
        self,
        timestamp_start: str = "now-24h",
        timestamp_end: str = "now",
        index: Optional[str] = None,
        top_rules: int = 50,
        top_agents: int = 50,
    ) -> Dict[str, Any]:
        """Summarize alerts over a time range using aggregations (size=0, no document paging).

        Unlike get_alerts, this is not bounded by a document limit — it returns the true
        total match count plus the top rules, severity levels, and agents for the window.
        Both ISO 8601 and OpenSearch date math (e.g. now-7d) are accepted for the bounds.
        """
        v5 = await self._is_v5()
        index = index or (wcs.FINDINGS_INDEX if v5 else ALERTS_INDEX)
        ts_field = wcs.TIMESTAMP if v5 else "timestamp"
        rule_field = wcs.RULE_ID if v5 else "rule.id"
        level_field = wcs.RULE_LEVEL if v5 else "rule.level"
        agent_field = wcs.AGENT_NAME if v5 else "agent.name"
        info_source = ["wazuh.rule.title", "wazuh.rule.level"] if v5 else ["rule.description", "rule.level"]
        range_filter: Dict[str, str] = {}
        if timestamp_start:
            range_filter["gte"] = timestamp_start
        if timestamp_end:
            range_filter["lte"] = timestamp_end
        query: Dict[str, Any] = (
            {"bool": {"must": [{"range": {ts_field: range_filter}}]}} if range_filter else {"match_all": {}}
        )
        if v5:
            query = self._without_ar_requests(query)
        body = {
            "size": 0,
            "track_total_hits": True,
            "query": query,
            "aggs": {
                "by_rule": {
                    "terms": {"field": rule_field, "size": top_rules},
                    "aggs": {"info": {"top_hits": {"size": 1, "_source": info_source}}},
                },
                "by_level": {"terms": {"field": level_field, "size": 20}},
                "by_agent": {"terms": {"field": agent_field, "size": top_agents}},
            },
        }
        if self._circuit_breaker is not None:
            resp = await self._circuit_breaker._call(self._execute_body, index, body)
        else:
            resp = await self._execute_body(index, body)

        aggs = resp.get("aggregations", {})

        def _rule_row(bucket: Dict[str, Any]) -> Dict[str, Any]:
            hits = bucket.get("info", {}).get("hits", {}).get("hits", [])
            source = (hits[0].get("_source") or {}) if hits else {}
            if v5 and isinstance(source, dict):
                source = wcs.finding_to_alert(source)
            rule = (source.get("rule") or {}) if isinstance(source, dict) else {}
            return {
                "rule_id": bucket.get("key"),
                "count": bucket.get("doc_count", 0),
                "description": rule.get("description"),
                "level": rule.get("level"),
            }

        def _level_row(bucket: Dict[str, Any]) -> Dict[str, Any]:
            if not v5:
                return {"level": bucket.get("key"), "count": bucket.get("doc_count", 0)}
            # 5.x buckets are severity names; keep the 4.x number tools sort and threshold on
            return {
                "level": wcs.severity_level(bucket.get("key")),
                "severity": bucket.get("key"),
                "count": bucket.get("doc_count", 0),
            }

        return {
            "time_range": {"gte": timestamp_start, "lte": timestamp_end},
            "total_alerts": self._total_hits(resp.get("hits", {})),
            "top_rules": [_rule_row(b) for b in aggs.get("by_rule", {}).get("buckets", [])],
            "by_level": [_level_row(b) for b in aggs.get("by_level", {}).get("buckets", [])],
            "top_agents": [
                {"agent": b.get("key"), "count": b.get("doc_count", 0)}
                for b in aggs.get("by_agent", {}).get("buckets", [])
            ],
        }

    async def get_alerts(
        self,
        limit: int = 100,
        rule_id: Optional[str] = None,
        level: Optional[str] = None,
        agent_id: Optional[str] = None,
        timestamp_start: Optional[str] = None,
        timestamp_end: Optional[str] = None,
        query_text: Optional[str] = None,
        srcip: Optional[str] = None,
        dstip: Optional[str] = None,
        rule_groups: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Get alerts from the Wazuh Indexer (wazuh-alerts-* index).

        Args:
            limit: Maximum number of results
            rule_id: Filter by rule ID
            level: Minimum rule level (severity)
            agent_id: Filter by agent ID
            timestamp_start: Start of time range (ISO 8601)
            timestamp_end: End of time range (ISO 8601)
            query_text: Free-text search via Elasticsearch query_string (searches all fields)
            srcip: Filter by source IP (data.srcip)
            dstip: Filter by destination IP (data.dstip)
            rule_groups: Filter by rule group membership — matches alerts whose
                rule.groups array contains ANY of the given group names

        Returns:
            Alert data in standard Wazuh format
        """
        v5 = await self._is_v5()
        # Build bool query with must clauses for each non-empty filter
        must_clauses: list = []

        if rule_id:
            # Exact match on a keyword field — term, not match (which would tokenize).
            must_clauses.append({"term": {wcs.RULE_ID if v5 else "rule.id": rule_id}})

        if agent_id:
            must_clauses.append({"term": {wcs.AGENT_ID if v5 else "agent.id": agent_id}})

        if rule_groups:
            if v5:
                # 5.x rules have tags and a category instead of groups (see wcs.finding_to_alert)
                must_clauses.append(
                    {
                        "bool": {
                            "should": [
                                {"terms": {"wazuh.rule.tags": rule_groups}},
                                {"terms": {"wazuh.rule.category": rule_groups}},
                            ],
                            "minimum_should_match": 1,
                        }
                    }
                )
            else:
                # rule.groups is a keyword array — a terms query matches documents whose
                # groups contain at least one of the requested values (OR semantics)
                must_clauses.append({"terms": {"rule.groups": rule_groups}})

        if level:
            # level is a minimum severity threshold (e.g. "10" means level >= 10).
            # Coerce via str() first: an int level (10) — plausible from JSON — would hit
            # AttributeError on .rstrip and the filter would be silently dropped, returning
            # ALL alerts instead of level>=10. Raise on genuinely-bad input rather than swallow.
            try:
                min_level = int(str(level).rstrip("+"))
            except (ValueError, TypeError):
                raise ValueError(f"Invalid level filter {level!r}: expected a number like '10' or '10+'")
            if v5:
                # 5.x has severity names; a threshold above 15 selects none of them
                must_clauses.append({"terms": {wcs.RULE_LEVEL: wcs.severities_at_or_above(min_level)}})
            else:
                must_clauses.append({"range": {"rule.level": {"gte": min_level}}})

        if srcip:
            # IPs are exact-match keyword fields — term avoids false positives from
            # tokenizing on the dots (e.g. 192.168.1.1 matching 192.168.1.99).
            must_clauses.append({"term": {"source.ip" if v5 else "data.srcip": srcip}})

        if dstip:
            must_clauses.append({"term": {"destination.ip" if v5 else "data.dstip": dstip}})

        if timestamp_start or timestamp_end:
            time_range: Dict[str, str] = {}
            if timestamp_start:
                time_range["gte"] = timestamp_start
            if timestamp_end:
                time_range["lte"] = timestamp_end
            must_clauses.append({"range": {wcs.TIMESTAMP if v5 else "timestamp": time_range}})

        if query_text:
            # simple_query_string has a restricted, injection-safe grammar (no arbitrary
            # field:value probes, no regexp, no leading wildcards) and never errors on bad
            # syntax — unlike query_string, which allowed Lucene injection and wildcard/regex
            # denial-of-service from authenticated read users. AND/OR/NOT, quoted phrases,
            # and trailing-wildcard prefixes remain supported.
            qt = _to_simple_query_syntax(query_text.strip().lstrip("*?"))  # no leading wildcard
            must_clauses.append(
                {
                    "simple_query_string": {
                        "query": qt,
                        "default_operator": "AND",
                        "flags": "AND|OR|NOT|PHRASE|PREFIX|WHITESPACE",
                        "lenient": True,
                    }
                }
            )

        if must_clauses:
            query = {"bool": {"must": must_clauses}}
        else:
            query = {"match_all": {}}

        # Use _search helper for consistent retry logic (sorted by timestamp desc)
        if v5:
            result = await self._search(
                wcs.FINDINGS_INDEX,
                self._without_ar_requests(query),
                size=limit,
                sort=[{wcs.TIMESTAMP: {"order": "desc"}}],
            )
        else:
            result = await self._search(ALERTS_INDEX, query, size=limit, sort=[{"timestamp": {"order": "desc"}}])

        # Transform to standard Wazuh format
        hits = result.get("hits", {})
        alerts = [(hit.get("_source") or {}) for hit in hits.get("hits", [])]
        if v5:
            alerts = [wcs.finding_to_alert(a) for a in alerts]

        return {
            "data": {
                "affected_items": alerts,
                "total_affected_items": self._total_hits(hits, len(alerts)),
                "total_failed_items": 0,
                "failed_items": [],
            }
        }

    async def latest_fim_event(self, agent_id: str, path: str, event: str) -> Optional[Dict[str, Any]]:
        """Most recent FIM alert of `event` type ("added"/"modified"/"deleted") for an exact path."""
        if await self._is_v5():
            # 5.x FIM changes are events (a finding exists only when a rule matched one)
            query = {
                "bool": {
                    "filter": [
                        {"term": {wcs.AGENT_ID: agent_id}},
                        {"term": {"event.dataset": "wazuh.fim"}},
                        {"term": {"file.path": path}},
                        {"term": {"event.action": wcs.FIM_ACTIONS.get(event, event)}},
                    ]
                }
            }
            result = await self._search(wcs.EVENTS_INDEX, query, size=1, sort=[{wcs.TIMESTAMP: {"order": "desc"}}])
            hits = result.get("hits", {}).get("hits", [])
            return wcs.finding_to_alert(hits[0].get("_source") or {}) if hits else None
        query = {
            "bool": {
                "filter": [
                    {"term": {"agent.id": agent_id}},
                    {"term": {"syscheck.path": path}},
                    {"term": {"syscheck.event": event}},
                ]
            }
        }
        result = await self._search(ALERTS_INDEX, query, size=1, sort=[{"timestamp": {"order": "desc"}}])
        hits = result.get("hits", {}).get("hits", [])
        return (hits[0].get("_source") or {}) if hits else None

    @staticmethod
    def _vulnerability_query(
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        cve_id: Optional[str] = None,
        package_name: Optional[str] = None,
        min_score: Optional[float] = None,
        v5: bool = False,
    ) -> Dict[str, Any]:
        """Query for the vulnerability state index; match_all when no filter is given."""
        must_clauses: List[Dict[str, Any]] = []

        if agent_id:
            must_clauses.append({"term": {wcs.AGENT_ID if v5 else "agent.id": agent_id}})

        if severity:
            # Normalize severity to match indexer format (keyword exact match)
            must_clauses.append({"term": {"vulnerability.severity": severity.capitalize()}})

        if cve_id:
            # CVE ids in the index are upper-case (CVE-2021-44228). A term query is exact and
            # case-sensitive, so normalize the input or "cve-2021-44228" silently matches nothing.
            must_clauses.append({"term": {"vulnerability.id": str(cve_id).upper()}})

        if package_name:
            must_clauses.append({"term": {"package.name": package_name}})

        if min_score is not None:
            must_clauses.append({"range": {"vulnerability.score.base": {"gte": min_score}}})

        return {"bool": {"must": must_clauses}} if must_clauses else {"match_all": {}}

    async def aggregate_vulnerabilities(
        self,
        group_by: str,
        limit: int = 50,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        package_name: Optional[str] = None,
        min_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Group vulnerabilities by CVE, package or agent (size=0, no document paging).

        Every matching record is counted. CVE and package groups are ordered by affected
        agents, agent groups by findings. Distinct counts are OpenSearch cardinality values,
        which are approximate for large sets.
        """
        v5 = await self._is_v5()
        agent_id_field = wcs.AGENT_ID if v5 else "agent.id"
        index = wcs.VULNERABILITY_INDEX if v5 else VULNERABILITY_INDEX
        fields = {"cve": "vulnerability.id", "package": "package.name", "agent": agent_id_field}
        if group_by not in fields:
            raise ValueError(f"Invalid group_by {group_by!r}: expected one of {', '.join(fields)}")

        sub_aggs: Dict[str, Any] = {"max_score": {"max": {"field": "vulnerability.score.base"}}}
        if group_by != "agent":
            # Kept for every candidate group: a lower threshold bounds Indexer memory
            sub_aggs["agents"] = {"cardinality": {"field": agent_id_field, "precision_threshold": 1000}}
        if group_by != "cve":
            sub_aggs["cves"] = {"cardinality": {"field": "vulnerability.id", "precision_threshold": 1000}}
        if group_by != "package":
            sub_aggs["packages"] = {"terms": {"field": "package.name", "size": 3}}
        if group_by == "cve":
            sub_aggs["severity"] = {"terms": {"field": "vulnerability.severity", "size": 1}}
        if group_by == "agent":
            sub_aggs["name"] = {"terms": {"field": wcs.AGENT_NAME if v5 else "agent.name", "size": 1}}

        terms: Dict[str, Any] = {"field": fields[group_by], "size": limit}
        # Each shard nominates only its own top terms, so a group spread evenly over shards (or
        # CCS clusters) could be missed with the default of about 1.5 * size.
        terms["shard_size"] = 5000
        if group_by != "agent":
            terms["order"] = [{"agents": "desc"}, {"_count": "desc"}]

        body = {
            "size": 0,
            "track_total_hits": True,
            "query": self._vulnerability_query(
                agent_id=agent_id, severity=severity, package_name=package_name, min_score=min_score, v5=v5
            ),
            "aggs": {
                "groups": {"terms": terms, "aggs": sub_aggs},
                "total_groups": {"cardinality": {"field": fields[group_by]}},
                "total_agents": {"cardinality": {"field": agent_id_field}},
            },
        }
        await self._ensure_initialized()
        if self._circuit_breaker is not None:
            resp = await self._circuit_breaker._call(self._execute_body, index, body)
        else:
            resp = await self._execute_body(index, body)

        def _keys(bucket: Dict[str, Any], agg: str) -> List[Any]:
            return [b.get("key") for b in (bucket.get(agg) or {}).get("buckets", [])]

        def _row(bucket: Dict[str, Any]) -> Dict[str, Any]:
            row: Dict[str, Any] = {}
            if group_by == "agent":
                row["agent"] = {"id": bucket.get("key"), "name": next(iter(_keys(bucket, "name")), None)}
            else:
                row[group_by] = bucket.get("key")
            if group_by == "cve":
                row["severity"] = next(iter(_keys(bucket, "severity")), None)
            row["findings"] = bucket.get("doc_count", 0)
            if "agents" in sub_aggs:
                row["affected_agents"] = (bucket.get("agents") or {}).get("value", 0)
            if "cves" in sub_aggs:
                row["unique_cves"] = (bucket.get("cves") or {}).get("value", 0)
            # The index stores a float, so the aggregation answers 9.800000190734863 for 9.8
            score = (bucket.get("max_score") or {}).get("value")
            row["max_score"] = round(score, 1) if score is not None else None
            if "packages" in sub_aggs:
                row["top_packages"] = _keys(bucket, "packages")
            return row

        aggs = resp.get("aggregations") or {}
        buckets = (aggs.get("groups") or {}).get("buckets", [])
        # The distinct count is an estimate; never report fewer groups than are returned
        total_groups = max((aggs.get("total_groups") or {}).get("value", 0), len(buckets))
        result: Dict[str, Any] = {
            "data": {
                "group_by": group_by,
                "total_findings": self._total_hits(resp.get("hits", {})),
                "affected_agents": (aggs.get("total_agents") or {}).get("value", 0),
                "total_groups": total_groups,
                "groups": [_row(b) for b in buckets],
            }
        }
        # sum_other_doc_count catches omitted groups the estimate misses
        omitted = (aggs.get("groups") or {}).get("sum_other_doc_count", 0) > 0
        if omitted or total_groups > len(buckets):
            result["_warning"] = (
                f"Showing {len(buckets)} of about {total_groups} groups. "
                "Increase limit or use more specific filters for the rest."
            )
        return result

    async def get_vulnerabilities(
        self,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        cve_id: Optional[str] = None,
        limit: int = 100,
        package_name: Optional[str] = None,
        min_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Get vulnerabilities from the Wazuh Indexer.

        Args:
            agent_id: Filter by agent ID
            severity: Filter by severity (Critical, High, Medium, Low)
            cve_id: Filter by specific CVE ID
            limit: Maximum number of results
            package_name: Filter by exact package name
            min_score: Minimum CVSS base score

        Returns:
            Vulnerability data matching the criteria
        """
        v5 = await self._is_v5()
        query = self._vulnerability_query(agent_id, severity, cve_id, package_name, min_score, v5=v5)
        result = await self._search(wcs.VULNERABILITY_INDEX if v5 else VULNERABILITY_INDEX, query, size=limit)

        # Transform to standard format
        hits = result.get("hits", {})
        vulnerabilities = []

        for hit in hits.get("hits", []):
            source = hit.get("_source") or {}
            vulnerabilities.append(
                {
                    "id": source.get("vulnerability", {}).get("id"),
                    "cve": source.get("vulnerability", {}).get("id"),
                    "severity": source.get("vulnerability", {}).get("severity"),
                    "description": source.get("vulnerability", {}).get("description"),
                    "reference": source.get("vulnerability", {}).get("reference"),
                    # There is no vulnerability.status in wazuh-states-vulnerabilities-* (it was
                    # always null); CVSS base score and under_evaluation are real fields.
                    "cvss_score": (source.get("vulnerability", {}).get("score") or {}).get("base"),
                    "under_evaluation": source.get("vulnerability", {}).get("under_evaluation"),
                    "detected_at": source.get("vulnerability", {}).get("detected_at"),
                    "published_at": source.get("vulnerability", {}).get("published_at"),
                    "agent": wcs.vulnerability_agent(source),
                    "package": {
                        "name": source.get("package", {}).get("name"),
                        "version": source.get("package", {}).get("version"),
                        "architecture": source.get("package", {}).get("architecture"),
                    },
                }
            )

        return {
            "data": {
                "affected_items": vulnerabilities,
                "total_affected_items": self._total_hits(hits, len(vulnerabilities)),
                "total_failed_items": 0,
                "failed_items": [],
            }
        }

    async def get_vulnerability_summary(
        self, agent_id: Optional[str] = None, detected_since: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Get vulnerability summary statistics.

        Args:
            agent_id: Only count vulnerabilities on this agent
            detected_since: Only count vulnerabilities first detected at/after this date-math
                value (e.g. "now-7d"); None covers every currently open vulnerability

        Returns:
            Summary with counts by severity
        """
        await self._ensure_initialized()
        v5 = await self._is_v5()

        filters: List[Dict[str, Any]] = []
        if agent_id:
            filters.append({"term": {wcs.AGENT_ID if v5 else "agent.id": agent_id}})
        if detected_since:
            filters.append({"range": {"vulnerability.detected_at": {"gte": detected_since}}})
        query = {"bool": {"filter": filters}} if filters else None

        # Use aggregation query via circuit breaker (custom body with size=0)
        if self._circuit_breaker is not None:
            result = await self._circuit_breaker._call(self._execute_agg_search, query, v5)
        else:
            result = await self._execute_agg_search(query, v5)

        # Parse aggregations
        aggs = result.get("aggregations", {})
        severity_buckets = aggs.get("by_severity", {}).get("buckets", [])

        severity_counts = {}
        for bucket in severity_buckets:
            severity_counts[bucket.get("key", "unknown")] = bucket.get("doc_count", 0)

        return {
            "data": {
                "total_vulnerabilities": aggs.get("total_vulnerabilities", {}).get("value", 0),
                "affected_agents": aggs.get("by_agent", {}).get("value", 0),
                "by_severity": severity_counts,
                "critical": severity_counts.get("Critical", 0),
                "high": severity_counts.get("High", 0),
                "medium": severity_counts.get("Medium", 0),
                "low": severity_counts.get("Low", 0),
            }
        }

    async def _execute_agg_search(self, query: Optional[Dict[str, Any]] = None, v5: bool = False) -> Dict[str, Any]:
        """Execute vulnerability aggregation query (called within circuit breaker)."""
        await self._ensure_initialized()
        index = wcs.VULNERABILITY_INDEX if v5 else VULNERABILITY_INDEX
        url = f"{self.base_url}/{self._qualified(index)}/_search"
        body: Dict[str, Any] = {
            "size": 0,
            "aggs": {
                "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                "by_agent": {"cardinality": {"field": wcs.AGENT_ID if v5 else "agent.id"}},
                "total_vulnerabilities": {"value_count": {"field": "vulnerability.id"}},
            },
        }
        if query:
            body["query"] = query

        try:
            response = await self.client.post(url, json=body, headers={"Content-Type": "application/json"})
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            logger.error(f"Vulnerability summary query failed: {e.response.status_code}")
            if e.response.status_code >= 500:
                raise  # Let circuit breaker track server errors
            raise ValueError(f"Vulnerability summary query failed: {e.response.status_code}")
        except (httpx.ConnectError, httpx.TimeoutException):
            raise ConnectionError(f"Cannot connect to Wazuh Indexer at {self.host}:{self.port}")

    # ------------------------------------------------------------------
    # Wazuh 5.x state indices (the 4.x Manager API endpoints they replace
    # were removed in 5.0: /syscollector, /syscheck, /sca, /rules)
    # ------------------------------------------------------------------

    @staticmethod
    def _manager_list(items: List[Dict[str, Any]], total: int) -> Dict[str, Any]:
        """Wrap items in the Manager API list response shape."""
        return {
            "data": {
                "affected_items": items,
                "total_affected_items": total,
                "total_failed_items": 0,
                "failed_items": [],
            }
        }

    async def _aggregate(self, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
        await self._ensure_initialized()
        if self._circuit_breaker is not None:
            return await self._circuit_breaker._call(self._execute_body, index, body)
        return await self._execute_body(index, body)

    @staticmethod
    def _without_ar_requests(query: Dict[str, Any]) -> Dict[str, Any]:
        """Leave out what a findings search can match that isn't a 5.x finding.

        That is the response requests this server writes to a findings stream, and 4.x alerts
        copied by the migration tool, which keeps their fields under `legacy.alert`.
        """
        return {
            "bool": {
                "must": [query],
                "must_not": [{"term": {"tags": wcs.AR_REQUEST_TAG}}, {"wildcard": {"_index": wcs.LEGACY_4X_INDICES}}],
            }
        }

    async def get_active_responses(
        self,
        executables: Optional[List[str]] = None,
        name_contains: Optional[str] = None,
        agent_id: Optional[str] = None,
        since: str = "now-24h",
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Responses queued in wazuh-active-responses (5.x), newest first, with their events' fields.

        executables are exact script names; name_contains matches the script or response name
        (case-insensitive). agent_id keeps the responses that target that agent, including
        location "all". Each response's event is read back for its source.ip, user.name, etc.
        """
        clauses: List[Dict[str, Any]] = [{"range": {wcs.TIMESTAMP: {"gte": since}}}]
        if executables:
            clauses.append({"terms": {"wazuh.active_response.executable": executables}})
        if name_contains:
            pattern = f"*{name_contains.lower()}*"
            clauses.append(
                {
                    "bool": {
                        "should": [
                            {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}
                            for field in ("wazuh.active_response.executable", "wazuh.active_response.name")
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if agent_id:
            clauses.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"wazuh.active_response.agent_id": agent_id}},
                            {
                                "bool": {
                                    "filter": [
                                        {"term": {"wazuh.active_response.location": "local"}},
                                        {"term": {wcs.AGENT_ID: agent_id}},
                                    ]
                                }
                            },
                            {"term": {"wazuh.active_response.location": "all"}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        result = await self._search(
            wcs.ACTIVE_RESPONSES_INDEX,
            {"bool": {"filter": clauses}},
            size=limit,
            sort=[{wcs.TIMESTAMP: {"order": "desc"}}],
        )
        sources = [hit.get("_source") or {} for hit in result.get("hits", {}).get("hits", [])]
        events = await self._events_by_id(sources)
        return [wcs.active_response_record(src, events.get(wcs._get(src, "event.doc_id"))) for src in sources]

    async def _events_by_id(self, responses: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        """The events the responses refer to, by document id. Index names the Manager would refuse are skipped."""
        indices = set()
        ids = set()
        for src in responses:
            index, doc_id = wcs._get(src, "event.index"), wcs._get(src, "event.doc_id")
            if isinstance(index, str) and wcs.AR_EVENT_INDEX.match(index) and isinstance(doc_id, str) and doc_id:
                indices.add(index)
                ids.add(doc_id)
        if not ids:
            return {}
        body = {
            "size": len(ids),
            "query": {"ids": {"values": sorted(ids)}},
            "_source": ["source.ip", "user.name", "process.pid", "file.path", "tags", "event.action"],
        }
        try:
            result = await self._aggregate(",".join(sorted(indices)), body)
        except ValueError as e:
            # The responses are still worth reporting without their events' fields
            logger.warning(f"Could not read the events of active responses: {e}")
            return {}
        return {hit.get("_id"): hit.get("_source") or {} for hit in result.get("hits", {}).get("hits", [])}

    async def find_ar_requests(self, stream: str, since: str, filters: Dict[str, Any], limit: int = 50) -> List[str]:
        """Ids of this server's response requests in stream since a time, matching exact field values."""
        clauses: List[Dict[str, Any]] = [
            {"term": {"tags": wcs.AR_REQUEST_TAG}},
            {"range": {wcs.TIMESTAMP: {"gte": since}}},
        ]
        clauses += [{"term": {field: value}} for field, value in filters.items()]
        try:
            result = await self._search(stream, {"bool": {"filter": clauses}}, size=limit)
        except ValueError as e:
            logger.warning(f"Could not read active-response requests from {stream}: {e}")
            return []
        return [hit.get("_id") for hit in result.get("hits", {}).get("hits", []) if hit.get("_id")]

    async def create_document(self, stream: str, document: Dict[str, Any], doc_id: str) -> Dict[str, Any]:
        """Write one document to a data stream on this Indexer, at most once.

        One attempt with a caller-chosen id: a retry of a write that already landed would queue a
        second response. A 409 means it is there already, which counts as written.
        """
        if self.ccs_prefix:
            raise ValueError(
                "Active-response requests can't be written through cross-cluster search: point this "
                "cluster's indexer_host at the Indexer its Manager reads."
            )
        await self._ensure_initialized()
        url = f"{self.base_url}/{stream}/_create/{doc_id}"
        response = await self.client.put(url, json=document, headers={"Content-Type": "application/json"})
        if response.status_code == 409:
            return {"_id": doc_id, "_index": stream, "result": "exists"}
        if response.status_code in (401, 403):
            raise ValueError(
                f"The Indexer account may not write to {stream} (HTTP {response.status_code}). Grant it the "
                f"'index' action group on {stream}; see the active response section of the configuration guide."
            )
        if response.status_code >= 400:
            try:
                reason = (response.json().get("error") or {}).get("reason")
            except (json.JSONDecodeError, ValueError, AttributeError):
                reason = None
            raise ValueError(f"The Indexer refused the active-response request (HTTP {response.status_code}): {reason}")
        return response.json()

    async def get_inventory(
        self, kind: str, agent_id: str, limit: int = 100, filters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Syscollector inventory of one agent from wazuh-states-inventory-<kind>.

        kind is "processes", "ports" or "packages"; filters are exact term matches on WCS
        fields (e.g. {"process.pid": 42}). Items have the Manager API's 4.x shape.
        """
        adapters = {"processes": wcs.process_item, "ports": wcs.port_item, "packages": wcs.package_item}
        if kind not in adapters:
            raise ValueError(f"Unknown inventory kind {kind!r}")
        clauses: List[Dict[str, Any]] = [{"term": {wcs.AGENT_ID: agent_id}}]
        for field, value in (filters or {}).items():
            clauses.append({"term": {field: value}})
        result = await self._search(wcs.INVENTORY_INDEX[kind], {"bool": {"filter": clauses}}, size=limit)
        hits = result.get("hits", {})
        items = [adapters[kind](hit.get("_source") or {}) for hit in hits.get("hits", [])]
        return self._manager_list(items, self._total_hits(hits, len(items)))

    async def get_fim_files(self, agent_id: str, path: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        """FIM state of one agent's files (wazuh-states-fim-files), in the GET /syscheck shape."""
        clauses: List[Dict[str, Any]] = [{"term": {wcs.AGENT_ID: agent_id}}]
        if path:
            clauses.append({"term": {"file.path": path}})
        result = await self._search(wcs.FIM_FILES_INDEX, {"bool": {"filter": clauses}}, size=limit)
        hits = result.get("hits", {})
        items = [wcs.fim_file_item(hit.get("_source") or {}) for hit in hits.get("hits", [])]
        return self._manager_list(items, self._total_hits(hits, len(items)))

    async def get_sca_policies(self, agent_id: str, limit: int = 100) -> Dict[str, Any]:
        """SCA policy results of one agent in the GET /sca/{agent_id} shape.

        wazuh-states-sca holds one document per check, so the per-policy pass/fail counts
        the Manager used to return are aggregated here.
        """
        body: Dict[str, Any] = {
            "size": 0,
            "query": {"bool": {"filter": [{"term": {wcs.AGENT_ID: agent_id}}]}},
            "aggs": {
                "policies": {
                    "terms": {"field": "policy.id", "size": limit},
                    "aggs": {
                        "info": {"top_hits": {"size": 1, "_source": ["policy"]}},
                        "results": {"terms": {"field": "check.result", "size": 10}},
                    },
                }
            },
        }
        resp = await self._aggregate(wcs.SCA_INDEX, body)
        policies = []
        for bucket in ((resp.get("aggregations") or {}).get("policies") or {}).get("buckets", []):
            hits = (bucket.get("info") or {}).get("hits", {}).get("hits", [])
            policy = ((hits[0].get("_source") or {}).get("policy") or {}) if hits else {}
            policy = {"id": bucket.get("key"), **policy}
            counts = {b.get("key"): b.get("doc_count", 0) for b in (bucket.get("results") or {}).get("buckets", [])}
            policies.append(wcs.sca_policy_summary(policy, counts, bucket.get("doc_count", 0)))
        return self._manager_list(policies, len(policies))

    async def get_sca_checks(self, agent_id: str, policy_id: str, limit: int = 1000) -> Dict[str, Any]:
        """SCA checks of one policy on one agent, in the GET /sca/{id}/checks/{policy} shape."""
        query = {"bool": {"filter": [{"term": {wcs.AGENT_ID: agent_id}}, {"term": {"policy.id": policy_id}}]}}
        result = await self._search(wcs.SCA_INDEX, query, size=limit)
        hits = result.get("hits", {})
        items = [wcs.sca_check_item(hit.get("_source") or {}) for hit in hits.get("hits", [])]
        return self._manager_list(items, self._total_hits(hits, len(items)))

    async def get_rules_summary(self, top_groups: int = 20) -> Dict[str, Any]:
        """Detection rule counts by severity and tag from wazuh-threatintel-rules (5.x ruleset)."""
        body: Dict[str, Any] = {
            "size": 0,
            "track_total_hits": True,
            "aggs": {
                "by_level": {"terms": {"field": "document.level", "size": 10}},
                "by_tag": {"terms": {"field": "document.tags", "size": top_groups}},
            },
        }
        resp = await self._aggregate(wcs.RULES_INDEX, body)
        aggs = resp.get("aggregations") or {}
        by_severity = {b.get("key"): b.get("doc_count", 0) for b in (aggs.get("by_level") or {}).get("buckets", [])}
        return {
            "data": {
                "total_rules": self._total_hits(resp.get("hits", {})),
                "by_severity": by_severity,
                "by_level": {
                    wcs.severity_level(k): v for k, v in by_severity.items() if wcs.severity_level(k) is not None
                },
                "top_groups": {
                    b.get("key"): b.get("doc_count", 0) for b in (aggs.get("by_tag") or {}).get("buckets", [])
                },
            }
        }

    async def health_check(self) -> Dict[str, Any]:
        """
        Check Wazuh Indexer health status.

        Returns:
            Health status information
        """
        await self._ensure_initialized()

        try:
            response = await self.client.get(f"{self.base_url}/_cluster/health")
            response.raise_for_status()
            health = response.json()

            return {
                "status": health.get("status"),
                "cluster_name": health.get("cluster_name"),
                "number_of_nodes": health.get("number_of_nodes"),
                "active_shards": health.get("active_shards"),
            }

        except Exception as e:
            return {"status": "unavailable", "error": str(e)}


class IndexerNotConfiguredError(Exception):
    """Raised when Wazuh Indexer is not configured but required."""

    def __init__(self, message: str = None):
        default_message = (
            "Wazuh Indexer not configured. "
            "Alert and vulnerability tools require the Wazuh Indexer.\n\n"
            "Please set the following environment variables:\n"
            "  WAZUH_INDEXER_HOST=<indexer_hostname>\n"
            "  WAZUH_INDEXER_USER=<indexer_username>\n"
            "  WAZUH_INDEXER_PASS=<indexer_password>\n"
            "  WAZUH_INDEXER_PORT=9200 (optional, default: 9200)\n\n"
            "Note: The /vulnerability API was removed in Wazuh 4.8.0. "
            "Vulnerability data must be queried from the Wazuh Indexer."
        )
        super().__init__(message or default_message)
