"""GHSA-cmrq-72r4-6g34: quadratic regexes on unauthenticated input, and the related limits."""

import asyncio
import json
import os
import time
from datetime import datetime, timedelta, timezone

os.environ.setdefault("WAZUH_HOST", "localhost")
os.environ.setdefault("WAZUH_USER", "test")
os.environ.setdefault("WAZUH_PASS", "test")

import httpx  # noqa: E402
import pytest  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402

import wazuh_mcp_server.security as security  # noqa: E402
import wazuh_mcp_server.server as mcp_server  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402

ADVERSARIAL = ["a", "eyJ", "$(", "${", "`", ";", " ", "a:", "a://", "a://b:", "eyJaaaaaaaaa.", ":", "/", "@"]
SIZE = 200_000
# Linear patterns finish 200 KB in milliseconds; the quadratic ones took minutes.
BUDGET_SECONDS = 1.0


def _waf_patterns():
    return security.SecurityValidator()._compiled_patterns


class TestRegexesAreLinear:
    @pytest.mark.parametrize("seed", ADVERSARIAL)
    def test_log_redaction_patterns(self, seed):
        text = seed * (SIZE // len(seed))
        for pattern, replacement in security._COMPILED_SENSITIVE_PATTERNS:
            start = time.perf_counter()
            pattern.sub(replacement, text)
            assert time.perf_counter() - start < BUDGET_SECONDS, pattern.pattern

    @pytest.mark.parametrize("seed", ADVERSARIAL)
    def test_waf_patterns(self, seed):
        text = seed * (SIZE // len(seed))
        for pattern in _waf_patterns():
            start = time.perf_counter()
            pattern.search(text)
            assert time.perf_counter() - start < BUDGET_SECONDS, pattern.pattern


class TestPatternsStillWork:
    @pytest.mark.parametrize("payload", ["$(id)", "${IFS}", "`id`", "; rm -rf x", "echo $(cat /etc/passwd)"])
    def test_waf_detects_command_injection(self, payload):
        assert security.SecurityValidator()._contains_suspicious_pattern(payload)

    @pytest.mark.parametrize("payload", ["cost: $5", "a;b", "plain text", "{}"])
    def test_waf_leaves_ordinary_text(self, payload):
        assert not security.SecurityValidator()._contains_suspicious_pattern(payload)

    @pytest.mark.parametrize(
        "message, secret",
        [
            ("GET https://u:p4ss@h/x", "p4ss"),
            ("postgres://admin:pw-123@db:5432/x", "pw-123"),
            ("connect xhttps://admin:s3cret@indexer:9200", "s3cret"),
            ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl", "c2lnbmF0dXJl"),
        ],
    )
    def test_redaction(self, message, secret):
        assert secret not in security.sanitize_log_message(message)

    def test_long_log_strings_are_cut(self):
        out = security.sanitize_log_message("a" * 50_000)
        assert len(out) < security.MAX_LOG_STRING + 64 and out.endswith("[41808 more characters]")


def _client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=mcp_server.app), base_url="http://testserver")


class TestHttpLimits:
    @pytest.mark.asyncio
    async def test_unauthenticated_endpoints_take_a_small_body(self):
        async with _client() as client:
            resp = await client.post(
                "/auth/token", content=b"$(" * 10_000, headers={"Content-Type": "application/json"}
            )
        assert resp.status_code == 413

    @pytest.mark.asyncio
    async def test_waf_answers_a_large_adversarial_body_quickly(self):
        start = time.perf_counter()
        async with _client() as client:
            resp = await client.post("/nowhere", content=b"$(" * 400_000, headers={"Content-Type": "text/plain"})
        assert resp.status_code in (400, 404, 405) and time.perf_counter() - start < 5

    @pytest.mark.asyncio
    @pytest.mark.parametrize("header, kept", [("req-42.a_b", True), ("x" * 65, False), ("a b", False)])
    async def test_correlation_id_is_validated(self, header, kept):
        async with _client() as client:
            resp = await client.get("/health", headers={"X-Correlation-ID": header})
        assert (resp.headers.get("X-Correlation-ID") == header) is kept

    @pytest.mark.asyncio
    async def test_slow_body_times_out(self, monkeypatch):
        monkeypatch.setattr(security, "BODY_READ_TIMEOUT_SECONDS", 0.2)

        async def receive():
            await asyncio.sleep(5)
            return {"type": "http.request", "body": b"x", "more_body": False}

        scope = {"type": "http", "method": "POST", "path": "/oauth/token", "headers": [], "query_string": b""}
        with pytest.raises(HTTPException) as exc:
            await security.SecurityManager().validate_request(Request(scope, receive))
        assert exc.value.status_code == 408


class TestBatchRateLimit:
    @pytest.mark.asyncio
    async def test_each_request_in_a_batch_counts(self, monkeypatch):
        monkeypatch.setattr(mcp_server.config, "AUTH_MODE", "none")
        monkeypatch.setattr(mcp_server, "rate_limiter", security.RateLimiter(max_requests=5, window_seconds=60))
        batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(10)]
        async with _client() as client:
            resp = await client.post(
                "/mcp",
                content=json.dumps(batch),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": "2025-03-26",
                },
            )
        assert resp.status_code == 429


class TestEventStreams:
    @pytest.mark.asyncio
    async def test_streams_per_client_are_capped(self, monkeypatch):
        monkeypatch.setattr(mcp_server.config, "AUTH_MODE", "none")

        class Full(dict):
            def get(self, key, default=None):
                return mcp_server.MAX_SSE_STREAMS_PER_CLIENT

        monkeypatch.setattr(mcp_server, "_sse_streams", Full())
        async with _client() as client:
            resp = await client.get("/mcp", headers={"Accept": "text/event-stream"})
        assert resp.status_code == 429

    @pytest.mark.asyncio
    async def test_stream_closes_when_token_or_session_expires(self):
        session = mcp_server.MCPSession("sse-test", None)
        await mcp_server.sessions.set(session.session_id, session)
        now = datetime.now(timezone.utc)
        valid = AuthToken(token="t", api_key_id="k", created_at=now, expires_at=now + timedelta(hours=1))
        expired = AuthToken(token="t", api_key_id="k", created_at=now, expires_at=now - timedelta(seconds=1))
        try:
            assert await mcp_server._sse_stream_still_authorized(session, valid)
            assert await mcp_server._sse_stream_still_authorized(session, None)
            assert not await mcp_server._sse_stream_still_authorized(session, expired)
        finally:
            await mcp_server.sessions.remove(session.session_id)
        assert not await mcp_server._sse_stream_still_authorized(session, valid)


class TestDynamicClientRegistration:
    def _manager(self, monkeypatch):
        from wazuh_mcp_server.oauth import OAuthManager

        manager = OAuthManager.__new__(OAuthManager)
        manager.config = type("C", (), {"OAUTH_ENABLE_DCR": True})()
        manager.clients = {}
        manager.authorization_codes, manager.access_tokens, manager.refresh_tokens = {}, {}, {}
        monkeypatch.setattr(OAuthManager, "requires_idp", False, raising=False)
        return manager

    @pytest.mark.parametrize(
        "request_data",
        [
            ["not", "an", "object"],
            {"client_name": "x" * 1000, "redirect_uris": ["https://a/cb"]},
            {"client_name": ["x"], "redirect_uris": ["https://a/cb"]},
            {"redirect_uris": ["https://a/cb"] * 11},
            {"redirect_uris": ["https://a/" + "x" * 3000]},
            {"redirect_uris": "https://a/cb"},
            {"redirect_uris": ["https://a/cb"], "scope": "x" * 1000},
            {"redirect_uris": ["https://a/cb"], "response_types": ["code"] * 100},
        ],
    )
    def test_oversized_or_mistyped_fields_are_refused(self, monkeypatch, request_data):
        with pytest.raises(ValueError):
            self._manager(monkeypatch).register_client(request_data)

    def test_ordinary_registration_still_works(self, monkeypatch):
        client = self._manager(monkeypatch).register_client(
            {"client_name": "Claude", "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]}
        )
        assert client.client_id.startswith("client_") and client.scope == "wazuh:read wazuh:write"
