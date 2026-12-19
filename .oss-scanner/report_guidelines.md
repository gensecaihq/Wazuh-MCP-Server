# How we would like reports written

## Layout and length
- One root cause per report, under about a page and a half.
- Sections in this order: Summary, Attacker position, Affected versions and configuration, Reproduction, Impact, Suggested fix.

## What every report should state
- The attacker's starting position: unauthenticated network client, a token with `wazuh:read`, a token with `wazuh:write`, an OAuth client, or someone who controls data a monitored host sends to Wazuh.
- The configuration needed: `AUTH_MODE`, and any non-default setting (for example `OAUTH_ENABLE_DCR=true`, multi-cluster, Wazuh 4.x or 5.x).
- The entry point (HTTP route, or MCP tool name and argument) and the file and function where it goes wrong.
- A reproduction we can run without a real Wazuh: a request sequence against a local instance, or a pytest test using the `Backend` helper in `tests/integration/test_wazuh_v5.py`. Say what you observed and what you expected.
- For a safeguard bypass, the exact request that reaches Wazuh (method, path, parameters or query body).
- For performance or denial-of-service issues, measured timings at two input sizes.

## Style
- Plain, factual and specific. Name the code; no generic descriptions of the vulnerability class.
- Title in the form `<component>: <what goes wrong>`, for example `oauth: refresh token accepted after revocation`.
- Do not include real credentials, hostnames or data from anyone's deployment.
