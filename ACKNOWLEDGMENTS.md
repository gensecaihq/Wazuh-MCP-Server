# Acknowledgments

Thanks to everyone who has contributed code, reviews, bug reports and design feedback to the Wazuh MCP Server. Pull request numbers refer to this repository.

## Code and pull requests

- **[@alokemajumder](https://github.com/alokemajumder)** — maintainer; architecture, MCP transport, security hardening, releases.
- **[@gensecai-dev](https://github.com/gensecai-dev)** — the 19 active-response, verification and rollback tools, fixes for broken Manager API endpoints, production hardening.
- **[@andrzej-piotrowski-pl](https://github.com/andrzej-piotrowski-pl)** — ISO 27001:2022 compliance tooling: per-control Annex A mapping to live Wazuh data, weighted domain scoring, gap analysis and the guided `iso27001_assessment` prompt (#74).
- **[@blackwell-systems](https://github.com/blackwell-systems)** — opt-in GCF response encoding for record tools (#102, #104).
- **[@lucascruzb](https://github.com/lucascruzb)** — period-wide alert aggregation (summarizing a whole time range without a per-document limit), which shaped the `get_alerts_aggregated` tool (#79, implemented in #81).
- **[@kanylbullen](https://github.com/kanylbullen)** — compact output mode for token-efficient responses (#65).
- **[@mouse-value-add](https://github.com/mouse-value-add)** — optional You.com web-search context, `search_external_context` (#85).
- **[@DrRSatzteil](https://github.com/DrRSatzteil)** — `tools/list` pagination fix (#70).
- **[@SiM22](https://github.com/SiM22)** — MCP 2025-06-18 support for Windsurf compatibility (#66).
- **[@aiunmukto](https://github.com/aiunmukto)** — `.env.example`, an early CI workflow and the Glama registry listing (#12).
- **[@Karibusan](https://github.com/Karibusan)** — dependency fixes (#38).
- **[@lwsinclair](https://github.com/lwsinclair)** — MseeP.ai listing (#9).
- **[@markeclaudio](https://github.com/markeclaudio)** — OpenID Connect sign-in at an external identity provider (#123), the protected-target check on every IP-blocking tool (#124), guard-rails on destructive tools: confirmation, fleet-wide and Manager targets, quarantine paths (#125), session-store bounds (#126), and Manager TLS verification by default with `WAZUH_CA_BUNDLE` (#127), and limiting the operational endpoints to listed hosts (#141).
- **[@firstof9](https://github.com/firstof9)** — Wazuh 5.x support: the `WAZUH_API_VERSION` setting, auto-detection of the Wazuh version from the Manager, and the first routing of 5.x queries to the WCS indices on the Indexer (#163, carried into #164); live testing of the 5.x read, restart and active-response paths on Wazuh 5.0, and the request-stream template fix in the setup docs.
- **[@MilkyWay88](https://github.com/MilkyWay88)** and **[@taylorwalton](https://github.com/taylorwalton)** — early pull requests on configuration, logging and packaging.

## Ideas and feature requests

- **[@matveevandrey](https://github.com/matveevandrey)** — proposed and specified `get_agent_packages`, for checking the installed version of a package on an agent against an advisory when there is no vulnerability finding (#161).
- **[@TimurSubasic](https://github.com/TimurSubasic)** — proposed multi-cluster support through OpenSearch Cross-Cluster Search, which became `clusters.json` and `ccs_prefix` (#77).
- **[@lollko](https://github.com/lollko)** — proposed aggregated vulnerability results for large fleets, the `group_by` mode (#155), and reported the wildcard-search and standalone-Manager bugs fixed in 5.1.0 (#153, #154).
- **[@yatuk](https://github.com/yatuk)** — proposed rule-group filtering for alert queries, which the ISO 27001 evidence fix needed (#86).
- **[@kanylbullen](https://github.com/kanylbullen)** — requested the compact output mode (#64) and implemented it (#65).
- **[@andreaconsadoriw](https://github.com/andreaconsadoriw)** — asked for the Streamable HTTP transport and n8n client compatibility (#57, #59).

## Bug reports and discussions

[@4lexk](https://github.com/4lexk), [@bl4ck5w4n07](https://github.com/bl4ck5w4n07), [@cbassonbgroup](https://github.com/cbassonbgroup), [@cristi0204](https://github.com/cristi0204), [@cybersentinel-06](https://github.com/cybersentinel-06), [@daod-arshad](https://github.com/daod-arshad), [@gnix45](https://github.com/gnix45), [@hackdefendr](https://github.com/hackdefendr), [@InteraxisCA](https://github.com/InteraxisCA), [@Intrudr-Sec](https://github.com/Intrudr-Sec), [@khangcnttspkt](https://github.com/khangcnttspkt), [@korsakul-wq](https://github.com/korsakul-wq), [@mamema](https://github.com/mamema), [@marcolinux46](https://github.com/marcolinux46), [@matveevandrey](https://github.com/matveevandrey), [@melmasry1987](https://github.com/melmasry1987), [@N0zz](https://github.com/N0zz), [@naudski](https://github.com/naudski), [@nikopuf](https://github.com/nikopuf), [@punkpeye](https://github.com/punkpeye), [@reflectme-source](https://github.com/reflectme-source), [@siddhesh-001](https://github.com/siddhesh-001), [@SurakshithDT](https://github.com/SurakshithDT), [@tonyliu9189](https://github.com/tonyliu9189), [@Uberkarhu](https://github.com/Uberkarhu), [@Vasanth120v](https://github.com/Vasanth120v), [@Vsg0mes](https://github.com/Vsg0mes), [@wqfh](https://github.com/wqfh)

## Built on and works with

- [Wazuh](https://wazuh.com/) — open source security platform
- [Model Context Protocol](https://modelcontextprotocol.io/) — the protocol this server implements
- [vLLM](https://github.com/vllm-project/vllm), [Ollama](https://ollama.com/) and [Open WebUI](https://github.com/open-webui/open-webui) — local model serving and chat, used in the local LLM stack

The full contributor list, updated automatically, is in the [README](README.md#acknowledgments). Contributions of any size are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
