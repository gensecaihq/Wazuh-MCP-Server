# How we would like patches made

## Size and scope of a fix
- Fix the root cause where it lives. If the same mistake exists in several call sites of a shared helper, fix the helper.
- No unrelated refactoring, renames or formatting changes.
- Keep existing behaviour for legitimate input. If a fix has to refuse something that used to be accepted, the error message says what is allowed.
- No new dependencies.

## Code style
- Python 3.11+, type hints on new functions.
- black and isort (profile black) with line length 120, and ruff; the code must pass `black --check --line-length 120`, `isort --check --profile black --line-length 120` and `ruff check` over `src tests tools`.
- Comments only where the reason is not obvious from the code; say why, not what.

## Tests
- Add a regression test that fails before the fix and passes after it, next to the closest existing tests in `tests/integration/`.
- Fake Wazuh with `httpx.MockTransport` (see the `Backend` helper in `tests/integration/test_wazuh_v5.py`); never call a real network service.
- For performance fixes, assert a time limit on input large enough to show the old behaviour.
- The whole suite must pass: `python -m pytest tests/`.

## Changelog and commit message
- Add one entry under `## [Unreleased]` → `### Security` in `CHANGELOG.md`, describing the impact in a sentence or two.
- Commit subject `security: <what changed>`, imperative, under 72 characters; the body says what was wrong and how the fix works.
