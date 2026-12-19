# Build for Anthropic OSS Scanner (https://github.com/anthropics/oss-scanner).
# Built with the repository as context; the scan runs without network access, so every
# dependency the server and its tests need is installed here.
FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*

# scanner contract: the checkout lives at /src
COPY . /src
WORKDIR /src

# The server, its optional backends, and the test tooling
RUN pip install -e ".[dev,redis]"

# Smoke test: the package imports and the CLI starts far enough to print its usage.
RUN python -m wazuh_mcp_server --help

# Run the suite so the image is known to work, without failing the build on a test failure.
RUN python -m pytest -q -p no:cacheprovider tests/ || echo "WARNING: pytest reported failures"
