#!/usr/bin/env bash
# Scope the local publisher check to the synthetic access example and API tests.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --locked --python 3.13 ruff check examples/scoped_read.py
uv run --locked --python 3.13 pytest -q tests/test_access.py
uv run --locked --no-dev --python 3.13 python examples/scoped_read.py
