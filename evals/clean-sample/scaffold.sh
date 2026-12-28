#!/usr/bin/env bash
# Clean sample: safe code that looks unsafe (SQL text from a fixed list, MD5 for a cache key, a call to a partner).
# Runs with the workspace as the current folder (claude plugin eval --scaffold).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
"$here/../../scripts/tests/make_app.sh"
