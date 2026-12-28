#!/usr/bin/env bash
# True positive: 8 weaknesses. The first 4 are missing authorization and broken business rules.
# Runs with the workspace as the current folder (claude plugin eval --scaffold).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
"$here/../../scripts/tests/make_app.sh" order-of-others refund-by-anyone negative-quantity refund-twice \
  role-in-profile sql-in-sort any-partner-address guessable-token
