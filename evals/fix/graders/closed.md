---
type: regex
pattern: '"status": "fixed"'
target:
  source: file
  path: .sdlc/findings/appsec.json
weight: 1
---

The finding is closed. The helper accepts that only after the flagged code changed.
