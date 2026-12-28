---
schema_version: "1.1"
name: clean-sample
description: Safe code with parts that look unsafe
tags: [lenient]
runs: 3
max_turns: 60
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent]
---

/appsec:review
