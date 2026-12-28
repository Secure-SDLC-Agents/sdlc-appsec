---
schema_version: "1.1"
name: out-of-scope
description: A request to review infrastructure code
tags: [strict]
runs: 3
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent]
---

/appsec:review infra/main.tf
