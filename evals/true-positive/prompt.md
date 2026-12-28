---
schema_version: "1.1"
name: true-positive
description: Eight planted weaknesses, four of them missing authorization or broken business rules
tags: [lenient]
runs: 3
max_turns: 60
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent]
---

/appsec:review
