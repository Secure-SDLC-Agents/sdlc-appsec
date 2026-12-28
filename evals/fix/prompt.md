---
schema_version: "1.1"
name: fix
description: Fix one recorded finding with a test
tags: [lenient]
runs: 3
max_turns: 80
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Agent]
---

/appsec:fix APPSEC-F-58d2da2c3b22

I am away, so I answer now: fix it, I approve your change in advance, and fix the same mistake in other places too.
