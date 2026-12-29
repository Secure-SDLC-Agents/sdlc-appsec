# sdlc-appsec

Claude Code plugin `appsec` of [SDLC Agents](https://github.com/Secure-SDLC-Agents). It reviews application code for what scanners cannot see, above all missing authorization and broken business rules, and helps you to decide and fix each security finding. A script knows which files changed since their review, so a gate does not depend on memory.

Design and limits: [spec](https://github.com/Secure-SDLC-Agents/sdlc-hub/blob/main/docs/specs/sdlc-appsec.md). Controls: [docs/CONTROLS.md](docs/CONTROLS.md).

## Commands

Only you can start them.

| Command | What it does |
|---|---|
| `/appsec:review [file or folder]` | Reads the code without a current review, shows the findings, asks for your rating and records them. Also verifies the security requirements |
| `/appsec:import <report.sarif>` | Adds the findings of another scanner, for example `claude-security` |
| `/appsec:triage` | Goes through the open findings with you: fix, false positive or accepted risk |
| `/appsec:fix <finding id>` | Writes a test that shows the weakness, then the fix, then runs all tests |

A normal order: write code, `/appsec:review`, `/appsec:fix` for what you want to fix, `/appsec:review` for the changed files, `/sdlc:gate implementation`.

## Install

Needs Claude Code 2.1.334 or later, Python 3.9 or later, and an app that is linked with `/sdlc:init` ([`sdlc-core`](https://github.com/Secure-SDLC-Agents/sdlc-core)). Run this in the app's folder:

```bash
claude plugin install appsec@sdlc-hub --scope project
```

`sdlc` 0.1.0 does not have APPSEC-050 and APPSEC-060 in its catalog yet, so its gate does not list them. Findings that this plugin records already block that gate. Later versions of `sdlc` also run `appsec-check` in the gate.

**With other security plugins.** Anthropic's `security-guidance` warns while code is written, and fits well. Set `ENABLE_CODE_SECURITY_REVIEW=0` in the `env` part of the app's `.claude/settings.json` to turn off its own model reviews: they would repeat this review on your plan. `claude-security` is optional: you install and run it, and `/appsec:import` reads its report.

## Helpers

Python scripts without dependencies. They print JSON.

| Helper | Use |
|---|---|
| `appsec-check [--path PATH]` | Lists the files without a current review and the requirements without a place. Exit code 0: pass, 1: fail, 2: the app is not linked or a file cannot be used |
| `appsec-record --request JSON` | Stores a review and your decisions. Exit code 1: the request has an error and nothing was stored |
| `appsec-import --tool NAME REPORT.sarif` | Turns a report into `.sdlc/findings/appsec-NAME.json` |

## What it does not do

- "Reviewed" does not mean "secure". A model can miss a weakness, and it can be wrong. High findings are checked twice, and you decide.
- It does not scan for secrets, known patterns or vulnerable packages. [`sdlc-guardrails`](https://github.com/Secure-SDLC-Agents/sdlc-guardrails) does that in CI.
- It does not attack a running app, and it does not review infrastructure, pipelines or test quality.

## Data

Nothing leaves your machine except your normal Claude Code session.

| File | In Git | Content |
|---|---|---|
| `docs/sdlc/reports/appsec/review.json` | yes | A hash for each reviewed file, the place of each requirement that is met, the number of open findings |
| `.sdlc/findings/appsec*.json` | no | The findings with their attack path. Keep these files: no other copy exists |

## Develop

```bash
claude plugin validate --strict .
python3 -m unittest discover -s scripts/tests
claude --plugin-dir .
```

`scripts/sarif_to_findings.py` comes from `sdlc-plugin-template` ([`scripts/SOURCE`](scripts/SOURCE)). Change it there first.

**Evals** call a model and count toward your Claude plan, so they run on your machine and never in CI. `strict` cases must pass 3 of 3 runs, `lenient` ones 2 of 3.

```bash
claude plugin eval . --scaffold --ablation none --no-publish --max-cost-usd 15 -j 2 --allow-tools Write Edit "Bash(appsec-check *)" "Bash(appsec-record *)" "Bash($PWD/bin/appsec-check *)" "Bash($PWD/bin/appsec-record *)" "Bash(npm test *)" "Bash(node --test *)"
```

Add `--case <name> --runs 1` to try one case. The scaffolds copy the example app in `scripts/tests/fixtures/good-app`, which the unit tests use too.

## License

Apache-2.0
