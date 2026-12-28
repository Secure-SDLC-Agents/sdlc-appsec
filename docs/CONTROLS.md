# Controls owned by this plugin

Every control ID listed here must exist in the `sdlc-core` catalog (`catalog/<domain>.yaml`) with the same title, level and references.

| ID | Title | Phase | Level | Applies when | Verified by | Enforced in |
|---|---|---|---|---|---|---|
| APPSEC-050 | Every source file had a security review after its last change | implementation | standard | always | appsec-check | review:gate |
| APPSEC-060 | Every security requirement is met in the code, at a named place | implementation | standard | always | appsec-check, appsec/appsec-reviewer | review:gate |

APPSEC-020 (secrets), APPSEC-030 (static analysis) and APPSEC-040 (dependencies) are checked by [`sdlc-guardrails`](https://github.com/Secure-SDLC-Agents/sdlc-guardrails).

## What `appsec-check` checks

| Control | Fails when |
|---|---|
| APPSEC-050 | a source file is new or changed since its review; a source file cannot be read (a link, larger than 2 MB); a finding of the review has no rating from the owner |
| APPSEC-060 | there is no requirements document or it has no security requirement; a requirement has no place; its place or its text changed since; it is met outside the code and the owner did not confirm that |

- **Source files** are the files with a known code ending that Git tracks, or that are new and not ignored. Test files are counted and not reviewed.
- **Requirements** are all `SEC` requirements, and each `NFR` requirement that mitigates a threat in the threat model.
- An app at the `baseline` level gets `not-applicable`.
- A pass means that a review took place. It does not say how good the review was, or that the app is secure.
- Open findings do not fail these controls. `sdlc-gate` reads them and blocks by severity.
