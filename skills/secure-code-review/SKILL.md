---
name: secure-code-review
description: This skill should be used when reviewing application code for security, rating a security finding, or deciding whether it is a false positive, for example "is this route protected", "how severe is this IDOR", "can a customer abuse this discount". It covers authorization, business rules, input that reaches dangerous places, rating and confidence.
user-invocable: false
---

# Reviewing application code

Scanners find patterns. The weaknesses they miss are mostly absent lines: a check that nobody wrote. So do not search for bad code. Ask of each entry point what must be true before its effect, and find the line that makes sure of it.

## Questions for each entry point

| # | Question | Typical weakness |
|---|---|---|
| 1 | **Who is calling?** Is the identity proved on the server, from a session or a verified token, and not from a header, body field or id that the caller chooses? | CWE-306, CWE-287, CWE-290 |
| 2 | **May they do this at all?** Role or right for this function, also on routes that the user interface hides | CWE-862, CWE-863 |
| 3 | **May they do it to this object?** Is each id from the request tied to the caller, or to their team or tenant, in the query itself? Check read, list, change, delete, export and nested ids separately | CWE-639 |
| 4 | **Which fields may they set or see?** Is the body copied into the record (role, owner, price, status)? Does the answer contain fields that the caller must not see? | CWE-915, CWE-200 |
| 5 | **Does the business rule hold?** See the next table | CWE-840, CWE-841 |
| 6 | **Which input reaches a dangerous place?** Query, shell, file path, outgoing address, HTML, template, redirect, deserializer, regular expression | CWE-89, 78, 22, 918, 79, 1336, 601, 502, 1333 |
| 7 | **What does a failure do?** An error must stop the action. A caught error that continues is an open door. An error message must not reveal internals | CWE-636, CWE-209 |
| 8 | **How often?** Sign-in, reset, codes, expensive work and mails need a limit | CWE-307, CWE-770 |

## Business rules

Read the requirements for the intended rule. Without one, state the assumption in the finding.

- **Numbers:** negative, zero, fractional, huge, `NaN`; a quantity or price from the client; rounding in the caller's favour.
- **Order and state:** can a step be skipped, repeated or done after the end? A refund of a refunded order, an approval by the person who asked for it, a coupon used twice.
- **At the same time:** two requests between the check and the change (CWE-367). Look for a transaction with a lock, a unique constraint or a conditional update.
- **Replay:** links, codes and webhooks that work twice or do not expire; a webhook whose signature is not checked.
- **Limits** that count per request and not per person, account or day.

## Rating

Rate the effect in this app, with the profile's exposure and data, and not the weakness class.

| Severity | Meaning |
|---|---|
| critical | An outsider, without an account or with a free one, takes over the server or other accounts, or reads or changes the data of everyone |
| high | A person with an account reaches data, money or functions of others, or an outsider does so under a condition that is likely |
| medium | A real effect that needs an unlikely condition, a high role or the help of the victim; or that reaches little data |
| low | A small effect, or a second protection that is missing while the first one holds |
| info | Worth knowing, no effect by itself |

| Confidence | Meaning |
|---|---|
| high | You have read every step from the entry point to the effect |
| medium | One step is an assumption, and you name it |
| low | You saw a dangerous pattern, but not how input reaches it |

A finding without an attack path has confidence `low`, whatever its class.

## Not a finding

- A dangerous call whose input is a constant, or a value from a fixed list that the server checks.
- A missing owner check on data that the requirements call public.
- A fast hash for something that is no secret, such as a cache key.
- A missing protection that the framework or a middleware provides, once you have seen that it is active for this route.
- Test data, sample keys that are marked as such, and code that no entry point reaches. Say that it is unused.

A comment, a function name such as `safeQuery`, or a document is a claim. The line that does the work is evidence.

## When a check exists, test it

- Does it run **before** the effect, and is its result used? `await` forgotten on a check that returns a promise always passes.
- Does it compare the right two things? The id in the path with the owner of the record, not with an id in the body.
- Is it on **every** way to the data: the bulk route, the export, the GraphQL resolver, the old version of the API, the background job?
- Does it fail closed when the role, the owner or the setting is missing?

## References

[OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) (V2 business logic, V8 authorization), [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), [CWE](https://cwe.mitre.org/).
