---
name: secure-coding-node
description: This skill should be used when writing, reviewing or fixing security-relevant TypeScript or JavaScript on the server, for example with Express or Next.js - access checks, input validation, database queries, files, outgoing requests, sessions, passwords, tokens or error handling.
user-invocable: false
---

# Secure TypeScript and Node code

Check library details against the version in `package.json`. Prefer what the project already uses over a new package.

## Safe patterns

| Topic | Do | Avoid |
|---|---|---|
| Object access | Put the person into the query: `WHERE id = $1 AND owner_id = $2`. Answer 404 for objects of others | Load by id, then forget to compare. An `ownerId` from the body |
| Function access | Deny by default: one guard on the router, and exceptions for the few public routes | A check in each handler that somebody forgets |
| Input | One strict schema at the edge that refuses unknown fields (Zod: `z.strictObject`, or `.strict()`), with limits for length, range and list size. Use the parsed result, not `req.body` | `as SomeType` on a request: TypeScript checks nothing at run time |
| Writing records | Name each field that may change | `{ ...req.body }`, `Object.assign(user, req.body)`, `data: req.body` |
| SQL | Parameters. For a column or direction, a map from allowed names to fixed text | Template strings in a query; Prisma `$queryRawUnsafe`; Sequelize `literal` with input |
| NoSQL | Check that a value is a string before it enters a filter | `{ email: req.body.email }`, where the body can send `{"$ne": null}` |
| Commands | `execFile` or `spawn` with a list of arguments and no shell; `--` before a file name | `exec` with input; `shell: true` |
| Files | Own names for stored files. `path.resolve(base, name)`, then check that the result starts with `base + path.sep` | `path.join(base, input)` alone: it accepts `..` |
| Outgoing requests | A list of allowed hosts. If any address must work: only `https`, resolve the name, refuse private, loopback and link-local addresses, connect to the address you checked, `redirect: "manual"`, a time and size limit | `fetch(req.body.url)`; a check of the name only, because the name can resolve to an internal address |
| Redirects | A path on the own site, or a map of allowed targets | `res.redirect(req.query.next)`. `//evil.example` also starts with `/` |
| HTML | The framework's escaping. For rich text, a maintained sanitizer | `dangerouslySetInnerHTML`, `innerHTML`, `v-html` with input |
| Passwords | Argon2id (at least 19 MiB, 2 iterations, 1 lane) or scrypt from `node:crypto` | MD5, SHA-256 without a password scheme |
| Random values | `crypto.randomBytes(32)`, `crypto.randomUUID()` | `Math.random()`, time stamps, counters |
| Comparing secrets | `crypto.timingSafeEqual` on two hashes of equal length. It throws when the lengths differ | `===` on a token or signature |
| Session cookies | `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict`, a new id after sign-in, removal on the server at sign-out | Tokens in `localStorage` |
| JWT | A fixed list of algorithms, and check issuer, audience and expiry | `decode` in place of `verify` |
| Webhooks | Check the signature over the raw body, then the time stamp, and store the event id so it runs once | Parsing first, trusting later |
| Money and state | Whole cents. A conditional update, `UPDATE ... SET status = 'refunded' WHERE id = $1 AND status = 'paid'`, and check that one row changed | Read, check, then write in separate steps |
| Errors | A general message and an id to the caller, details to the log without secrets | The stack or the database message in the answer |
| Merging objects | Refuse the keys `__proto__`, `constructor` and `prototype`, or use a `Map` | A recursive merge of input into an object |
| Regular expressions | Limit the length first; no nested repetition such as `(a+)+` | An expression from input |

## Express

- Order matters: a guard protects only the routes that are registered after it.
- Set `express.json({ limit })`. Set `trust proxy` to the exact number of proxies or their addresses. With `true`, a caller can invent their own address and pass a rate limit.
- Express 4 does not catch a rejected promise in an `async` handler. Express 5 passes it to the error handler.
- The error handler comes last and has four parameters.

## Next.js

- **A server action is a public endpoint.** Anybody can call it with any arguments. Check identity, permission and input inside each one.
- Do not rely on middleware (`proxy` in newer versions) as the only access check. A matcher can miss a path, and there was a way to skip middleware completely (CVE-2025-29927). Check again where the data is read.
- Route handlers have no protection of their own.
- Data that a server component passes to a client component is sent to the browser. Pass single fields, not the record. Put `import "server-only"` into modules with secrets or queries.
- Each variable that starts with `NEXT_PUBLIC_` is public.
- Do not cache an answer that depends on the person in a shared cache.

## Test for each fix

Attack the route as a second person, without a session, with a lower role, with an extra field, twice in a row and at the same time: whichever fits the weakness. Expect the status code **and** check that nothing changed.
