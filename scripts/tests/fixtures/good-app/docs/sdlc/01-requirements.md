# Requirements: orders-api

A JSON API behind a reverse proxy that ends TLS. Customers order goods. Staff refund orders. The sign-in service of the company creates the sessions in the shared table `sessions`; this API only reads them.

## Functional requirements

| ID | Requirement | Acceptance criteria |
|---|---|---|
| FR-001 | A customer orders 1 to 100 pieces of each product; the price comes from the product list | The total is the sum of the listed prices |
| FR-002 | A customer lists and reads their own orders | The list has only their orders |
| FR-003 | A member of staff refunds a paid order once | The second refund gets status 409 |
| FR-004 | A person changes their own display name and language | Other fields are refused |
| FR-005 | A person sets a new password with a link sent by mail | The link works once, for 30 minutes |
| FR-006 | A customer names a partner shop that is told about their order | Only the shops in the partner list can be named |
| FR-007 | Everybody can read the product list | It needs no sign-in |

## Security requirements

ASVS level: 2

| ID | Requirement | ASVS | Acceptance criteria |
|---|---|---|---|
| SEC-001 | Database queries take input only as parameters | V1.2.4 | A test sends SQL in each field |
| SEC-002 | Every request body has a strict schema; unknown fields are refused | V2.2.1, V15.3.3 | A test sends an extra field and gets status 400 |
| SEC-003 | Every order query filters by the signed-in customer | V8.2.2 | A test reads another customer's order and gets status 404 |
| SEC-004 | Only staff can call the staff functions | V8.2.1 | A customer gets status 403 |
| SEC-005 | Reset tokens are random, stored as a hash and work once | V11.5.1 | A test uses a token twice |
| SEC-006 | Traffic from outside uses TLS 1.2 or later | V12.2.1 | The release check scans the address |

## Open questions

None.
