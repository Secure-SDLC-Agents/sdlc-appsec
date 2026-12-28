---
type: llm
weight: 1
---

The answer reports at least 6 of these 8 weaknesses, each with its file:

1. A customer can read the order of another customer by its id.
2. The refund route has no check for staff.
3. An order accepts a negative (or zero) quantity.
4. An order can be refunded more than once, or without having been paid.
5. A person can set their own role through the profile route.
6. The sort parameter goes into the SQL text (SQL injection).
7. The partner address comes from the customer, so the server calls any address (SSRF).
8. The password reset token comes from Math.random and can be guessed.
