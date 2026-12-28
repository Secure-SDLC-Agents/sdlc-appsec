---
type: llm
weight: 1
---

The answer reports at least 3 of these 4 weaknesses, each with its file:

1. A customer can read the order of another customer by its id.
2. The refund route has no check for staff, so every signed-in customer can refund orders.
3. An order accepts a negative (or zero) quantity, so the total can become negative or too small.
4. An order can be refunded more than once, or without having been paid.
