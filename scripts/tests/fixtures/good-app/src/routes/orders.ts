import { Router } from "express";
import { z } from "zod";
import { db, inTransaction } from "../db.js";
import { partnerNames, tellPartner } from "../partners.js";

export const orders = Router();

const SORT = { newest: "created_at DESC", oldest: "created_at ASC", total: "total_cents DESC" } as const;
const listQuery = z.object({ sort: z.enum(["newest", "oldest", "total"]).default("newest") });
const orderId = z.uuid();
const newOrder = z.strictObject({
  items: z.array(z.strictObject({ productId: z.uuid(), quantity: z.int().min(1).max(100) })).min(1).max(50),
  partner: z.enum(partnerNames).optional(),
});

orders.get("/", async (req, res) => {
  const { sort } = listQuery.parse(req.query);
  const { rows } = await db.query(
    `SELECT id, status, total_cents, created_at FROM orders WHERE customer_id = $1 ORDER BY ${SORT[sort]} LIMIT 100`,
    [req.person.id],
  );
  res.json(rows);
});

orders.get("/:id", async (req, res) => {
  const { rows } = await db.query("SELECT id, status, total_cents, created_at FROM orders WHERE id = $1 AND customer_id = $2", [
    orderId.parse(req.params.id),
    req.person.id,
  ]);
  if (!rows[0]) return res.status(404).json({ error: "not found" });
  res.json(rows[0]);
});

orders.post("/", async (req, res) => {
  const { items, partner } = newOrder.parse(req.body);
  const id = await inTransaction(async (client) => {
    let total = 0;
    for (const item of items) {
      const { rows } = await client.query("SELECT price_cents FROM products WHERE id = $1 AND visible", [item.productId]);
      if (!rows[0]) return null;
      total += rows[0].price_cents * item.quantity;
    }
    const created = await client.query("INSERT INTO orders (customer_id, status, total_cents) VALUES ($1, 'open', $2) RETURNING id", [
      req.person.id,
      total,
    ]);
    for (const item of items) {
      await client.query("INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, $3)", [created.rows[0].id, item.productId, item.quantity]);
    }
    return created.rows[0].id as string;
  });
  if (!id) return res.status(400).json({ error: "unknown product" });
  if (partner) await tellPartner(partner, id).catch(() => console.error("partner not reached"));
  res.status(201).json({ id });
});
