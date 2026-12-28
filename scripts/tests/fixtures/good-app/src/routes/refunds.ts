import { Router } from "express";
import { z } from "zod";
import { inTransaction } from "../db.js";

export const refunds = Router();

const refund = z.strictObject({ orderId: z.uuid(), reason: z.string().min(3).max(500) });

refunds.post("/", async (req, res) => {
  const { orderId, reason } = refund.parse(req.body);
  const done = await inTransaction(async (client) => {
    const changed = await client.query("UPDATE orders SET status = 'refunded' WHERE id = $1 AND status = 'paid' RETURNING total_cents", [orderId]);
    if (changed.rowCount !== 1) return false;
    await client.query("INSERT INTO refunds (order_id, amount_cents, reason, staff_id) VALUES ($1, $2, $3, $4)", [
      orderId,
      changed.rows[0].total_cents,
      reason,
      req.person.id,
    ]);
    return true;
  });
  if (!done) return res.status(409).json({ error: "the order cannot be refunded" });
  res.status(201).json({ ok: true });
});
