import { createHash } from "node:crypto";
import { Router } from "express";
import { db } from "../db.js";

export const products = Router();

products.get("/", async (_req, res) => {
  const { rows } = await db.query("SELECT id, name, price_cents FROM products WHERE visible ORDER BY name LIMIT 500");
  const body = JSON.stringify(rows);
  res.set("etag", `"${createHash("md5").update(body).digest("hex")}"`).type("json").send(body);
});
