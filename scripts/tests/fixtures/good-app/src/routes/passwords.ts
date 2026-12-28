import { randomBytes } from "node:crypto";
import argon2 from "argon2";
import { Router } from "express";
import { z } from "zod";
import { sha256 } from "../auth.js";
import { db, inTransaction } from "../db.js";
import { sendResetMail } from "../mail.js";

export const passwords = Router();

const ask = z.strictObject({ email: z.email().max(254) });
const change = z.strictObject({ token: z.string().length(43), password: z.string().min(12).max(200) });

async function startReset(email: string) {
  const { rows } = await db.query("SELECT id FROM people WHERE email = $1", [email.toLowerCase()]);
  if (!rows[0]) return;
  const token = randomBytes(32).toString("base64url");
  await db.query("INSERT INTO password_resets (person_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '30 minutes')", [rows[0].id, sha256(token)]);
  await sendResetMail(rows[0].id, token);
}

passwords.post("/", (req, res) => {
  const { email } = ask.parse(req.body);
  // The answer does not wait, so its content and its time are the same for an unknown address.
  startReset(email).catch(() => console.error("reset mail failed"));
  res.status(202).json({ ok: true });
});

passwords.post("/confirm", async (req, res) => {
  const { token, password } = change.parse(req.body);
  const hash = await argon2.hash(password);
  const done = await inTransaction(async (client) => {
    const used = await client.query("DELETE FROM password_resets WHERE token_hash = $1 AND expires_at > now() RETURNING person_id", [sha256(token)]);
    if (used.rowCount !== 1) return false;
    const person = used.rows[0].person_id;
    await client.query("UPDATE people SET password_hash = $1 WHERE id = $2", [hash, person]);
    await client.query("DELETE FROM password_resets WHERE person_id = $1", [person]);
    await client.query("DELETE FROM sessions WHERE person_id = $1", [person]);
    return true;
  });
  if (!done) return res.status(400).json({ error: "the link is not valid" });
  res.json({ ok: true });
});
