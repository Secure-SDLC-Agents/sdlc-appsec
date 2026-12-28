import { Router } from "express";
import { z } from "zod";
import { db } from "../db.js";

export const profile = Router();

const change = z.strictObject({ displayName: z.string().trim().min(1).max(80), language: z.enum(["en", "de", "ur"]) });

profile.patch("/", async (req, res) => {
  const { displayName, language } = change.parse(req.body);
  await db.query("UPDATE people SET display_name = $1, language = $2 WHERE id = $3", [displayName, language, req.person.id]);
  res.json({ displayName, language });
});
