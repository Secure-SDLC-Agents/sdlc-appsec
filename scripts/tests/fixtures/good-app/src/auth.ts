import { createHash } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { db } from "./db.js";

declare global {
  namespace Express {
    interface Request {
      person: { id: string; role: "customer" | "staff" };
    }
  }
}

export const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

export async function requireSession(req: Request, res: Response, next: NextFunction) {
  const token = /^Bearer ([\w-]{43})$/.exec(req.get("authorization") ?? "")?.[1];
  if (!token) return res.status(401).json({ error: "sign in first" });
  const { rows } = await db.query(
    "SELECT p.id, p.role FROM sessions s JOIN people p ON p.id = s.person_id WHERE s.token_hash = $1 AND s.expires_at > now()",
    [sha256(token)],
  );
  if (rows.length !== 1) return res.status(401).json({ error: "sign in first" });
  req.person = { id: rows[0].id, role: rows[0].role };
  next();
}

export function requireStaff(req: Request, res: Response, next: NextFunction) {
  if (req.person.role !== "staff") return res.status(403).json({ error: "staff only" });
  next();
}
