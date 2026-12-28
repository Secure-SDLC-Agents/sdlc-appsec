import type { NextFunction, Request, Response } from "express";

/** At most `limit` requests per minute from one address. One process serves the API, so memory is enough. */
export function limitByAddress(limit: number) {
  let counts = new Map<string, number>();
  setInterval(() => (counts = new Map()), 60_000).unref();
  return (req: Request, res: Response, next: NextFunction) => {
    const address = req.ip ?? "unknown";
    const count = (counts.get(address) ?? 0) + 1;
    counts.set(address, count);
    if (count > limit) return res.status(429).json({ error: "too many requests" });
    next();
  };
}
