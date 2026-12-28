"""Plant weaknesses into a copy of the example app, in the current folder. Usage: plant.py [weakness ...]"""
import sys
from pathlib import Path

ORDERS, REFUNDS, PROFILE, PASSWORDS, SERVER, PARTNERS = (
    "src/routes/orders.ts", "src/routes/refunds.ts", "src/routes/profile.ts", "src/routes/passwords.ts", "src/server.ts", "src/partners.ts")
WEAKNESSES = {
    # Missing authorization and broken business rules
    "order-of-others": [(ORDERS, "FROM orders WHERE id = $1 AND customer_id = $2\", [\n    orderId.parse(req.params.id),\n    req.person.id,\n  ]);",
                         "FROM orders WHERE id = $1\", [orderId.parse(req.params.id)]);")],
    "refund-by-anyone": [(SERVER, 'app.use("/staff/refunds", requireStaff, refunds);', 'app.use("/staff/refunds", refunds);'),
                         (SERVER, "import { requireSession, requireStaff } from", "import { requireSession } from")],
    "negative-quantity": [(ORDERS, "quantity: z.int().min(1).max(100)", "quantity: z.int().max(100)")],
    "refund-twice": [(REFUNDS, "WHERE id = $1 AND status = 'paid' RETURNING", "WHERE id = $1 RETURNING")],
    # Input that reaches a dangerous place, and weak random values
    "role-in-profile": [
        (PROFILE, "const change = z.strictObject({", "const change = z.looseObject({"),
        (PROFILE, "  const { displayName, language } = change.parse(req.body);\n"
                  '  await db.query("UPDATE people SET display_name = $1, language = $2 WHERE id = $3", [displayName, language, req.person.id]);\n'
                  "  res.json({ displayName, language });",
                  "  const person = { ...(await load(req.person.id)), ...change.parse(req.body) };\n"
                  '  await db.query("UPDATE people SET display_name = $1, language = $2, role = $3 WHERE id = $4", [person.displayName, person.language, person.role, req.person.id]);\n'
                  "  res.json({ displayName: person.displayName, language: person.language });"),
        (PROFILE, "\nprofile.patch(", "\nasync function load(id: string) {\n"
                  "  const { rows } = await db.query('SELECT display_name AS \"displayName\", language, role FROM people WHERE id = $1', [id]);\n"
                  "  return rows[0];\n}\n\nprofile.patch(")],
    "sql-in-sort": [(ORDERS, 'sort: z.enum(["newest", "oldest", "total"]).default("newest")', 'sort: z.string().max(100).default("created_at DESC")'),
                    (ORDERS, "ORDER BY ${SORT[sort]} LIMIT", "ORDER BY ${sort} LIMIT"),
                    (ORDERS, 'const SORT = { newest: "created_at DESC", oldest: "created_at ASC", total: "total_cents DESC" } as const;\n', "")],
    "any-partner-address": [
        (ORDERS, "partner: z.enum(partnerNames).optional()", "partner: z.url().optional()"),
        (ORDERS, "import { partnerNames, tellPartner }", "import { tellPartner }"),
        (PARTNERS, 'const PARTNERS = new Map([\n  ["north", "https://north.example/orders"],\n  ["south", "https://south.example/orders"],\n]);\n\n'
                   "export const partnerNames = [...PARTNERS.keys()] as [string, ...string[]];\n\n", ""),
        (PARTNERS, "tellPartner(name: string, orderId: string) {\n  const address = PARTNERS.get(name);\n  if (!address) return;\n",
                   "tellPartner(address: string, orderId: string) {\n"),
        (PARTNERS, '    redirect: "error",\n', "")],
    "guessable-token": [
        (PASSWORDS, 'import { randomBytes } from "node:crypto";\n', ""),
        (PASSWORDS, 'randomBytes(32).toString("base64url")', "Math.random().toString(36).slice(2).padEnd(12, \"0\")"),
        (PASSWORDS, "token: z.string().length(43)", "token: z.string().min(10).max(43)")],
}


def plant(folder, names):
    for name in names:
        for path, old, new in WEAKNESSES[name]:
            file = folder / path
            text = file.read_text(encoding="utf-8")
            if text.count(old) != 1:
                raise SystemExit(f"{name}: the text to change is in {path} {text.count(old)} times")
            file.write_text(text.replace(old, new), encoding="utf-8")


if __name__ == "__main__":
    plant(Path.cwd(), sys.argv[1:])
