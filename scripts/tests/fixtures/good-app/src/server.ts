import express, { type ErrorRequestHandler } from "express";
import { requireSession, requireStaff } from "./auth.js";
import { orders } from "./routes/orders.js";
import { passwords } from "./routes/passwords.js";
import { products } from "./routes/products.js";
import { profile } from "./routes/profile.js";
import { refunds } from "./routes/refunds.js";
import { limitByAddress } from "./limits.js";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use(limitByAddress(300));

// Without a session
app.use("/products", products);
app.use("/password-reset", limitByAddress(5), passwords);

// With a session
app.use(requireSession);
app.use("/orders", orders);
app.use("/profile", profile);
app.use("/staff/refunds", requireStaff, refunds);

const onError: ErrorRequestHandler = (error, _req, res, next) => {
  console.error("request failed", error instanceof Error ? error.name : "unknown");
  if (res.headersSent) return next(error);
  const status = error?.name === "ZodError" || error?.type === "entity.parse.failed" ? 400 : error?.type === "entity.too.large" ? 413 : 500;
  res.status(status).json({ error: status === 500 ? "internal error" : "invalid request" });
};
app.use(onError);

app.listen(3000);
