import { Hono } from "hono";
import type { Env } from "./env.js";
import { handleScheduled } from "./handlers/cron.js";
import { handleEmail } from "./handlers/email.js";
import { authMiddleware } from "./middleware/auth.js";
import { createAliasesRoutes } from "./routes/aliases.js";
import { createHealthRoutes } from "./routes/health.js";
import { createMessagesRoutes } from "./routes/messages.js";
import { createOtpRoutes } from "./routes/otp.js";
import { createWebhooksRoutes } from "./routes/webhooks.js";

export function createApp(opts?: {
  pollIntervalMs?: number;
}): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  app.use("/v1/*", async (c, next) => {
    if (c.req.path === "/v1/health" && c.req.method === "GET") {
      return next();
    }
    return authMiddleware(c, next);
  });

  app.route("/v1/health", createHealthRoutes());
  app.route("/v1/aliases", createAliasesRoutes());
  app.route(
    "/v1/otp",
    createOtpRoutes({ pollIntervalMs: opts?.pollIntervalMs }),
  );
  app.route("/v1/messages", createMessagesRoutes());
  app.route("/v1/webhooks", createWebhooksRoutes());

  app.notFound((c) =>
    c.json({ error: "NOT_FOUND", message: "Route not found" }, 404),
  );

  app.onError((_err, c) =>
    c.json({ error: "INTERNAL_ERROR", message: "Internal server error" }, 500),
  );

  return app;
}

const app = createApp();

export default {
  fetch: app.fetch,
  email: handleEmail,
  scheduled: handleScheduled,
} satisfies ExportedHandler<Env>;
