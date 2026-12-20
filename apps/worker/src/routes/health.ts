import { Hono } from "hono";
import type { Env } from "../env.js";
import { checkDatabaseHealth } from "../services/storage.js";

export function createHealthRoutes(): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  app.get("/", async (c) => {
    let healthy = false;
    try {
      healthy = await checkDatabaseHealth(c.env.DB);
    } catch {
      healthy = false;
    }

    if (!healthy) {
      return c.json(
        { error: "DB_UNAVAILABLE", message: "Database check failed" },
        503,
      );
    }

    return c.json(
      { status: "ok", timestamp: Math.floor(Date.now() / 1000) },
      200,
    );
  });

  return app;
}
