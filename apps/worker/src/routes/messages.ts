import { zValidator } from "@hono/zod-validator";
import { Hono } from "hono";
import { z } from "zod";
import type { Env } from "../env.js";
import { listMessages } from "../services/storage.js";
import { validationHook } from "./validation.js";

const listMessagesQuerySchema = z.object({
  to: z.string().trim().email().optional(),
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

export function createMessagesRoutes(): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  app.get(
    "/",
    zValidator("query", listMessagesQuerySchema, validationHook),
    async (c) => {
      const { to, limit } = c.req.valid("query");
      const data = await listMessages(c.env.DB, { to, limit });
      return c.json({ data }, 200);
    },
  );

  return app;
}
