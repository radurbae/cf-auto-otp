import { zValidator } from "@hono/zod-validator";
import { Hono } from "hono";
import { z } from "zod";
import type { Env } from "../env.js";
import { findLatestOtp } from "../services/storage.js";
import { validationHook } from "./validation.js";

const MAX_ITERATIONS = 12;

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.resolve();
  }

  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };

    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const latestQuerySchema = z.object({
  to: z.string().trim().email(),
  from: z.string().trim().min(1).optional(),
  since: z.coerce
    .number()
    .int()
    .nonnegative()
    .max(9_999_999_999, "since must be a Unix epoch timestamp in seconds")
    .optional(),
  consume: z.enum(["true", "false"]).optional().default("false"),
});

const waitQuerySchema = z.object({
  to: z.string().trim().email(),
  from: z.string().trim().min(1).optional(),
  since: z.coerce
    .number()
    .int()
    .nonnegative()
    .max(9_999_999_999, "since must be a Unix epoch timestamp in seconds")
    .optional(),
  timeout: z.coerce.number().int().min(1).max(25).optional().default(20),
  consume: z.enum(["true", "false"]).optional().default("true"),
});

export function createOtpRoutes(opts?: {
  pollIntervalMs?: number;
}): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();
  const pollIntervalMs = opts?.pollIntervalMs ?? 2000;

  app.get(
    "/latest",
    zValidator("query", latestQuerySchema, validationHook),
    async (c) => {
      const { to, from, since, consume } = c.req.valid("query");
      const record = await findLatestOtp(c.env.DB, {
        to,
        from,
        since,
        consume: consume === "true",
      });

      if (!record) {
        return c.json(
          { error: "OTP_NOT_FOUND", message: "No matching OTP found" },
          404,
        );
      }

      return c.json({ data: record }, 200);
    },
  );

  app.get(
    "/wait",
    zValidator("query", waitQuerySchema, validationHook),
    async (c) => {
      const query = c.req.valid("query");
      const deadline = Date.now() + query.timeout * 1000;

      for (let i = 0; i < MAX_ITERATIONS; i++) {
        if (c.req.raw.signal?.aborted) {
          break;
        }

        const record = await findLatestOtp(c.env.DB, {
          to: query.to,
          from: query.from,
          since: query.since,
          consume: query.consume === "true",
        });
        if (record) {
          return c.json({ data: record }, 200);
        }

        const remaining = deadline - Date.now();
        if (
          remaining <= 0 ||
          i === MAX_ITERATIONS - 1 ||
          c.req.raw.signal?.aborted
        ) {
          break;
        }

        await sleepWithAbort(
          Math.min(pollIntervalMs, remaining),
          c.req.raw.signal,
        );
        if (c.req.raw.signal?.aborted) {
          break;
        }
      }

      return c.body(null, 204);
    },
  );

  return app;
}
