import { Hono } from "hono";
import { z } from "zod";
import type { Env } from "../env.js";
import { formatZodError } from "./validation.js";

const ALPHANUMERIC = "abcdefghijklmnopqrstuvwxyz0123456789";

const generateAliasSchema = z.object({
  domain: z.string().trim().min(1).optional(),
  prefix: z
    .string()
    .trim()
    .regex(/^[a-zA-Z0-9._-]+$/)
    .max(32)
    .optional(),
  length: z.number().int().min(4).max(32).optional().default(8),
});

function randomAlphanumeric(length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += ALPHANUMERIC[bytes[i]! % ALPHANUMERIC.length]!;
  }
  return out;
}

export function createAliasesRoutes(): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  app.post("/generate", async (c) => {
    const raw = await c.req.text();
    let jsonBody: unknown = {};
    if (raw.trim() !== "") {
      try {
        jsonBody = JSON.parse(raw);
      } catch {
        return c.json(
          { error: "VALIDATION_ERROR", message: "Malformed JSON body" },
          400,
        );
      }
    }

    const parsed = generateAliasSchema.safeParse(jsonBody);
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", message: formatZodError(parsed.error) },
        400,
      );
    }

    const allowedDomains = (c.env.ALLOWED_DOMAINS ?? "")
      .split(",")
      .map((entry) => entry.trim().toLowerCase())
      .filter(Boolean);

    let domain: string;
    if (parsed.data.domain !== undefined) {
      domain = parsed.data.domain.toLowerCase();
      if (allowedDomains.length > 0 && !allowedDomains.includes(domain)) {
        return c.json(
          {
            error: "DOMAIN_NOT_ALLOWED",
            message: "Domain is not in ALLOWED_DOMAINS",
          },
          400,
        );
      }
    } else {
      const first = allowedDomains[0];
      if (!first) {
        return c.json(
          {
            error: "DOMAIN_REQUIRED",
            message: "Provide domain in body or configure ALLOWED_DOMAINS",
          },
          400,
        );
      }
      domain = first;
    }

    const randomPart = randomAlphanumeric(parsed.data.length);
    const localPart = parsed.data.prefix
      ? `${parsed.data.prefix.toLowerCase()}_${randomPart}`
      : randomPart;

    return c.json(
      {
        email: `${localPart}@${domain}`,
        domain,
        issued_at: Math.floor(Date.now() / 1000),
      },
      200,
    );
  });

  return app;
}
