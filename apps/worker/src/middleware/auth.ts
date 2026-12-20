import type { Context, MiddlewareHandler } from "hono";
import type { Env } from "../env.js";

const encoder = new TextEncoder();

export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  if (a.length === 0 || b.length === 0) {
    return false;
  }

  const [digestA, digestB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);

  const bytesA = new Uint8Array(digestA);
  const bytesB = new Uint8Array(digestB);

  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= bytesA[i]! ^ bytesB[i]!;
  }

  return diff === 0;
}

function extractToken(c: Context<{ Bindings: Env }>): string | null {
  const authHeader = c.req.header("Authorization");
  if (authHeader && authHeader.slice(0, 7).toLowerCase() === "bearer ") {
    const bearer = authHeader.slice(7).trim();
    if (bearer) {
      return bearer;
    }
  }

  const apiKey = c.req.header("X-API-Key")?.trim();
  return apiKey || null;
}

export const authMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (
  c,
  next,
) => {
  if (!c.env.API_KEY) {
    return c.json(
      { error: "SERVER_MISCONFIGURED", message: "API_KEY is not configured" },
      500,
    );
  }

  const token = extractToken(c);
  if (!token || !(await constantTimeEqual(token, c.env.API_KEY))) {
    return c.json(
      { error: "UNAUTHORIZED", message: "Invalid or missing API key" },
      401,
    );
  }

  await next();
};
