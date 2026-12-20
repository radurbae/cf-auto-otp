import { Hono } from "hono";
import { z } from "zod";
import type { Env } from "../env.js";
import {
  createWebhook,
  deleteWebhook,
  listWebhooks,
} from "../services/storage.js";
import { formatZodError } from "./validation.js";

const createWebhookSchema = z.object({
  target_url: z.string().trim().url(),
  domain_pattern: z.string().trim().min(1).optional().default("*"),
  recipient_prefix: z.string().trim().min(1).optional().default("*"),
  secret: z.string().min(16).optional(),
  active: z.boolean().optional().default(true),
});

function generateWebhookSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function parseIpv4Octets(
  host: string,
): [number, number, number, number] | null {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return null;
  }
  const parts = host.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    const num = Number.parseInt(part, 10);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return null;
    }
    octets.push(num);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isDisallowedIpv4(
  a: number,
  b: number,
  c: number,
  _d: number,
): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0) return true; // 192.0.0.0/24 & 192.0.2.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false;
}

function parseIpv6Groups(inner: string): number[] | null {
  if (inner === "" || inner.includes("%")) {
    return null;
  }

  const doubleColonParts = inner.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSide = (part: string): number[] | null => {
    if (part === "") {
      return [];
    }
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.includes(".")) {
        if (i !== tokens.length - 1) {
          return null;
        }
        const octets = parseIpv4Octets(token);
        if (!octets) {
          return null;
        }
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
          return null;
        }
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSide(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(doubleColonParts[0]!);
  const right = parseSide(doubleColonParts[1]!);
  if (!left || !right) {
    return null;
  }

  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return null;
  }

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isDisallowedIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  const g3 = groups[3]!;
  const g4 = groups[4]!;
  const g5 = groups[5]!;
  const g6 = groups[6]!;
  const g7 = groups[7]!;

  // Unspecified (::), loopback (::1), and IPv4-compatible (::/96)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true;
  }

  // IPv4-mapped (::ffff:0:0/96)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0xffff
  ) {
    return isDisallowedIpv4(g6 >> 8, g6 & 0xff, g7 >> 8, g7 & 0xff);
  }

  // IPv4-translated (::ffff:0:0:0/96)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0xffff &&
    g5 === 0
  ) {
    return isDisallowedIpv4(g6 >> 8, g6 & 0xff, g7 >> 8, g7 & 0xff);
  }

  // NAT64 (64:ff9b::/96 and 64:ff9b:1::/48)
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isDisallowedIpv4(g6 >> 8, g6 & 0xff, g7 >> 8, g7 & 0xff);
    }
    if (g2 === 1) {
      return true;
    }
  }

  // Discard-only (100::/64)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return true;
  }

  // Documentation (2001:db8::/32)
  if (g0 === 0x2001 && g1 === 0x0db8) {
    return true;
  }

  // 6to4 (2002::/16) embedded IPv4
  if (g0 === 0x2002) {
    return isDisallowedIpv4(g1 >> 8, g1 & 0xff, g2 >> 8, g2 & 0xff);
  }

  // Unique-local (fc00::/7)
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }

  // Link-local (fe80::/10) and deprecated site-local (fec0::/10)
  if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0) {
    return true;
  }

  // Multicast (ff00::/8)
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

export function validateWebhookTargetUrl(
  rawUrl: string,
  allowHttp: boolean,
): { ok: true } | { ok: false; message: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, message: "Invalid target_url" };
  }

  if (
    parsed.protocol !== "https:" &&
    !(allowHttp && parsed.protocol === "http:")
  ) {
    return {
      ok: false,
      message: allowHttp
        ? "target_url must use https:// or http://"
        : "target_url must use https://",
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      message: "target_url must not contain credentials",
    };
  }

  const rawHost = parsed.hostname.toLowerCase();
  if (rawHost === "") {
    return { ok: false, message: "target_url hostname is required" };
  }

  if (rawHost.startsWith("[") || rawHost.endsWith("]")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) {
      return { ok: false, message: "Invalid IPv6 target_url hostname" };
    }
    const groups = parseIpv6Groups(rawHost.slice(1, -1));
    if (!groups || isDisallowedIpv6(groups)) {
      return {
        ok: false,
        message:
          "target_url must not target private or reserved IPv6 addresses",
      };
    }
    return { ok: true };
  }

  const host = rawHost.replace(/\.+$/, "");
  if (host === "") {
    return { ok: false, message: "target_url hostname is required" };
  }

  const ipv4 = parseIpv4Octets(host);
  if (ipv4) {
    if (
      rawHost !== host ||
      isDisallowedIpv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3])
    ) {
      return {
        ok: false,
        message:
          "target_url must not target private or reserved IPv4 addresses",
      };
    }
    return { ok: true };
  }

  const labels = host.split(".");
  if (labels.length < 2 || labels.some((label) => label.length === 0)) {
    return {
      ok: false,
      message: "target_url must use a public fully-qualified hostname",
    };
  }

  const tld = labels[labels.length - 1]!;
  if (/^\d+$/.test(tld)) {
    return {
      ok: false,
      message: "target_url has an invalid hostname",
    };
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa")
  ) {
    return {
      ok: false,
      message: "target_url must not target local or internal hostnames",
    };
  }

  return { ok: true };
}

export function createWebhooksRoutes(): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  app.get("/", async (c) => {
    const data = await listWebhooks(c.env.DB);
    return c.json({ data }, 200);
  });

  app.post("/", async (c) => {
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

    const parsed = createWebhookSchema.safeParse(jsonBody);
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", message: formatZodError(parsed.error) },
        400,
      );
    }

    const body = parsed.data;
    const allowHttp = c.env.ALLOW_HTTP_WEBHOOKS === "true";
    const urlCheck = validateWebhookTargetUrl(body.target_url, allowHttp);
    if (!urlCheck.ok) {
      return c.json(
        {
          error: "INVALID_WEBHOOK_URL",
          message: urlCheck.message,
        },
        400,
      );
    }

    const envDefaultSecret = c.env.WEBHOOK_DEFAULT_SECRET?.trim();
    const secret =
      body.secret ??
      (envDefaultSecret && envDefaultSecret.length >= 16
        ? envDefaultSecret
        : generateWebhookSecret());

    const created = await createWebhook(c.env.DB, {
      target_url: body.target_url,
      domain_pattern: body.domain_pattern,
      recipient_prefix: body.recipient_prefix,
      secret,
      active: body.active,
    });

    return c.json({ data: created }, 201);
  });

  app.delete("/:id", async (c) => {
    const id = c.req.param("id");
    const deleted = await deleteWebhook(c.env.DB, id);

    if (!deleted) {
      return c.json(
        { error: "WEBHOOK_NOT_FOUND", message: "Webhook not found" },
        404,
      );
    }

    return c.json({ data: { id, deleted: true } }, 200);
  });

  return app;
}
