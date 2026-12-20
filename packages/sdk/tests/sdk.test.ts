import { describe, it, expect, vi } from "vitest";
import {
  AutoOtpApiError,
  AutoOtpClient,
  verifyWebhookSignature,
  type OtpMessageRecord,
} from "../src/index.js";

const BASE_URL = "https://otp.example.com/";
const API_KEY = "test-api-key";

function makeMessage(
  overrides: Partial<OtpMessageRecord> = {},
): OtpMessageRecord {
  return {
    id: "msg_01",
    domain: "example.com",
    recipient: "user_abc@example.com",
    sender: "noreply@service.test",
    subject: "Your verification code",
    otp_code: "482910",
    otp_confidence: 0.95,
    verification_links: ["https://service.test/verify?token=abc"],
    text_preview: "Your verification code is 482910",
    matched_rule: "subject_code",
    consumed_at: null,
    created_at: 1700000000,
    expires_at: 1700003600,
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function signPayload(
  secret: string,
  timestamp: number,
  rawBody: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`${timestamp}.${rawBody}`),
  );
  const hex = Array.from(new Uint8Array(sig), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  return `sha256=${hex}`;
}

describe("AutoOtpClient", () => {
  it("validates baseUrl and apiKey", () => {
    expect(() => new AutoOtpClient({ baseUrl: "  ", apiKey: API_KEY })).toThrow();
    expect(() => new AutoOtpClient({ baseUrl: BASE_URL, apiKey: "" })).toThrow();
  });

  it("generateAlias sends POST /v1/aliases/generate with Bearer token and parses response", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () =>
      jsonResponse({
        email: "signup_x1y2z3@example.com",
        domain: "example.com",
        issued_at: 1700000000,
      }),
    );

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    const alias = await client.generateAlias({
      domain: "example.com",
      prefix: "signup",
      length: 6,
    });

    expect(alias).toEqual({
      email: "signup_x1y2z3@example.com",
      domain: "example.com",
      issued_at: 1700000000,
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://otp.example.com/v1/aliases/generate");
    expect(init?.method).toBe("POST");
    expect(new Headers(init?.headers).get("Authorization")).toBe(
      `Bearer ${API_KEY}`,
    );
    expect(JSON.parse(init?.body as string)).toEqual({
      domain: "example.com",
      prefix: "signup",
      length: 6,
    });
  });

  it("getLatestOtp handles 200, 404, and throws AutoOtpApiError on 401/500", async () => {
    const record = makeMessage();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ data: record }, 200))
      .mockResolvedValueOnce(
        jsonResponse({ error: "OTP_NOT_FOUND", message: "Not found" }, 404),
      )
      .mockResolvedValueOnce(
        jsonResponse({ error: "UNAUTHORIZED", message: "Invalid key" }, 401),
      )
      .mockResolvedValueOnce(
        jsonResponse({ error: "INTERNAL_ERROR", message: "Boom" }, 500),
      );

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    await expect(
      client.getLatestOtp({ to: record.recipient }),
    ).resolves.toEqual(record);
    await expect(
      client.getLatestOtp({ to: record.recipient }),
    ).resolves.toBeNull();

    await expect(
      client.getLatestOtp({ to: record.recipient }),
    ).rejects.toMatchObject({
      name: "AutoOtpApiError",
      status: 401,
      code: "UNAUTHORIZED",
      message: "Invalid key",
    });

    try {
      await client.getLatestOtp({ to: record.recipient });
      expect.unreachable("Expected AutoOtpApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(AutoOtpApiError);
      expect((err as AutoOtpApiError).status).toBe(500);
      expect((err as AutoOtpApiError).code).toBe("INTERNAL_ERROR");
    }
  });

  it("waitForOtp performs a single call when timeoutMs <= 25000", async () => {
    const record = makeMessage({ consumed_at: 1700000010 });
    const fetchMock = vi.fn<typeof fetch>(async () =>
      jsonResponse({ data: record }, 200),
    );

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    const result = await client.waitForOtp({
      to: record.recipient,
      from: "service.test",
      since: 1700000000,
      timeoutMs: 15_000,
      consume: false,
    });

    expect(result).toEqual(record);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const reqUrl = new URL(fetchMock.mock.calls[0]![0] as string);
    expect(reqUrl.pathname).toBe("/v1/otp/wait");
    expect(reqUrl.searchParams.get("to")).toBe(record.recipient);
    expect(reqUrl.searchParams.get("from")).toBe("service.test");
    expect(reqUrl.searchParams.get("since")).toBe("1700000000");
    expect(reqUrl.searchParams.get("timeout")).toBe("15");
    expect(reqUrl.searchParams.get("consume")).toBe("false");
  });

  it("waitForOtp chunks requests up to 25s for timeoutMs: 60_000 and returns OTP on 200", async () => {
    const record = makeMessage();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(jsonResponse({ data: record }, 200));

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    const result = await client.waitForOtp({
      to: record.recipient,
      timeoutMs: 60_000,
    });

    expect(result).toEqual(record);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    const timeouts = fetchMock.mock.calls.map(([url]) =>
      new URL(url as string).searchParams.get("timeout"),
    );
    expect(timeouts).toEqual(["25", "25", "10"]);
  });

  it("waitForOtp returns null after exhausting 60_000ms across 25s/25s/10s 204 responses", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    const result = await client.waitForOtp({
      to: "user@example.com",
      timeoutMs: 60_000,
    });

    expect(result).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(3);

    const timeouts = fetchMock.mock.calls.map(([url]) =>
      new URL(url as string).searchParams.get("timeout"),
    );
    expect(timeouts).toEqual(["25", "25", "10"]);
  });

  it("supports listMessages and webhook CRUD methods", async () => {
    const msg = makeMessage();
    const webhook = {
      id: "wh_01",
      domain_pattern: "example.com",
      recipient_prefix: "signup_",
      target_url: "https://hook.example.com/otp",
      active: true,
      created_at: 1700000000,
      secret: "super-secret-value-1234",
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ data: [msg] }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: webhook }, 201))
      .mockResolvedValueOnce(jsonResponse({ data: [webhook] }, 200))
      .mockResolvedValueOnce(
        jsonResponse({ data: { id: "wh_01", deleted: true } }, 200),
      );

    const client = new AutoOtpClient({
      baseUrl: BASE_URL,
      apiKey: API_KEY,
      fetch: fetchMock,
    });

    const messages = await client.listMessages({
      to: msg.recipient,
      limit: 10,
    });
    expect(messages).toEqual([msg]);
    const listMsgUrl = new URL(fetchMock.mock.calls[0]![0] as string);
    expect(listMsgUrl.pathname).toBe("/v1/messages");
    expect(listMsgUrl.searchParams.get("to")).toBe(msg.recipient);
    expect(listMsgUrl.searchParams.get("limit")).toBe("10");

    const created = await client.createWebhook({
      target_url: webhook.target_url,
      domain_pattern: webhook.domain_pattern,
      recipient_prefix: webhook.recipient_prefix,
      secret: webhook.secret,
      active: true,
    });
    expect(created).toEqual(webhook);
    expect(fetchMock.mock.calls[1]![1]?.method).toBe("POST");

    const webhooks = await client.listWebhooks();
    expect(webhooks).toEqual([webhook]);
    expect(fetchMock.mock.calls[2]![1]?.method).toBe("GET");

    const deleted = await client.deleteWebhook("wh_01");
    expect(deleted).toEqual({ id: "wh_01", deleted: true });
    expect(fetchMock.mock.calls[3]![0]).toBe(
      "https://otp.example.com/v1/webhooks/wh_01",
    );
    expect(fetchMock.mock.calls[3]![1]?.method).toBe("DELETE");
  });
});

describe("verifyWebhookSignature", () => {
  const secret = "webhook-secret-key-0123456789abcdef";
  const rawBody = JSON.stringify({
    event: "otp.received",
    event_id: "evt_01",
    timestamp: 1700000000,
    data: { otp_code: "123456" },
  });

  it("returns true for a valid HMAC-SHA256 signature within tolerance", async () => {
    const timestamp = 1700000000;
    const signature = await signPayload(secret, timestamp, rawBody);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp: String(timestamp),
        signature,
        secret,
        nowSeconds: timestamp + 60,
      }),
    ).resolves.toBe(true);
  });

  it("returns false for tampered body, wrong secret, malformed header, or expired/future timestamps", async () => {
    const timestamp = 1700000000;
    const signature = await signPayload(secret, timestamp, rawBody);

    await expect(
      verifyWebhookSignature({
        rawBody: `${rawBody} `,
        timestamp,
        signature,
        secret,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature,
        secret: "wrong-secret",
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature: "sha256=not-a-valid-hex",
        secret,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature: signature.slice(7),
        secret,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature,
        secret,
        toleranceSeconds: 300,
        nowSeconds: timestamp + 301,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp: timestamp + 301,
        signature: await signPayload(secret, timestamp + 301, rawBody),
        secret,
        toleranceSeconds: 300,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);
  });

  it("returns false for non-finite or negative toleranceSeconds and non-finite nowSeconds", async () => {
    const timestamp = 1700000000;
    const signature = await signPayload(secret, timestamp, rawBody);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature,
        secret,
        toleranceSeconds: Number.NaN,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature,
        secret,
        toleranceSeconds: -1,
        nowSeconds: timestamp,
      }),
    ).resolves.toBe(false);

    await expect(
      verifyWebhookSignature({
        rawBody,
        timestamp,
        signature,
        secret,
        nowSeconds: Number.NaN,
      }),
    ).resolves.toBe(false);
  });
});
