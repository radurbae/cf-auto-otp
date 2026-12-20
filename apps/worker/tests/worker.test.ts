import { describe, expect, it, vi } from "vitest";
import type { Env, MessageRecord, PublicWebhookRecord, WebhookRecord } from "../src/env.js";
import { handleScheduled } from "../src/handlers/cron.js";
import { handleEmail, MAX_RAW_EMAIL_BYTES } from "../src/handlers/email.js";
import { createApp } from "../src/index.js";
import { constantTimeEqual } from "../src/middleware/auth.js";
import {
  computeWebhookSignature,
  dispatchWebhooks,
  MAX_WEBHOOKS_PER_MESSAGE,
} from "../src/services/dispatcher.js";
import {
  createWebhook,
  insertMessage,
  insertWebhookDelivery,
} from "../src/services/storage.js";
import { MockD1Database } from "./mock-d1.js";

const TEST_API_KEY = "test_secret_api_key_12345";

function createTestEnv(overrides: Partial<Env> = {}): {
  env: Env;
  db: MockD1Database;
} {
  const db = new MockD1Database();
  const env: Env = {
    DB: db,
    API_KEY: TEST_API_KEY,
    ALLOWED_DOMAINS: "otp.example.com,alt.example.com",
    ...overrides,
  };
  return { env, db };
}

function createExecutionContext(): {
  ctx: ExecutionContext;
  pending: Promise<unknown>[];
} {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil: (promise: Promise<unknown>) => {
      pending.push(promise);
    },
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
  return { ctx, pending };
}

function createEmailMessage(
  to: string,
  from: string,
  rawEmail: string,
): ForwardableEmailMessage {
  const bytes = new TextEncoder().encode(rawEmail);
  const raw = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });

  return {
    from,
    to,
    raw,
    rawSize: bytes.byteLength,
    headers: new Headers(),
    setReject: () => {},
    forward: async () => ({ messageId: "msg_fwd" }),
    reply: async () => ({ messageId: "msg_reply" }),
  };
}

function buildMimeEmail(opts: {
  from: string;
  to: string;
  subject: string;
  text: string;
}): string {
  return [
    `From: ${opts.from}`,
    `To: ${opts.to}`,
    `Subject: ${opts.subject}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    opts.text,
  ].join("\r\n");
}

async function readJson<T>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

describe("Health endpoint", () => {
  it("GET /v1/health succeeds without auth and returns 503 when DB fails", async () => {
    const app = createApp();
    const { env, db } = createTestEnv();

    const okRes = await app.request("/v1/health", undefined, env);
    expect(okRes.status).toBe(200);
    const okBody = await readJson<{ status: string; timestamp: number }>(okRes);
    expect(okBody.status).toBe("ok");
    expect(typeof okBody.timestamp).toBe("number");

    db.healthy = false;
    const failRes = await app.request("/v1/health", undefined, env);
    expect(failRes.status).toBe(503);
    const failBody = await readJson<{ error: string }>(failRes);
    expect(failBody.error).toBe("DB_UNAVAILABLE");
  });
});

describe("Auth middleware & constantTimeEqual", () => {
  it("constantTimeEqual compares strings accurately", async () => {
    expect(await constantTimeEqual("abc123", "abc123")).toBe(true);
    expect(await constantTimeEqual("abc123", "abc124")).toBe(false);
    expect(await constantTimeEqual("short", "much_longer_string")).toBe(false);
    expect(await constantTimeEqual("", "")).toBe(false);
    expect(await constantTimeEqual("", "abc")).toBe(false);
  });

  it("enforces Bearer and X-API-Key auth on protected routes", async () => {
    const app = createApp();
    const { env } = createTestEnv();

    const missing = await app.request("/v1/messages", undefined, env);
    expect(missing.status).toBe(401);

    const wrong = await app.request(
      "/v1/messages",
      { headers: { Authorization: "Bearer wrong_key" } },
      env,
    );
    expect(wrong.status).toBe(401);

    const bearer = await app.request(
      "/v1/messages",
      { headers: { Authorization: `bearer ${TEST_API_KEY}` } },
      env,
    );
    expect(bearer.status).toBe(200);

    const xApiKey = await app.request(
      "/v1/messages",
      { headers: { "X-API-Key": TEST_API_KEY } },
      env,
    );
    expect(xApiKey.status).toBe(200);

    const { env: misconfigured } = createTestEnv({ API_KEY: "" });
    const serverErr = await app.request(
      "/v1/messages",
      { headers: { "X-API-Key": TEST_API_KEY } },
      misconfigured,
    );
    expect(serverErr.status).toBe(500);
  });
});

describe("POST /v1/aliases/generate", () => {
  it("generates aliases with empty body, custom options, and rejects disallowed domains", async () => {
    const app = createApp();
    const { env } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };

    const defaultRes = await app.request(
      "/v1/aliases/generate",
      { method: "POST", headers },
      env,
    );
    expect(defaultRes.status).toBe(200);
    const defaultBody = await readJson<{
      email: string;
      domain: string;
      issued_at: number;
    }>(defaultRes);
    expect(defaultBody.domain).toBe("otp.example.com");
    expect(defaultBody.email).toMatch(/^[a-z0-9]{8}@otp\.example\.com$/);

    const customRes = await app.request(
      "/v1/aliases/generate",
      {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({
          prefix: "CI_User",
          length: 12,
          domain: "alt.example.com",
        }),
      },
      env,
    );
    expect(customRes.status).toBe(200);
    const customBody = await readJson<{ email: string; domain: string }>(
      customRes,
    );
    expect(customBody.domain).toBe("alt.example.com");
    expect(customBody.email).toMatch(/^ci_user_[a-z0-9]{12}@alt\.example\.com$/);

    const disallowedRes = await app.request(
      "/v1/aliases/generate",
      {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({ domain: "evil.example.com" }),
      },
      env,
    );
    expect(disallowedRes.status).toBe(400);
    const disallowedBody = await readJson<{ error: string }>(disallowedRes);
    expect(disallowedBody.error).toBe("DOMAIN_NOT_ALLOWED");
  });
});

describe("Email ingestion (handleEmail)", () => {
  it("parses MIME email, extracts OTP & links, enforces filters and REDACT_BODY", async () => {
    const { env, db } = createTestEnv({
      ALLOWED_DOMAINS: "otp.example.com",
      ALLOWED_RECIPIENT_REGEX: "^test_",
      REDACT_BODY: "true",
    });
    const { ctx, pending } = createExecutionContext();

    // Disallowed domain -> ignored
    await handleEmail(
      createEmailMessage(
        "test_1@other.example.com",
        "noreply@github.com",
        buildMimeEmail({
          from: "noreply@github.com",
          to: "test_1@other.example.com",
          subject: "Your code is 123456",
          text: "Code: 123456",
        }),
      ),
      env,
      ctx,
    );
    expect(db.messages).toHaveLength(0);

    // Disallowed recipient regex -> ignored
    await handleEmail(
      createEmailMessage(
        "admin@otp.example.com",
        "noreply@github.com",
        buildMimeEmail({
          from: "noreply@github.com",
          to: "admin@otp.example.com",
          subject: "Your code is 123456",
          text: "Code: 123456",
        }),
      ),
      env,
      ctx,
    );
    expect(db.messages).toHaveLength(0);

    // Valid email -> ingested with redacted body
    await handleEmail(
      createEmailMessage(
        "test_user@otp.example.com",
        "bounce@github.com",
        buildMimeEmail({
          from: "GitHub <noreply@github.com>",
          to: "test_user@otp.example.com",
          subject: "Your verification code",
          text: "Your OTP code is 482910. Verify at https://github.com/login/verify?token=abc",
        }),
      ),
      env,
      ctx,
    );
    await Promise.all(pending);

    expect(db.messages).toHaveLength(1);
    const stored = db.messages[0]!;
    expect(stored.recipient).toBe("test_user@otp.example.com");
    expect(stored.sender).toBe("noreply@github.com");
    expect(stored.otp_code).toBe("482910");
    expect(stored.text_preview).toBeNull();
    expect(JSON.parse(stored.verification_links)).toContain(
      "https://github.com/login/verify?token=abc",
    );
  });

  it("streams multi-chunk multipart/mixed MIME with binary attachment and discards >2 MiB emails before reading stream", async () => {
    const { env, db } = createTestEnv({
      ALLOWED_DOMAINS: "otp.example.com",
    });
    const { ctx, pending } = createExecutionContext();

    const boundary = "----=_Part_Stream_Boundary_98765";
    const binaryBytes = Uint8Array.from({ length: 256 }, (_, i) => (i * 37) & 0xff);
    const binaryBase64 = btoa(
      Array.from(binaryBytes, (b) => String.fromCharCode(b)).join(""),
    );

    const rawMime = [
      "From: Security <noreply@service.example.com>",
      "To: stream_user@otp.example.com",
      "Subject: Verify your sign-in",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      "",
      `--${boundary}`,
      "Content-Type: text/html; charset=utf-8",
      "Content-Transfer-Encoding: 7bit",
      "",
      "<html><body><div>Verification code: <span>819</span><span>204</span></div></body></html>",
      `--${boundary}`,
      'Content-Type: application/octet-stream; name="archive.bin"',
      'Content-Disposition: attachment; filename="archive.bin"',
      "Content-Transfer-Encoding: base64",
      "",
      binaryBase64,
      `--${boundary}--`,
      "",
    ].join("\r\n");

    const encoded = new TextEncoder().encode(rawMime);
    const chunkSize = 64;
    let offset = 0;
    let chunksPulled = 0;

    const multiChunkStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (offset >= encoded.byteLength) {
          controller.close();
          return;
        }
        const end = Math.min(offset + chunkSize, encoded.byteLength);
        controller.enqueue(encoded.subarray(offset, end));
        offset = end;
        chunksPulled++;
      },
    });

    await handleEmail(
      {
        from: "bounce@service.example.com",
        to: "stream_user@otp.example.com",
        raw: multiChunkStream,
        rawSize: encoded.byteLength,
        headers: new Headers(),
        setReject: () => {},
        forward: async () => ({ messageId: "msg_fwd" }),
        reply: async () => ({ messageId: "msg_reply" }),
      },
      env,
      ctx,
    );
    await Promise.all(pending);

    expect(chunksPulled).toBeGreaterThan(4);
    expect(db.messages).toHaveLength(1);
    const stored = db.messages[0]!;
    expect(stored.otp_code).toBe("819204");
    expect(stored.sender).toBe("noreply@service.example.com");
    expect(stored.text_preview).toContain("819 204");
    expect(stored.text_preview).not.toContain(binaryBase64.slice(0, 24));
    expect("attachments" in stored).toBe(false);

    // > 2 MiB rawSize guard must return cleanly without reading or locking the stream
    const { env: env2, db: db2 } = createTestEnv({
      ALLOWED_DOMAINS: "otp.example.com",
    });
    const { ctx: ctx2 } = createExecutionContext();

    let streamTouched = false;
    const poisonStream = new ReadableStream<Uint8Array>(
      {
        pull() {
          streamTouched = true;
          throw new Error("Oversized email stream must not be read");
        },
      },
      { highWaterMark: 0 },
    );
    const getReaderSpy = vi.spyOn(poisonStream, "getReader");

    await handleEmail(
      {
        from: "noreply@service.example.com",
        to: "oversize@otp.example.com",
        raw: poisonStream,
        rawSize: MAX_RAW_EMAIL_BYTES + 1,
        headers: new Headers(),
        setReject: () => {},
        forward: async () => ({ messageId: "msg_fwd" }),
        reply: async () => ({ messageId: "msg_reply" }),
      },
      env2,
      ctx2,
    );

    expect(streamTouched).toBe(false);
    expect(getReaderSpy).not.toHaveBeenCalled();
    expect(poisonStream.locked).toBe(false);
    expect(db2.messages).toHaveLength(0);
  });
});

describe("OTP retrieval (/v1/otp/latest and /v1/otp/wait)", () => {
  it("supports /v1/otp/latest filtering and atomic consume=true", async () => {
    const app = createApp();
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };

    const emptyRes = await app.request(
      "/v1/otp/latest?to=user@otp.example.com",
      { headers },
      env,
    );
    expect(emptyRes.status).toBe(404);

    const now = Math.floor(Date.now() / 1000);
    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "user@otp.example.com",
      sender: "noreply@acme.com",
      subject: "Old code",
      otp_code: "111111",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: "111111",
      matched_rule: "keyword",
      created_at: now - 100,
      expires_at: now + 600,
    });
    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "user@otp.example.com",
      sender: "security@github.com",
      subject: "New code",
      otp_code: "654321",
      otp_confidence: 0.95,
      verification_links: [],
      text_preview: "654321",
      matched_rule: "keyword",
      created_at: now,
      expires_at: now + 600,
    });

    const filteredRes = await app.request(
      `/v1/otp/latest?to=user@otp.example.com&from=acme&since=${now - 200}`,
      { headers },
      env,
    );
    expect(filteredRes.status).toBe(200);
    const filteredBody = await readJson<{ data: MessageRecord }>(filteredRes);
    expect(filteredBody.data.otp_code).toBe("111111");

    const consumeRes = await app.request(
      "/v1/otp/latest?to=user@otp.example.com&from=github&consume=true",
      { headers },
      env,
    );
    expect(consumeRes.status).toBe(200);
    const consumeBody = await readJson<{ data: MessageRecord }>(consumeRes);
    expect(consumeBody.data.otp_code).toBe("654321");
    expect(consumeBody.data.consumed_at).not.toBeNull();

    const secondConsume = await app.request(
      "/v1/otp/latest?to=user@otp.example.com&from=github&consume=true",
      { headers },
      env,
    );
    expect(secondConsume.status).toBe(404);
  });

  it("handles /v1/otp/wait immediate hit, mid-poll arrival, timeout 204, and max 12 iterations", async () => {
    const app = createApp({ pollIntervalMs: 5 });
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };
    const now = Math.floor(Date.now() / 1000);

    // 1. Immediate hit
    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "fast@otp.example.com",
      sender: "noreply@app.com",
      subject: "Code",
      otp_code: "998877",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: "keyword",
      created_at: now,
      expires_at: now + 600,
    });
    const immediateRes = await app.request(
      "/v1/otp/wait?to=fast@otp.example.com&timeout=1",
      { headers },
      env,
    );
    expect(immediateRes.status).toBe(200);
    const immediateBody = await readJson<{ data: MessageRecord }>(immediateRes);
    expect(immediateBody.data.otp_code).toBe("998877");

    // 2. Arrives mid-poll
    setTimeout(() => {
      void insertMessage(db, {
        domain: "otp.example.com",
        recipient: "mid@otp.example.com",
        sender: "noreply@app.com",
        subject: "Code",
        otp_code: "445566",
        otp_confidence: 0.9,
        verification_links: [],
        text_preview: null,
        matched_rule: "keyword",
        created_at: Math.floor(Date.now() / 1000),
        expires_at: Math.floor(Date.now() / 1000) + 600,
      });
    }, 12);

    const midRes = await app.request(
      "/v1/otp/wait?to=mid@otp.example.com&timeout=2",
      { headers },
      env,
    );
    expect(midRes.status).toBe(200);
    const midBody = await readJson<{ data: MessageRecord }>(midRes);
    expect(midBody.data.otp_code).toBe("445566");

    // 3. Timeout returns 204 and caps at <= 12 D1 poll iterations
    const tinyApp = createApp({ pollIntervalMs: 1 });
    const prepareSpy = vi.spyOn(db, "prepare");
    const timeoutRes = await tinyApp.request(
      "/v1/otp/wait?to=nobody@otp.example.com&timeout=1",
      { headers },
      env,
    );
    expect(timeoutRes.status).toBe(204);
    const pollQueryCount = prepareSpy.mock.calls.filter(
      ([sql]) =>
        sql.startsWith("SELECT * FROM messages") ||
        sql.startsWith("UPDATE messages SET consumed_at = ?"),
    ).length;
    expect(pollQueryCount).toBe(12);
    prepareSpy.mockRestore();
  });

  it("atomically consumes distinct OTPs under concurrent consume=true requests without duplicates or false 404s", async () => {
    const app = createApp();
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };
    const now = Math.floor(Date.now() / 1000);

    for (const [idx, code] of ["100001", "100002", "100003"].entries()) {
      await insertMessage(db, {
        domain: "otp.example.com",
        recipient: "race@otp.example.com",
        sender: "noreply@service.com",
        subject: `OTP ${code}`,
        otp_code: code,
        otp_confidence: 0.95,
        verification_links: [],
        text_preview: code,
        matched_rule: "keyword",
        created_at: now + idx,
        expires_at: now + 600,
      });
    }

    const responses = await Promise.all(
      Array.from({ length: 5 }, () =>
        app.request(
          "/v1/otp/latest?to=race@otp.example.com&consume=true",
          { headers },
          env,
        ),
      ),
    );

    const okResponses = responses.filter((r) => r.status === 200);
    const notFoundResponses = responses.filter((r) => r.status === 404);
    expect(okResponses).toHaveLength(3);
    expect(notFoundResponses).toHaveLength(2);

    const consumedCodes: string[] = [];
    for (const res of okResponses) {
      const body = await readJson<{ data: MessageRecord }>(res);
      expect(body.data.consumed_at).not.toBeNull();
      consumedCodes.push(body.data.otp_code ?? "");
    }
    expect(new Set(consumedCodes)).toEqual(
      new Set(["100001", "100002", "100003"]),
    );

    for (const res of notFoundResponses) {
      const body = await readJson<{ error: string }>(res);
      expect(body.error).toBe("OTP_NOT_FOUND");
    }
  });

  it("stops polling immediately when /v1/otp/wait is aborted and leaves later OTP unconsumed", async () => {
    const app = createApp({ pollIntervalMs: 40 });
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };
    const controller = new AbortController();

    const waitPromise = app.request(
      "/v1/otp/wait?to=abort@otp.example.com&timeout=5&consume=true",
      { headers, signal: controller.signal },
      env,
    );

    await new Promise<void>((resolve) => setTimeout(resolve, 10));
    controller.abort();

    await new Promise<void>((resolve) => setTimeout(resolve, 5));
    const now = Math.floor(Date.now() / 1000);
    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "abort@otp.example.com",
      sender: "noreply@app.com",
      subject: "OTP after abort",
      otp_code: "735791",
      otp_confidence: 0.95,
      verification_links: [],
      text_preview: "735791",
      matched_rule: "keyword",
      created_at: now,
      expires_at: now + 600,
    });

    const abortedRes = await waitPromise;
    expect(abortedRes.status).toBe(204);

    // Wait past one full poll interval to confirm no background poll consumes the row
    await new Promise<void>((resolve) => setTimeout(resolve, 45));
    expect(db.messages).toHaveLength(1);
    expect(db.messages[0]?.consumed_at).toBeNull();

    const followUpRes = await app.request(
      "/v1/otp/latest?to=abort@otp.example.com&consume=true",
      { headers },
      env,
    );
    expect(followUpRes.status).toBe(200);
    const followUpBody = await readJson<{ data: MessageRecord }>(followUpRes);
    expect(followUpBody.data.otp_code).toBe("735791");
    expect(followUpBody.data.consumed_at).not.toBeNull();
  });

  it("rejects millisecond since timestamps with 400 VALIDATION_ERROR", async () => {
    const app = createApp();
    const { env } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };

    const res = await app.request(
      "/v1/otp/latest?to=user@otp.example.com&since=1700000000000",
      { headers },
      env,
    );
    expect(res.status).toBe(400);
    const body = await readJson<{ error: string; message: string }>(res);
    expect(body.error).toBe("VALIDATION_ERROR");
  });
});

describe("Messages listing (/v1/messages)", () => {
  it("lists messages with to and limit filters", async () => {
    const app = createApp();
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };
    const now = Math.floor(Date.now() / 1000);

    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "a@otp.example.com",
      sender: "s@test.com",
      subject: "1",
      otp_code: "111111",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now - 10,
      expires_at: now + 600,
    });
    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "b@otp.example.com",
      sender: "s@test.com",
      subject: "2",
      otp_code: "222222",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now,
      expires_at: now + 600,
    });

    const filtered = await app.request(
      "/v1/messages?to=a@otp.example.com&limit=10",
      { headers },
      env,
    );
    expect(filtered.status).toBe(200);
    const filteredBody = await readJson<{ data: MessageRecord[] }>(filtered);
    expect(filteredBody.data).toHaveLength(1);
    expect(filteredBody.data[0]?.recipient).toBe("a@otp.example.com");

    const limited = await app.request("/v1/messages?limit=1", { headers }, env);
    expect(limited.status).toBe(200);
    const limitedBody = await readJson<{ data: MessageRecord[] }>(limited);
    expect(limitedBody.data).toHaveLength(1);
    expect(limitedBody.data[0]?.recipient).toBe("b@otp.example.com");
  });

  it("excludes expired messages from GET /v1/messages with and without recipient filter", async () => {
    const app = createApp();
    const { env, db } = createTestEnv();
    const headers = { Authorization: `Bearer ${TEST_API_KEY}` };
    const now = Math.floor(Date.now() / 1000);

    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "filter@otp.example.com",
      sender: "s@test.com",
      subject: "Expired",
      otp_code: "000111",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now - 600,
      expires_at: now - 5,
    });
    const activeMsg = await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "filter@otp.example.com",
      sender: "s@test.com",
      subject: "Active",
      otp_code: "999888",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now,
      expires_at: now + 600,
    });

    const allRes = await app.request("/v1/messages", { headers }, env);
    expect(allRes.status).toBe(200);
    const allBody = await readJson<{ data: MessageRecord[] }>(allRes);
    expect(allBody.data).toHaveLength(1);
    expect(allBody.data[0]?.id).toBe(activeMsg.id);

    const recipientRes = await app.request(
      "/v1/messages?to=filter@otp.example.com",
      { headers },
      env,
    );
    expect(recipientRes.status).toBe(200);
    const recipientBody = await readJson<{ data: MessageRecord[] }>(
      recipientRes,
    );
    expect(recipientBody.data).toHaveLength(1);
    expect(recipientBody.data[0]?.id).toBe(activeMsg.id);
  });
});

describe("Webhooks CRUD (/v1/webhooks)", () => {
  it("validates HTTPS, auto-generates 64-char secret, omits secret in list, and deletes", async () => {
    const app = createApp();
    const { env } = createTestEnv();
    const headers = {
      Authorization: `Bearer ${TEST_API_KEY}`,
      "Content-Type": "application/json",
    };

    const httpRejected = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: JSON.stringify({ target_url: "http://hooks.example.com/otp" }),
      },
      env,
    );
    expect(httpRejected.status).toBe(400);
    const rejectedBody = await readJson<{ error: string }>(httpRejected);
    expect(rejectedBody.error).toBe("INVALID_WEBHOOK_URL");

    const { env: httpAllowedEnv } = createTestEnv({
      ALLOW_HTTP_WEBHOOKS: "true",
    });
    const httpAccepted = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: JSON.stringify({ target_url: "http://hooks.example.com/otp" }),
      },
      httpAllowedEnv,
    );
    expect(httpAccepted.status).toBe(201);

    const httpLocalhostRejected = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: JSON.stringify({ target_url: "http://localhost:8787/hook" }),
      },
      httpAllowedEnv,
    );
    expect(httpLocalhostRejected.status).toBe(400);
    const localhostRejectedBody = await readJson<{ error: string }>(
      httpLocalhostRejected,
    );
    expect(localhostRejectedBody.error).toBe("INVALID_WEBHOOK_URL");

    const createdRes = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          target_url: "https://hooks.example.com/otp",
          domain_pattern: "otp.example.com",
          recipient_prefix: "ci_",
        }),
      },
      env,
    );
    expect(createdRes.status).toBe(201);
    const createdBody = await readJson<{ data: WebhookRecord }>(createdRes);
    expect(createdBody.data.secret).toMatch(/^[0-9a-f]{64}$/);

    const listRes = await app.request(
      "/v1/webhooks",
      { headers: { Authorization: `Bearer ${TEST_API_KEY}` } },
      env,
    );
    expect(listRes.status).toBe(200);
    const listBody = await readJson<{ data: PublicWebhookRecord[] }>(listRes);
    expect(listBody.data).toHaveLength(1);
    expect("secret" in listBody.data[0]!).toBe(false);

    const delRes = await app.request(
      `/v1/webhooks/${createdBody.data.id}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      },
      env,
    );
    expect(delRes.status).toBe(200);

    const delMissing = await app.request(
      `/v1/webhooks/${createdBody.data.id}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      },
      env,
    );
    expect(delMissing.status).toBe(404);
  });

  it("blocks SSRF target URLs, honors WEBHOOK_DEFAULT_SECRET, and returns 400 on malformed JSON", async () => {
    const app = createApp();
    const { env } = createTestEnv({
      WEBHOOK_DEFAULT_SECRET: "env_default_webhook_secret_123456",
    });
    const headers = {
      Authorization: `Bearer ${TEST_API_KEY}`,
      "Content-Type": "application/json",
    };

    const disallowedUrls = [
      "https://localhost/cb",
      "https://sub.localhost/cb",
      "https://api.internal/cb",
      "https://127.0.0.1/cb",
      "https://10.0.0.1/cb",
      "https://172.16.0.1/cb",
      "https://192.168.1.1/cb",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/cb",
      "https://[::ffff:127.0.0.1]/cb",
      "https://[fd00::1]/cb",
      "https://[fe80::1]/cb",
      "https://user:pass@hooks.example.com/cb",
    ];

    for (const targetUrl of disallowedUrls) {
      const res = await app.request(
        "/v1/webhooks",
        {
          method: "POST",
          headers,
          body: JSON.stringify({ target_url: targetUrl }),
        },
        env,
      );
      expect(res.status, `expected 400 for ${targetUrl}`).toBe(400);
      const body = await readJson<{ error: string }>(res);
      expect(body.error, `expected INVALID_WEBHOOK_URL for ${targetUrl}`).toBe(
        "INVALID_WEBHOOK_URL",
      );
    }

    // WEBHOOK_DEFAULT_SECRET (>= 16 chars) used when body.secret is omitted
    const defaultSecretRes = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          target_url: "https://hooks.example.com/default-secret",
        }),
      },
      env,
    );
    expect(defaultSecretRes.status).toBe(201);
    const defaultSecretBody = await readJson<{ data: WebhookRecord }>(
      defaultSecretRes,
    );
    expect(defaultSecretBody.data.secret).toBe(
      "env_default_webhook_secret_123456",
    );

    // Malformed JSON body returns 400 VALIDATION_ERROR
    const malformedRes = await app.request(
      "/v1/webhooks",
      {
        method: "POST",
        headers,
        body: "{bad",
      },
      env,
    );
    expect(malformedRes.status).toBe(400);
    const malformedBody = await readJson<{ error: string }>(malformedRes);
    expect(malformedBody.error).toBe("VALIDATION_ERROR");
  });
});

describe("Webhook dispatcher", () => {
  it("signs payloads, matches filters, retries 1x on 500, and skips retry on 200/400", async () => {
    const { env, db } = createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    const hook500 = await createWebhook(db, {
      domain_pattern: "otp.example.com",
      recipient_prefix: "ci_",
      target_url: "https://hook500.example.com/cb",
      secret: "super_secret_webhook_key_1",
      active: true,
    });
    const hook400 = await createWebhook(db, {
      domain_pattern: "*",
      recipient_prefix: "*",
      target_url: "https://hook400.example.com/cb",
      secret: "super_secret_webhook_key_2",
      active: true,
    });
    await createWebhook(db, {
      domain_pattern: "other.example.com",
      recipient_prefix: "*",
      target_url: "https://nomatch.example.com/cb",
      secret: "super_secret_webhook_key_3",
      active: true,
    });

    const msg = await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "ci_runner@otp.example.com",
      sender: "noreply@github.com",
      subject: "OTP 778899",
      otp_code: "778899",
      otp_confidence: 0.95,
      verification_links: ["https://github.com/verify"],
      text_preview: "OTP 778899",
      matched_rule: "keyword",
      created_at: now,
      expires_at: now + 900,
    });

    const calls: Array<{
      url: string;
      headers: Record<string, string>;
      body: string;
    }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      const hdrs = new Headers(init?.headers);
      calls.push({
        url,
        headers: {
          "x-otp-event-id": hdrs.get("X-OTP-Event-Id") ?? "",
          "x-otp-timestamp": hdrs.get("X-OTP-Timestamp") ?? "",
          "x-otp-signature": hdrs.get("X-OTP-Signature") ?? "",
        },
        body: String(init?.body ?? ""),
      });

      if (url === hook500.target_url) {
        const attemptCount = calls.filter((c) => c.url === url).length;
        return new Response(null, { status: attemptCount === 1 ? 500 : 200 });
      }
      return new Response(null, { status: 400 });
    };

    await dispatchWebhooks(env, msg, {
      retryDelayMs: 1,
      fetchFn: mockFetch,
    });

    const hook500Calls = calls.filter((c) => c.url === hook500.target_url);
    expect(hook500Calls).toHaveLength(2);
    expect(hook500Calls[0]!.headers["x-otp-event-id"]).toMatch(/^evt_/);

    const expectedSig = await computeWebhookSignature(
      hook500.secret,
      Number(hook500Calls[0]!.headers["x-otp-timestamp"]),
      hook500Calls[0]!.body,
    );
    expect(hook500Calls[0]!.headers["x-otp-signature"]).toBe(expectedSig);

    const hook400Calls = calls.filter((c) => c.url === hook400.target_url);
    expect(hook400Calls).toHaveLength(1);

    const hook500Deliveries = db.deliveries.filter(
      (d) => d.webhook_id === hook500.id,
    );
    expect(hook500Deliveries.map((d) => [d.attempt, d.status_code])).toEqual([
      [1, 500],
      [2, 200],
    ]);

    const hook400Deliveries = db.deliveries.filter(
      (d) => d.webhook_id === hook400.id,
    );
    expect(hook400Deliveries.map((d) => [d.attempt, d.status_code])).toEqual([
      [1, 400],
    ]);
  });

  it("enforces redirect: 'error', skips retry on 307 redirect, and caps fan-out at MAX_WEBHOOKS_PER_MESSAGE", async () => {
    const { env, db } = createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    const registeredHooks: WebhookRecord[] = [];
    for (let i = 0; i < 13; i++) {
      const hook = await createWebhook(db, {
        domain_pattern: "otp.example.com",
        recipient_prefix: "fanout_",
        target_url: `https://hook-${i}.example.com/cb`,
        secret: `webhook_secret_number_${i}_abcdef`,
        active: true,
        created_at: now + i,
      });
      registeredHooks.push(hook);
    }

    const msg = await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "fanout_user@otp.example.com",
      sender: "noreply@github.com",
      subject: "OTP 314159",
      otp_code: "314159",
      otp_confidence: 0.95,
      verification_links: [],
      text_preview: "OTP 314159",
      matched_rule: "keyword",
      created_at: now,
      expires_at: now + 900,
    });

    const attemptsByUrl = new Map<string, number>();
    const redirectModes: Array<RequestInit["redirect"]> = [];
    let totalFetchCalls = 0;

    const redirectHookUrl = registeredHooks[0]!.target_url;

    const mockFetch: typeof fetch = async (input, init) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      totalFetchCalls++;
      redirectModes.push(init?.redirect);
      const attempt = (attemptsByUrl.get(url) ?? 0) + 1;
      attemptsByUrl.set(url, attempt);

      if (url === redirectHookUrl) {
        return new Response(null, {
          status: 307,
          headers: { Location: "http://127.0.0.1/internal" },
        });
      }

      return new Response(null, { status: attempt === 1 ? 500 : 200 });
    };

    await dispatchWebhooks(env, msg, {
      retryDelayMs: 1,
      fetchFn: mockFetch,
    });

    expect(attemptsByUrl.size).toBe(MAX_WEBHOOKS_PER_MESSAGE);
    expect(totalFetchCalls).toBeLessThanOrEqual(MAX_WEBHOOKS_PER_MESSAGE * 2);
    expect(totalFetchCalls).toBe(19); // 1 (307, not retried) + 9 * 2 (500 -> 200)
    expect(redirectModes.every((mode) => mode === "error")).toBe(true);

    // 307 redirect must NOT be retried
    expect(attemptsByUrl.get(redirectHookUrl)).toBe(1);
    const redirectDeliveries = db.deliveries.filter(
      (d) => d.webhook_id === registeredHooks[0]!.id,
    );
    expect(redirectDeliveries).toHaveLength(1);
    expect(redirectDeliveries[0]?.status_code).toBe(307);
    expect(redirectDeliveries[0]?.error).toContain("Redirect not allowed");

    // Earliest 10 webhooks (created_at ASC, id ASC) called; hooks 10..12 skipped
    for (let i = 0; i < MAX_WEBHOOKS_PER_MESSAGE; i++) {
      expect(attemptsByUrl.has(registeredHooks[i]!.target_url)).toBe(true);
    }
    for (let i = MAX_WEBHOOKS_PER_MESSAGE; i < 13; i++) {
      expect(attemptsByUrl.has(registeredHooks[i]!.target_url)).toBe(false);
    }
  });
});

describe("Scheduled cleanup (handleScheduled)", () => {
  it("deletes expired messages and >7-day deliveries while keeping active ones", async () => {
    const { env, db } = createTestEnv();
    const { ctx } = createExecutionContext();
    const now = Math.floor(Date.now() / 1000);

    await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "expired@otp.example.com",
      sender: "s@test.com",
      subject: "Expired",
      otp_code: "111111",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now - 1000,
      expires_at: now - 10,
    });
    const activeMsg = await insertMessage(db, {
      domain: "otp.example.com",
      recipient: "active@otp.example.com",
      sender: "s@test.com",
      subject: "Active",
      otp_code: "222222",
      otp_confidence: 0.9,
      verification_links: [],
      text_preview: null,
      matched_rule: null,
      created_at: now,
      expires_at: now + 600,
    });

    await insertWebhookDelivery(db, {
      webhook_id: "whk_1",
      message_id: activeMsg.id,
      status_code: 200,
      attempt: 1,
      error: null,
      created_at: now - 8 * 86400,
    });
    await insertWebhookDelivery(db, {
      webhook_id: "whk_1",
      message_id: activeMsg.id,
      status_code: 200,
      attempt: 1,
      error: null,
      created_at: now - 86400,
    });

    const controller: ScheduledController = {
      scheduledTime: now * 1000,
      cron: "*/5 * * * *",
      noRetry: () => {},
    };

    await handleScheduled(controller, env, ctx);

    expect(db.messages).toHaveLength(1);
    expect(db.messages[0]?.id).toBe(activeMsg.id);
    expect(db.deliveries).toHaveLength(1);
    expect(db.deliveries[0]?.created_at).toBe(now - 86400);
  });
});
