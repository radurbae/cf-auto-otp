<img src="assets/icon.svg" width="64" height="64" alt="cf-auto-otp icon">

# cf-auto-otp

Self-hosted, multi-domain catch-all email receiver and automatic OTP/verification-link extractor built on **Cloudflare Email Routing, Workers, and D1**.

Stop paying for disposable inbox APIs just to read 6-digit verification codes in Playwright tests, CI pipelines, or automation workflows. Deploy one lightweight Cloudflare Worker (~77 KiB gzip, zero Node.js polyfills) and handle unlimited catch-all aliases across multiple domains on Cloudflare's Free Tier.

## Key Features

- **Single Worker, Multi-Domain Catch-All:** Route `*@domain1.com`, `*@domain2.com`, and more into one Worker deployment with no SMTP/IMAP servers to maintain.
- **Zero-Dependency OTP & Link Extractor:** Pure TypeScript engine (`@cf-auto-otp/extractor`) supporting English and Indonesian keywords, HTML comment stripping, inline split-digit reconstruction (`<td>4</td><td>8</td>...`, `482-910`), false-positive filtering (invoices, postal codes, hex colors, years), and clean verification-link detection.
- **Dual Delivery (Pull + Push):**
  - **Pull:** Long-polling `GET /v1/otp/wait` with abort-safe client disconnects and atomic SQLite/D1 consumption (`consume=true`) so concurrent workers never read the same OTP twice.
  - **Push:** Asynchronous webhooks via `ctx.waitUntil()` signed with **HMAC-SHA256** (`${timestamp}.${rawBody}`) and replay-attack protection.
- **Security & Privacy First:** Constant-time Web Crypto API authentication, strict SSRF protection on webhook targets (blocks localhost, RFC1918, cloud metadata IPs, IPv6 local ranges, and HTTP redirects), 2 MiB streaming MIME guard, domain allowlisting before DB writes, and optional `REDACT_BODY=true` mode.
- **Cloudflare Free Tier Friendly:** Pure V8 isolate (no `nodejs_compat`), bounded polling and webhook fan-out well below Worker subrequest limits, plus automatic Cron cleanup of expired records.

## How It Works

1. **Ingest:** Cloudflare Email Routing forwards catch-all emails to the Worker `email()` handler.
2. **Parse & Extract:** `postal-mime` streams the message (discarding attachments in memory) and passes it through `@cf-auto-otp/extractor`.
3. **Store:** Extracted OTP codes, verification links, and metadata are written to **Cloudflare D1** with a short TTL (`expires_at`).
4. **Deliver:** Clients retrieve codes synchronously via `GET /v1/otp/wait` (or `@cf-auto-otp/sdk`) and/or receive signed webhooks in real time.
5. **Expire:** A scheduled Cron Trigger purges expired messages and delivery logs automatically.

## Packages

| Package | Description | Runtime |
| :--- | :--- | :--- |
| [`@cf-auto-otp/extractor`](./packages/extractor) | Pure TypeScript OTP & verification-link extraction engine | Node, Bun, Deno, Cloudflare Workers |
| [`@cf-auto-otp/sdk`](./packages/sdk) | Lightweight client for `waitForOtp()` and HMAC webhook verification | Node, Bun, Cloudflare Workers |
| [`apps/worker`](./apps/worker) | Deployable Cloudflare Worker (`fetch`, `email`, `scheduled`) + D1 migrations | Cloudflare Workers |

---

## 5-Minute Quickstart (Self-Hosted Worker)

### Prerequisites

- A Cloudflare account with at least one domain managed on Cloudflare DNS.
- Node.js 22+ and `pnpm` 10+.
- Wrangler CLI authenticated (`npx wrangler login`).

### 1. Clone and Install

```bash
git clone https://github.com/radurbae/cf-auto-otp.git
cd cf-auto-otp
pnpm install
```

### 2. Create Local Production Config

Keep `apps/worker/wrangler.toml` untouched (it contains non-secret placeholders for CI). Copy it to `wrangler.local.toml` (already gitignored):

```bash
cp apps/worker/wrangler.toml apps/worker/wrangler.local.toml
```

### 3. Provision Cloudflare D1 and Run Migrations

```bash
cd apps/worker
npx wrangler d1 create cf-auto-otp-db
```

Paste the returned `database_id` into `apps/worker/wrangler.local.toml`, set your `ALLOWED_DOMAINS` (comma-separated, e.g. `"mail.example.com"`), then apply the schema:

```bash
npx wrangler d1 migrations apply cf-auto-otp-db --remote --config wrangler.local.toml
```

### 4. Set Secrets and Deploy

```bash
# Generate a strong API key (e.g. openssl rand -hex 32)
npx wrangler secret put API_KEY --config wrangler.local.toml

# Optional: default signing secret for webhooks (>= 16 chars)
npx wrangler secret put WEBHOOK_DEFAULT_SECRET --config wrangler.local.toml

# Deploy Worker
npx wrangler deploy --config wrangler.local.toml
```

### 5. Connect Cloudflare Email Routing

1. Open your domain in the **Cloudflare Dashboard → Email → Email Routing**.
2. Enable Email Routing (Cloudflare automatically adds MX/SPF records).
3. Go to **Routing Rules → Catch-all address**, edit it, set action to **Send to a Worker**, and select `cf-auto-otp`.
4. Repeat for any additional domains listed in `ALLOWED_DOMAINS`.

---

## Usage Examples

### Playwright / E2E Testing with `@cf-auto-otp/sdk`

```bash
pnpm add @cf-auto-otp/sdk
```

```ts
import { AutoOtpClient } from "@cf-auto-otp/sdk";

const otpClient = new AutoOtpClient({
  baseUrl: "https://cf-auto-otp.your-subdomain.workers.dev",
  apiKey: process.env.AUTO_OTP_API_KEY!,
});

// 1. Generate a fresh alias and record timestamp (Unix seconds) BEFORE triggering signup
const { email } = await otpClient.generateAlias({ prefix: "e2e" });
const startedAt = Math.floor(Date.now() / 1000);

// 2. Trigger your signup / login flow using `email`
// await page.fill('input[type="email"]', email);
// await page.click('button[type="submit"]');

// 3. Wait for the new OTP and atomically mark it as consumed
const result = await otpClient.waitForOtp({
  to: email,
  since: startedAt,
  timeoutMs: 25_000,
  consume: true,
});

console.log("OTP:", result?.otp_code);
console.log("Verification Links:", result?.verification_links);
```

See [examples/playwright-signup/example.ts](./examples/playwright-signup/example.ts) for a complete Playwright test.

### Verifying Webhook Signatures

Every webhook request includes `X-OTP-Event-Id`, `X-OTP-Timestamp`, and `X-OTP-Signature` (`sha256=<hex>`).

```ts
import { verifyWebhookSignature } from "@cf-auto-otp/sdk";

const isValid = await verifyWebhookSignature({
  rawBody,
  signature: req.headers.get("x-otp-signature") ?? "",
  timestamp: req.headers.get("x-otp-timestamp") ?? "",
  secret: process.env.WEBHOOK_SECRET!,
  toleranceSeconds: 300, // Rejects replay attacks older than 5 minutes
});
```

See [examples/hono-webhook-receiver/server.ts](./examples/hono-webhook-receiver/server.ts) for a complete receiver example.

### Standalone Extractor (`@cf-auto-otp/extractor`)

Use the extraction engine without Cloudflare (e.g., with AWS SES, Postmark, or Mailpit):

```bash
pnpm add @cf-auto-otp/extractor
```

```ts
import { extractOtpAndLinks } from "@cf-auto-otp/extractor";

const extracted = extractOtpAndLinks({
  from: "no-reply@example.com",
  subject: "Your verification code",
  html: "<p>Use this code: <strong>482-910</strong></p>",
});

// { otpCode: "482910", otpConfidence: 0.95, matchedRule: "generic-6digit", verificationLinks: [] }
```

---

## REST API Overview

All `/v1/*` routes (except `/v1/health`) require `Authorization: Bearer <API_KEY>` or `X-API-Key: <API_KEY>`.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/v1/health` | Worker & D1 health check |
| `POST` | `/v1/aliases/generate` | Generate a unique catch-all email address |
| `GET` | `/v1/otp/latest` | Instant lookup (`to`, `from?`, `since?`, `consume?`) |
| `GET` | `/v1/otp/wait` | Abort-safe long-poll for incoming OTP (`timeout` up to 25s) |
| `GET` | `/v1/messages` | Inspect non-expired recent messages for debugging |
| `GET` | `/v1/webhooks` | List configured webhooks (secrets omitted) |
| `POST` | `/v1/webhooks` | Register an HTTPS webhook (with SSRF validation) |
| `DELETE` | `/v1/webhooks/:id` | Remove a webhook |

## Security & Configuration

| Variable / Secret | Description |
| :--- | :--- |
| `API_KEY` *(secret)* | Master bearer token verified via constant-time SHA-256 comparison |
| `WEBHOOK_DEFAULT_SECRET` *(secret)* | Optional fallback signing secret (>=16 chars) when registering webhooks |
| `ALLOWED_DOMAINS` | Comma-separated allowlist checked before any D1 write. If empty, mail for **every** routed domain is accepted |
| `ALLOWED_RECIPIENT_REGEX` | Optional regex filter to reject random spam aliases |
| `DEFAULT_TTL_SECONDS` | Expiration window in seconds before Cron purge (default `"900"`) |
| `REDACT_BODY` | Set `"true"` to store `NULL` for email body previews in D1 (sender, subject, OTP, and links are still stored until expiry) |
| `ALLOW_HTTP_WEBHOOKS` | Set `"true"` to allow public `http://` webhook targets (localhost/private IPs remain blocked) |

## Contributing

Contributions are welcome—especially **new provider rules** (`packages/extractor/src/rules/providers/`) and **anonymized email fixtures** (`packages/extractor/tests/fixtures/`). See [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines and run `pnpm typecheck && pnpm test` before opening a PR.

## License

[MIT](./LICENSE)
