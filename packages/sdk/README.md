# @cf-auto-otp/sdk

Lightweight TypeScript REST client (`AutoOtpClient`) and Web Crypto HMAC-SHA256 webhook verifier (`verifyWebhookSignature`) for **cf-auto-otp**.

## Installation

```bash
npm install @cf-auto-otp/sdk
```

## Usage

### Fetching OTPs in E2E Tests

```ts
import { AutoOtpClient } from "@cf-auto-otp/sdk";

const client = new AutoOtpClient({
  baseUrl: "https://cf-auto-otp.your-subdomain.workers.dev",
  apiKey: process.env.AUTO_OTP_API_KEY!,
});

const { email } = await client.generateAlias({ prefix: "e2e" });
const startedAt = Math.floor(Date.now() / 1000);

// Trigger email delivery to `email`, then wait:
const result = await client.waitForOtp({
  to: email,
  since: startedAt,
  timeoutMs: 60_000,
  consume: true,
});

console.log(result?.otp_code, result?.verification_links);
```

### Verifying Webhook Signatures

```ts
import { verifyWebhookSignature } from "@cf-auto-otp/sdk";

const valid = await verifyWebhookSignature({
  rawBody,
  signature: req.headers.get("x-otp-signature") ?? "",
  timestamp: req.headers.get("x-otp-timestamp") ?? "",
  secret: process.env.WEBHOOK_SECRET!,
  toleranceSeconds: 300,
});
```

## License

[MIT](./LICENSE)
