import { Hono } from "hono";
import { verifyWebhookSignature } from "@cf-auto-otp/sdk";

interface OtpWebhookEvent {
  event: string;
  event_id: string;
  timestamp: number;
  data: {
    message_id: string;
    domain: string;
    to: string;
    from: string;
    subject: string;
    otp_code: string | null;
    otp_confidence: number;
    matched_rule: string | null;
    verification_links: string[];
  };
}

const app = new Hono<{ Bindings: { WEBHOOK_SECRET?: string } }>();

app.post("/webhooks/otp", async (c) => {
  const secret =
    c.env?.WEBHOOK_SECRET ??
    (typeof process !== "undefined" ? process.env.WEBHOOK_SECRET : undefined) ??
    "";
  const timestamp = c.req.header("X-OTP-Timestamp") ?? "";
  const signature = c.req.header("X-OTP-Signature") ?? "";
  const eventId = c.req.header("X-OTP-Event-Id") ?? "";
  const rawBody = await c.req.text();

  const valid = await verifyWebhookSignature({
    rawBody,
    timestamp,
    signature,
    secret,
  });

  if (!valid) {
    return c.json({ error: "Invalid webhook signature" }, 401);
  }

  const payload = JSON.parse(rawBody) as OtpWebhookEvent;
  if (payload.event === "otp.received") {
    console.log("OTP received", {
      eventId: eventId || payload.event_id,
      to: payload.data.to,
      otpCode: payload.data.otp_code,
    });
  }

  return c.json({ received: true }, 200);
});

export default app;
