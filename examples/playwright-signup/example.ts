import { expect, test } from "@playwright/test";
import { AutoOtpClient } from "@cf-auto-otp/sdk";

test("sign up and verify email OTP", async ({ page }) => {
  const baseUrl = process.env.CF_AUTO_OTP_URL;
  const apiKey = process.env.CF_AUTO_OTP_API_KEY;
  if (!baseUrl || !apiKey) {
    throw new Error("CF_AUTO_OTP_URL and CF_AUTO_OTP_API_KEY must be set");
  }

  const otpClient = new AutoOtpClient({ baseUrl, apiKey });
  const alias = await otpClient.generateAlias({ prefix: "e2e" });
  const startedAt = Math.floor(Date.now() / 1000);

  await page.goto("https://app.example.com/signup");
  await page.getByLabel("Email").fill(alias.email);
  await page.getByRole("button", { name: "Continue" }).click();

  const otp = await otpClient.waitForOtp({
    to: alias.email,
    since: startedAt,
    timeoutMs: 60_000,
  });

  expect(otp).not.toBeNull();

  if (otp?.otp_code) {
    await page.getByLabel("Verification code").fill(otp.otp_code);
    await page.getByRole("button", { name: "Verify" }).click();
  } else if (otp?.verification_links[0]) {
    await page.goto(otp.verification_links[0]);
  } else {
    throw new Error("Received email without OTP code or verification link");
  }

  await expect(page).toHaveURL(/\/dashboard/);
});
