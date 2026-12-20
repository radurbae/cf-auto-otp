import type { ExtractionInput } from "../../src/types.js";

export const COMPLEX_MAGIC_LINK_EMAIL: ExtractionInput = {
  from: "Acme Auth <no-reply@acme.dev>",
  subject: "Sign in to Acme",
  html: `<!doctype html>
<html>
<head>
  <style>
    body { color: #123456; font-size: 16px; width: 100%; }
    .btn { background-color: #482910; padding: 12px 24px; }
  </style>
</head>
<body>
  <img src="https://cdn.acme.dev/assets/logo.png" alt="Acme" />
  <p>Click below to sign in to your account:</p>
  <p><a class="btn" href="https://app.acme.dev/auth/magic?token=tok_991827&amp;next=%2Fdashboard">Sign in now</a></p>
  <footer>
    <p>Need help? <a href="https://acme.dev/support">Support</a> | <a href="https://acme.dev/help">Help</a></p>
    <p>
      <a href="https://acme.dev/">Home</a>
      <a href="https://acme.dev/privacy">Privacy</a>
      <a href="https://acme.dev/terms">Terms</a>
      <a href="https://acme.dev/unsubscribe?uid=42">Unsubscribe</a>
      <a href="https://twitter.com/acmedev">Twitter</a>
      <a href="https://facebook.com/acmedev">Facebook</a>
      <a href="https://instagram.com/acmedev">Instagram</a>
      <link rel="stylesheet" href="https://cdn.acme.dev/styles/main.css" />
    </p>
    <p>Copyright 2026 Acme Inc.</p>
  </footer>
</body>
</html>`,
};

export const INDONESIAN_INVOICE_EMAIL: ExtractionInput = {
  from: "Billing Tokopedia <billing@example.co.id>",
  subject: "Invoice Pembayaran #INV-2026",
  text: [
    "Terima kasih atas pesanan Anda. Payment verification selesai.",
    "Total pembayaran: Rp 50.000 (atau IDR 250000 / $1000 untuk paket bisnis).",
    "Detail pesanan: https://example.com/orders/987654",
    "Hubungi CS di +62 812-3456-7890 jika butuh bantuan.",
    "Copyright 2026 Example Corp.",
  ].join("\n"),
};

export const HTML_ONLY_OTP_EMAIL: ExtractionInput = {
  from: "Security <security@example.com>",
  subject: "Your verification code",
  html: `<!doctype html>
<html>
<head><style>.box { color: #123456; border: 1px solid #482910; }</style></head>
<body>
  <p>Use the verification code below within 10 minutes:</p>
  <table>
    <tr>
      <td><strong>739201</strong></td>
    </tr>
  </table>
  <p style="color: #123456">Copyright 2026 Example Inc.</p>
</body>
</html>`,
};

export const GITHUB_DEVICE_EMAIL: ExtractionInput = {
  from: "GitHub <noreply@github.com>",
  subject: "[GitHub] Please verify your device",
  text: [
    "Hey there,",
    "",
    "A sign in attempt requires further verification.",
    "Verification code: 84920173",
    "",
    "If you did not try to sign in, ignore this email.",
  ].join("\n"),
};

export const GOOGLE_OTP_EMAIL: ExtractionInput = {
  from: "Google <no-reply@accounts.google.com>",
  subject: "Google Verification Code",
  text: "Your Google verification code is G-583920. Do not share it with anyone.",
};

export const DISCORD_OTP_EMAIL: ExtractionInput = {
  from: "Discord <noreply@discord.com>",
  subject: "Discord Login Code",
  text: "Hey user, your Discord login code is 739104. Enter it to authorize your new location.",
};
