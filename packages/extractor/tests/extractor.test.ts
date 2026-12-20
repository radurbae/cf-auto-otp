import { describe, it, expect } from "vitest";
import {
  extractOtpAndLinks,
  extractVerificationLinks,
  htmlToPlainText,
} from "../src/index.js";
import { stripHtmlComments } from "../src/rules/generic.js";
import {
  COMPLEX_MAGIC_LINK_EMAIL,
  DISCORD_OTP_EMAIL,
  GITHUB_DEVICE_EMAIL,
  GOOGLE_OTP_EMAIL,
  HTML_ONLY_OTP_EMAIL,
  INDONESIAN_INVOICE_EMAIL,
} from "./fixtures/sample-emails.js";

describe("@cf-auto-otp/extractor", () => {
  it("extracts 4-digit OTP in English", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Login PIN",
      text: "Your login PIN is 3914. It expires in 5 minutes.",
    });
    expect(res.otpCode).toBe("3914");
    expect(res.otpConfidence).toBe(0.9);
    expect(res.matchedRule).toBe("generic-4digit");
  });

  it("extracts 6-digit OTP in English", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Verification",
      text: "Your verification code is 482910.",
    });
    expect(res.otpCode).toBe("482910");
    expect(res.otpConfidence).toBe(0.95);
    expect(res.matchedRule).toBe("generic-6digit");
  });

  it("extracts 8-digit OTP in English", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Security Alert",
      text: "Use security code 91827364 to finish signing in.",
    });
    expect(res.otpCode).toBe("91827364");
    expect(res.otpConfidence).toBe(0.9);
    expect(res.matchedRule).toBe("generic-8digit");
  });

  it("extracts 4-digit OTP in Bahasa Indonesia", () => {
    const res = extractOtpAndLinks({
      from: "noreply@bank.co.id",
      subject: "Permintaan PIN",
      text: "Kode PIN Anda adalah 8492. Jangan bagikan kepada siapapun.",
    });
    expect(res.otpCode).toBe("8492");
    expect(res.otpConfidence).toBe(0.9);
    expect(res.matchedRule).toBe("generic-4digit");
  });

  it("extracts 6-digit OTP in Bahasa Indonesia", () => {
    const res = extractOtpAndLinks({
      from: "noreply@app.id",
      subject: "Verifikasi Akun",
      text: "Kode verifikasi Anda: 482910. Berlaku 10 menit.",
    });
    expect(res.otpCode).toBe("482910");
    expect(res.otpConfidence).toBe(0.95);
    expect(res.matchedRule).toBe("generic-6digit");
  });

  it("extracts 8-digit OTP in Bahasa Indonesia", () => {
    const res = extractOtpAndLinks({
      from: "noreply@app.id",
      subject: "Login Baru",
      text: "Kode rahasia login: 93847162",
    });
    expect(res.otpCode).toBe("93847162");
    expect(res.otpConfidence).toBe(0.9);
    expect(res.matchedRule).toBe("generic-8digit");
  });

  it("extracts hyphenated alphanumeric OTP", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Verify your email",
      text: "Your verification code is A9K-42P.",
    });
    expect(res.otpCode).toBe("A9K-42P");
    expect(res.otpConfidence).toBe(0.85);
    expect(res.matchedRule).toBe("generic-alphanumeric");
  });

  it("extracts contiguous alphanumeric OTP", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Sign in",
      text: "Enter passcode XK92M1 to continue.",
    });
    expect(res.otpCode).toBe("XK92M1");
    expect(res.otpConfidence).toBe(0.85);
    expect(res.matchedRule).toBe("generic-alphanumeric");
  });

  it("rejects year false positives (1990-2039)", () => {
    const res = extractOtpAndLinks({
      from: "newsletter@example.com",
      subject: "Annual verification update",
      text: "Account verification valid since 1999 through 2035. Copyright 2026.",
    });
    expect(res.otpCode).toBeNull();
    expect(res.matchedRule).toBeNull();
  });

  it("rejects currency false positives", () => {
    const res = extractOtpAndLinks({
      from: "billing@example.com",
      subject: "Payment verification",
      text: "Total tagihan: Rp 50.000, $1000, IDR 250000 untuk pembayaran Anda.",
    });
    expect(res.otpCode).toBeNull();
    expect(res.matchedRule).toBeNull();
  });

  it("rejects hex color false positives in HTML and text", () => {
    const res = extractOtpAndLinks({
      from: "design@example.com",
      subject: "Theme verification",
      html: '<p style="color: #482910">Verification theme updated to #123456.</p>',
    });
    expect(res.otpCode).toBeNull();
    expect(res.matchedRule).toBeNull();
  });

  it("rejects phone numbers and URL digits in Indonesian invoice", () => {
    const res = extractOtpAndLinks(INDONESIAN_INVOICE_EMAIL);
    expect(res.otpCode).toBeNull();
    expect(res.matchedRule).toBeNull();
    expect(res.verificationLinks).toEqual([
      "https://example.com/orders/987654",
    ]);
  });

  it("extracts only magic link from complex HTML email", () => {
    const res = extractOtpAndLinks(COMPLEX_MAGIC_LINK_EMAIL);
    expect(res.otpCode).toBeNull();
    expect(res.verificationLinks).toEqual([
      "https://app.acme.dev/auth/magic?token=tok_991827&next=%2Fdashboard",
    ]);
  });

  it("prioritizes verification links and decodes HTML entities", () => {
    const links = extractVerificationLinks({
      text: [
        "Homepage: https://example.com/",
        "View order: https://example.com/orders/123",
        "Confirm email: https://example.com/confirm?token=abc&amp;ref=mail.",
        "Verify now: https://example.com/verify?code=123&#38;lang=en!",
        "Insecure: http://example.com/verify?token=bad",
      ].join("\n"),
    });
    expect(links).toEqual([
      "https://example.com/confirm?token=abc&ref=mail",
      "https://example.com/verify?code=123&lang=en",
      "https://example.com/orders/123",
    ]);
  });

  it("applies GitHub provider rule with confidence 1.0", () => {
    const res = extractOtpAndLinks(GITHUB_DEVICE_EMAIL);
    expect(res.otpCode).toBe("84920173");
    expect(res.otpConfidence).toBe(1.0);
    expect(res.matchedRule).toBe("provider:github");
  });

  it("applies Google provider rule for G-XXXXXX format", () => {
    const res = extractOtpAndLinks(GOOGLE_OTP_EMAIL);
    expect(res.otpCode).toBe("583920");
    expect(res.otpConfidence).toBe(1.0);
    expect(res.matchedRule).toBe("provider:google");
  });

  it("applies Discord provider rule with confidence 1.0", () => {
    const res = extractOtpAndLinks(DISCORD_OTP_EMAIL);
    expect(res.otpCode).toBe("739104");
    expect(res.otpConfidence).toBe(1.0);
    expect(res.matchedRule).toBe("provider:discord");
  });

  it("extracts OTP from HTML-only email while ignoring CSS hex and copyright year", () => {
    const res = extractOtpAndLinks(HTML_ONLY_OTP_EMAIL);
    expect(res.otpCode).toBe("739201");
    expect(res.otpConfidence).toBe(0.95);
    expect(res.matchedRule).toBe("generic-6digit");
  });

  it("rejects denylisted tech tokens near keywords", () => {
    const res = extractOtpAndLinks({
      from: "dev@example.com",
      subject: "Token specs",
      text: "Supported token algorithms: SHA256, OAUTH2, BASE64, TLS12, UTF-8.",
    });
    expect(res.otpCode).toBeNull();
    expect(res.matchedRule).toBeNull();
  });

  it("extracts standalone body OTP when keyword is only in subject", () => {
    const res = extractOtpAndLinks({
      from: "auth@example.com",
      subject: "Your verification code",
      text: [
        "We received a request to access your account from a new browser.",
        "Please keep your account safe and never share this message with anyone else at all.",
        "",
        "591024",
      ].join("\n"),
    });
    expect(res.otpCode).toBe("591024");
    expect(res.otpConfidence).toBe(0.95);
    expect(res.matchedRule).toBe("generic-6digit");
  });

  it("strips style and script blocks linearly in htmlToPlainText", () => {
    const plain = htmlToPlainText(
      "<style>body{color:#123456}</style><script>var x=123456;</script><p>Code: 654321</p>",
    );
    expect(plain).not.toContain("#123456");
    expect(plain).not.toContain("123456");
    expect(plain).toContain("Code: 654321");
  });

  it("extracts inline split-tag HTML OTPs from <td> and <span> cells near keywords", () => {
    const tdRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Verify your sign-in",
      html: "<p>Your verification code:</p><table><tr><td>4</td><td>8</td><td>2</td><td>9</td><td>1</td><td>0</td></tr></table>",
    });
    expect(tdRes.otpCode).toBe("482910");
    expect(tdRes.otpConfidence).toBe(0.95);
    expect(tdRes.matchedRule).toBe("generic-6digit");

    const spanRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Sign in",
      html: "<p>Kode OTP Anda: <span>482</span><span>910</span></p>",
    });
    expect(spanRes.otpCode).toBe("482910");
    expect(spanRes.otpConfidence).toBe(0.95);
    expect(spanRes.matchedRule).toBe("generic-6digit");
  });

  it("enforces Guardrail 1: rejects split-tag HTML digit tables without direct OTP keyword proximity", () => {
    const farFromSubjectKeyword = extractOtpAndLinks({
      from: "reports@acme.dev",
      subject: "Monthly verification summary",
      html: [
        "<p>Thank you for reviewing your monthly enterprise workspace usage report and seat allocation metrics across regions.</p>",
        "<table><tr><td>1</td><td>2</td><td>3</td><td>4</td><td>5</td><td>6</td></tr></table>",
      ].join(""),
    });
    expect(farFromSubjectKeyword.otpCode).toBeNull();
    expect(farFromSubjectKeyword.matchedRule).toBeNull();

    const noKeywordTable = extractOtpAndLinks({
      from: "reports@acme.dev",
      subject: "Quarterly metrics table",
      html: "<table><tr><td>1</td><td>2</td><td>3</td><td>4</td><td>5</td><td>6</td></tr></table>",
    });
    expect(noKeywordTable.otpCode).toBeNull();
  });

  it("extracts hyphen- and space-separated numeric OTPs near keywords", () => {
    const hyphenRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Login",
      text: "Your verification code is 482-910. Valid for 5 minutes.",
    });
    expect(hyphenRes.otpCode).toBe("482910");
    expect(hyphenRes.otpConfidence).toBe(0.95);
    expect(hyphenRes.matchedRule).toBe("generic-6digit");

    const spaceRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Login",
      text: "Kode OTP Anda: 482 910.",
    });
    expect(spaceRes.otpCode).toBe("482910");
    expect(spaceRes.otpConfidence).toBe(0.95);
    expect(spaceRes.matchedRule).toBe("generic-6digit");

    const eightDigitRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Device login",
      text: "Your security code is 4829-1023.",
    });
    expect(eightDigitRes.otpCode).toBe("48291023");
    expect(eightDigitRes.otpConfidence).toBe(0.9);
    expect(eightDigitRes.matchedRule).toBe("generic-8digit");
  });

  it("extracts OTPs for expanded English and Indonesian keyword phrases", () => {
    const enRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Sign in",
      text: "Your one-time password is 482910",
    });
    expect(enRes.otpCode).toBe("482910");
    expect(enRes.matchedRule).toBe("generic-6digit");

    const passcodeRes = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Sign in",
      text: "Your one-time passcode is 482910",
    });
    expect(passcodeRes.otpCode).toBe("482910");

    const idRes = extractOtpAndLinks({
      from: "auth@acme.id",
      subject: "Masuk Akun",
      text: "Kata sandi sekali pakai Anda: 482910",
    });
    expect(idRes.otpCode).toBe("482910");
    expect(idRes.matchedRule).toBe("generic-6digit");
  });

  it("ignores OTP candidates and links inside HTML comments (including >2000-char MSO comments)", () => {
    const padding = "x".repeat(2500);
    const res = extractOtpAndLinks({
      from: "auth@acme.dev",
      subject: "Verify your email",
      html: [
        `<!--[if mso]>${padding}<table><tr><td>999888</td></tr></table><![endif]-->`,
        '<!-- <a href="https://app.acme.dev/verify?token=commented">Old link</a> -->',
        '<script>const u = "https://app.acme.dev/verify?token=in_script";</script>',
        '<p>Click to verify: <a href="https://app.acme.dev/verify?token=active_123">Verify</a></p>',
      ].join("\n"),
    });
    expect(res.otpCode).toBeNull();
    expect(res.verificationLinks).toEqual([
      "https://app.acme.dev/verify?token=active_123",
    ]);
    expect(stripHtmlComments("hello<!-- unclosed 482910")).toBe("hello");
  });

  it("rejects invoice/order IDs without #, postal/ZIP codes, promo codes, and landline phones", () => {
    const cases = [
      {
        subject: "Payment verification",
        text: "Invoice Pembayaran INV-482910 telah diterima.",
      },
      {
        subject: "Order verification",
        text: "Order ID: ORD-654321 sedang diproses. Hubungi (021) 5551234.",
      },
      {
        subject: "Shipping update",
        text: "Alamat pengiriman: Jakarta Selatan, Kode Pos: 12190",
      },
      {
        subject: "Billing receipt",
        text: "Billing ZIP code: 94107",
      },
      {
        subject: "Special offer",
        text: "Use promo code: 482910 at checkout.",
      },
      {
        subject: "Ticket verification",
        text: "Reference ABC-482910 recorded.",
      },
      {
        subject: "Card verification",
        text: "Payment verification for card 1234 5678 9012 3456 active 2020-2026.",
      },
    ];

    for (const c of cases) {
      const res = extractOtpAndLinks({
        from: "noreply@shop.example.com",
        subject: c.subject,
        text: c.text,
      });
      expect(res.otpCode, `Expected null OTP for: ${c.text}`).toBeNull();
    }
  });

  it("filters social, SVG asset, and open-tracking links while preserving query tokens containing help/support", () => {
    const links = extractVerificationLinks({
      html: [
        '<a href="https://x.com/acme">X</a>',
        '<a href="https://linkedin.com/company/acme">LinkedIn</a>',
        '<a href="https://cdn.acme.dev/logo.svg">Logo</a>',
        '<a href="https://cdn.acme.dev/terms.pdf">Terms PDF</a>',
        '<a href="https://acme.dev/email-preferences?uid=1">Preferences</a>',
        '<a href="https://track.acme.dev/wf/open?upn=123">Open Pixel</a>',
        '<a href="https://app.acme.dev/auth/verify?token=9a_help_support_2f">Verify Account</a>',
      ].join("\n"),
    });
    expect(links).toEqual([
      "https://app.acme.dev/auth/verify?token=9a_help_support_2f",
    ]);
  });
});
