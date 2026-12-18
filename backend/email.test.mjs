import test from "node:test";
import assert from "node:assert/strict";
import { isEmailConfigured, sendEmail } from "./email.mjs";

test("requires both a Resend key and an explicit sender outside test capture mode", async () => {
  const original = {
    NODE_ENV: process.env.NODE_ENV,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    EMAIL_FROM: process.env.EMAIL_FROM,
    GMAIL_USER: process.env.GMAIL_USER,
    GMAIL_APP_PASSWORD: process.env.GMAIL_APP_PASSWORD,
    EMAIL_TEST_CAPTURE_PATH: process.env.EMAIL_TEST_CAPTURE_PATH,
  };

  try {
    process.env.NODE_ENV = "production";
    process.env.RESEND_API_KEY = "re_test_key";
    delete process.env.EMAIL_FROM;
    delete process.env.GMAIL_USER;
    delete process.env.GMAIL_APP_PASSWORD;
    delete process.env.EMAIL_TEST_CAPTURE_PATH;

    assert.equal(isEmailConfigured(), false);
    assert.deepEqual(
      await sendEmail({ to: "new-user@gmail.com", subject: "Verify", html: "<p>Verify</p>", text: "Verify" }),
      { sent: false, reason: "email_sender_not_configured" },
    );

    process.env.EMAIL_FROM = "QRBased Sentinel <verify@example.com>";
    assert.equal(isEmailConfigured(), true);

    delete process.env.RESEND_API_KEY;
    delete process.env.EMAIL_FROM;
    process.env.GMAIL_USER = "sender@gmail.com";
    process.env.GMAIL_APP_PASSWORD = "abcd efgh ijkl mnop";
    assert.equal(isEmailConfigured(), true);
  } finally {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});
