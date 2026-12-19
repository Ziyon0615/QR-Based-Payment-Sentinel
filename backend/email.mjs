import { appendFile } from "node:fs/promises";
import nodemailer from "nodemailer";

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function emailConfiguration() {
  return {
    apiKey: String(process.env.RESEND_API_KEY || "").trim(),
    from: String(process.env.EMAIL_FROM || "").trim(),
    gmailUser: String(process.env.GMAIL_USER || "").trim().toLowerCase(),
    gmailAppPassword: String(process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, ""),
    capturePath: process.env.NODE_ENV === "test" ? String(process.env.EMAIL_TEST_CAPTURE_PATH || "").trim() : "",
  };
}

export function isEmailConfigured() {
  const { apiKey, from, gmailUser, gmailAppPassword, capturePath } = emailConfiguration();
  return Boolean(capturePath || (apiKey && from) || (gmailUser && gmailAppPassword));
}

export async function sendEmail({ to, subject, html, text }) {
  const recipient = String(to || "").trim();
  if (!recipient) return { sent: false, reason: "recipient_not_configured" };

  const config = emailConfiguration();
  if (config.capturePath) {
    await appendFile(config.capturePath, `${JSON.stringify({ to: recipient, subject, html, text })}\n`, "utf8");
    return { sent: true, provider: "test-capture" };
  }
  if (config.apiKey && config.from) {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        authorization: `Bearer ${config.apiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ from: config.from, to: [recipient], subject, html, text }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      const detail = (await response.text()).slice(0, 500);
      throw new Error(`Email provider rejected the message (${response.status}): ${detail}`);
    }
    const result = await response.json();
    return { sent: true, provider: "resend", id: result.id };
  }

  if (config.gmailUser && config.gmailAppPassword) {
    const transport = nodemailer.createTransport({
      service: "gmail",
      auth: { user: config.gmailUser, pass: config.gmailAppPassword },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
    });
    const result = await transport.sendMail({
      from: config.from || `QRBased Sentinel <${config.gmailUser}>`,
      to: recipient,
      subject,
      html,
      text,
    });
    if (!result.accepted?.length) throw new Error("Gmail did not accept the verification message.");
    return { sent: true, provider: "gmail", id: result.messageId };
  }

  if (config.apiKey && !config.from) return { sent: false, reason: "email_sender_not_configured" };
  if (config.gmailUser || config.gmailAppPassword) return { sent: false, reason: "gmail_provider_not_configured" };
  return { sent: false, reason: "email_provider_not_configured" };
}

export async function sendVerificationEmail({ email, username, token, appUrl }) {
  const verificationUrl = `${String(appUrl).replace(/\/$/, "")}/?verify=${encodeURIComponent(token)}`;
  const safeName = escapeHtml(username || email);
  const safeUrl = escapeHtml(verificationUrl);
  return sendEmail({
    to: email,
    subject: "Verify your QRBased Sentinel account",
    text: `Hello ${username || email}, verify your account by opening this link within 30 minutes: ${verificationUrl}`,
    html: `<div style="font-family:Arial,sans-serif;line-height:1.6;color:#173b32"><h2>Verify your QRBased Sentinel account</h2><p>Hello ${safeName},</p><p>Confirm that this email belongs to you before signing in.</p><p><a href="${safeUrl}" style="display:inline-block;padding:12px 18px;border-radius:8px;background:#16775d;color:white;text-decoration:none;font-weight:700">Verify email address</a></p><p>This link expires in 30 minutes. If you did not register, you can ignore this message.</p></div>`,
  });
}

export async function sendPasswordResetEmail({ email, username, token, appUrl }) {
  const resetUrl = `${String(appUrl).replace(/\/$/, "")}/?reset=${encodeURIComponent(token)}`;
  const safeName = escapeHtml(username || email);
  const safeUrl = escapeHtml(resetUrl);
  return sendEmail({
    to: email,
    subject: "Reset your QRBased Sentinel password",
    text: `Hello ${username || email}, reset your password by opening this link within 30 minutes: ${resetUrl}`,
    html: `<div style="font-family:Arial,sans-serif;line-height:1.6;color:#173b32"><h2>Reset your QRBased Sentinel password</h2><p>Hello ${safeName},</p><p>We received a request to reset your password.</p><p><a href="${safeUrl}" style="display:inline-block;padding:12px 18px;border-radius:8px;background:#16775d;color:white;text-decoration:none;font-weight:700">Choose a new password</a></p><p>This link expires in 30 minutes and can only be used once. If you did not request it, you can ignore this message.</p></div>`,
  });
}

export async function sendThreatAlertEmail({ to, scan, user, queuedIndicators }) {
  const classification = String(scan.classification || "Risky");
  const urls = scan.observables?.urls || [];
  const domains = scan.observables?.domains || [];
  const indicators = scan.indicators || [];
  const text = [
    `QRBased Sentinel detected a ${classification.toLowerCase()} QR payload.`,
    `Risk score: ${scan.riskScore}/100`,
    `Reported by: ${user?.username || "Unknown user"}${user?.email ? ` (${user.email})` : ""}`,
    `Scan ID: ${scan.id}`,
    `URLs: ${urls.join(", ") || "None"}`,
    `Domains: ${domains.join(", ") || "None"}`,
    `Pending threat indicators: ${queuedIndicators.join(", ") || "None"}`,
    `Reasons: ${indicators.map((item) => item.title).join(", ") || "Risk-engine classification"}`,
    "Review the pending indicators in the administrator dashboard before approving them.",
  ].join("\n");
  const list = (values) => values.length ? values.map((value) => `<li><code>${escapeHtml(value)}</code></li>`).join("") : "<li>None</li>";
  return sendEmail({
    to,
    subject: `[QR Sentinel] ${classification} QR detected (risk ${scan.riskScore}/100)`,
    text,
    html: `<div style="font-family:Arial,sans-serif;line-height:1.55;color:#263934"><h2>${escapeHtml(classification)} QR alert</h2><p>A QR scan was classified as <strong>${escapeHtml(classification)}</strong> with a risk score of <strong>${Number(scan.riskScore)}/100</strong>.</p><p><strong>Reported by:</strong> ${escapeHtml(user?.username || "Unknown user")} ${user?.email ? `(${escapeHtml(user.email)})` : ""}<br><strong>Scan ID:</strong> ${escapeHtml(scan.id)}</p><h3>Observed URLs</h3><ul>${list(urls)}</ul><h3>Observed domains</h3><ul>${list(domains)}</ul><h3>Queued for administrator review</h3><ul>${list(queuedIndicators)}</ul><p>The indicators remain inactive until an administrator approves them.</p></div>`,
  });
}
