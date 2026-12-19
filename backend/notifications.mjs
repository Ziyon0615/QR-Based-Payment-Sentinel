import { sendPasswordResetEmail, sendThreatAlertEmail, sendVerificationEmail } from "./email.mjs";

export async function deliverVerificationEmail({ user, token, appUrl }) {
  try {
    return await sendVerificationEmail({
      email: user.email,
      username: user.username,
      token,
      appUrl,
    });
  } catch (error) {
    console.error("Verification email failed:", error?.message || error);
    return { sent: false, reason: "provider_error" };
  }
}

export async function deliverPasswordResetEmail({ user, token, appUrl }) {
  try {
    return await sendPasswordResetEmail({
      email: user.email,
      username: user.username,
      token,
      appUrl,
    });
  } catch (error) {
    console.error("Password reset email failed:", error?.message || error);
    return { sent: false, reason: "provider_error" };
  }
}

export async function reportRiskyScan({ scan, user, addIoc, listIocs, getAlertSettings }) {
  if (!scan || !["Suspicious", "Malicious"].includes(scan.classification)) {
    return { required: false, emailSent: false, queuedIndicators: [] };
  }

  const candidates = [
    ...(scan.observables?.urls || []).slice(0, 5).map((indicator) => ({ indicator, indicatorType: "url" })),
    ...(scan.observables?.domains || []).slice(0, 5).map((indicator) => ({ indicator, indicatorType: "domain" })),
    ...(scan.observables?.ips || []).slice(0, 5).map((indicator) => ({ indicator, indicatorType: "ip" })),
  ].filter((item, index, all) => item.indicator && all.findIndex((candidate) => candidate.indicatorType === item.indicatorType && candidate.indicator.toLowerCase() === item.indicator.toLowerCase()) === index);

  const queuedIndicators = [];
  const existingIndicators = new Map((await listIocs(false)).map((item) => [`${item.indicator_type}:${String(item.indicator).toLowerCase()}`, item]));
  for (const candidate of candidates) {
    const existing = existingIndicators.get(`${candidate.indicatorType}:${candidate.indicator.toLowerCase()}`);
    if (existing) {
      if (!Boolean(existing.active)) queuedIndicators.push(`${candidate.indicatorType}: ${candidate.indicator}`);
      continue;
    }
    try {
      const saved = await addIoc({
        ...candidate,
        severity: scan.classification === "Malicious" ? "critical" : "high",
        confidence: scan.classification === "Malicious" ? 90 : 70,
        source: "Automated QR risk report",
        notes: `Detected in ${scan.classification.toLowerCase()} scan ${scan.id} (risk ${scan.riskScore}/100). Requires administrator review.`,
        active: false,
        submittedByUserId: user?.id || null,
      });
      if (saved && !Boolean(saved.active)) {
        queuedIndicators.push(`${candidate.indicatorType}: ${candidate.indicator}`);
        existingIndicators.set(`${candidate.indicatorType}:${candidate.indicator.toLowerCase()}`, saved);
      }
    } catch (error) {
      console.error("Could not queue scan indicator:", error?.message || error);
    }
  }

  const settings = await getAlertSettings();
  if (!settings.alertEmail) {
    return { required: true, emailSent: false, emailStatus: "recipient_not_configured", queuedIndicators };
  }
  try {
    const delivery = await sendThreatAlertEmail({ to: settings.alertEmail, scan, user, queuedIndicators });
    return {
      required: true,
      emailSent: Boolean(delivery.sent),
      emailStatus: delivery.sent ? "sent" : delivery.reason,
      queuedIndicators,
    };
  } catch (error) {
    console.error("Threat alert email failed:", error?.message || error);
    return { required: true, emailSent: false, emailStatus: "provider_error", queuedIndicators };
  }
}
