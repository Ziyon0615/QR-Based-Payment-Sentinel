import { createServer } from "node:http";
import { analyzePayload } from "./engine.mjs";
import { isEmailConfigured } from "./email.mjs";
import { deliverPasswordResetEmail, deliverVerificationEmail, reportRiskyScan } from "./notifications.mjs";
import { addIoc, authenticateUser, createEmailVerificationToken, createPasswordResetToken, createSession, deleteIoc, deleteSession, deleteUserAccount, findIocMatches, getAlertSettings, getSessionUser, getStats, getUserForPasswordReset, getUserForVerificationEmail, listActivity, listIocs, listScans, listUsers, logActivity, registerUser, resetPassword, reviewIoc, saveScan, updateAlertSettings, updateUserStatus, verifyEmailToken } from "./repository.mjs";

const port = Number(process.env.PORT || 8000);
const allowedOrigins = new Set((process.env.ALLOWED_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000").split(",").map((value) => value.trim()));
const loginAttempts = new Map();

function corsHeaders(request) {
  const origin = request.headers.origin;
  const headers = {
    "access-control-allow-methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-allow-credentials": "true",
    vary: "Origin",
  };
  if (origin && allowedOrigins.has(origin)) headers["access-control-allow-origin"] = origin;
  return headers;
}

function send(request, response, status, body, extraHeaders = {}) {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", ...corsHeaders(request), ...extraHeaders });
  response.end(JSON.stringify(body));
}

async function readJson(request) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.length;
    if (total > 131072) throw new Error("Request body exceeds the 128 KB limit.");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function cookieValue(request, name) {
  const cookies = String(request.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const [key, ...parts] = cookie.trim().split("=");
    if (key === name) return decodeURIComponent(parts.join("="));
  }
  return "";
}

function sessionCookie(token, maxAge = 12 * 60 * 60) {
  const production = process.env.NODE_ENV === "production";
  return `qr_sentinel_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Max-Age=${maxAge}; ${production ? "SameSite=None; Secure" : "SameSite=Lax"}`;
}

async function currentUser(request) {
  return getSessionUser(cookieValue(request, "qr_sentinel_session"));
}

async function requireUser(request, response) {
  const user = await currentUser(request);
  if (!user) {
    send(request, response, 401, { error: "Authentication required." });
    return null;
  }
  return user;
}

function allowLoginAttempt(request) {
  const address = request.socket.remoteAddress || "unknown";
  const now = Date.now();
  const state = loginAttempts.get(address);
  if (!state || state.resetAt <= now) {
    loginAttempts.set(address, { count: 1, resetAt: now + 5 * 60_000 });
    return true;
  }
  if (state.count >= 10) return false;
  state.count += 1;
  return true;
}

function clearLoginAttempts(request) {
  loginAttempts.delete(request.socket.remoteAddress || "unknown");
}

function publicAppUrl(request) {
  return String(process.env.PUBLIC_APP_URL || request.headers.origin || "http://localhost:3000").trim();
}

const server = createServer(async (request, response) => {
  if (request.method === "OPTIONS") {
    response.writeHead(204, corsHeaders(request));
    response.end();
    return;
  }
  const url = new URL(request.url || "/", `http://${request.headers.host || "localhost"}`);
  try {
    if (request.method === "GET" && url.pathname === "/api/health") return send(request, response, 200, { status: "ok", database: process.env.DATABASE_URL ? "postgres" : "sqlite", service: "QRBased Sentinel API" });
    if (request.method === "GET" && url.pathname === "/api/auth/me") {
      const user = await currentUser(request);
      return send(request, response, user ? 200 : 401, user ? { user } : { error: "Authentication required." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/login") {
      if (!allowLoginAttempt(request)) return send(request, response, 429, { error: "Too many login attempts. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await authenticateUser(input.email || input.username, input.password);
      if (!user) return send(request, response, 401, { error: "Invalid email or username, or password." });
      clearLoginAttempts(request);
      const session = await createSession(user.id);
      await logActivity(user.id, "signed_in");
      return send(request, response, 200, { user }, { "set-cookie": sessionCookie(session.token) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/register") {
      if (!allowLoginAttempt(request)) return send(request, response, 429, { error: "Too many registration attempts. Try again in a few minutes." });
      if (!isEmailConfigured()) return send(request, response, 503, { error: "Registration is temporarily unavailable because email verification is not configured. Please contact the administrator." });
      const input = await readJson(request);
      const user = await registerUser(input);
      const verification = await createEmailVerificationToken(user.id);
      const delivery = await deliverVerificationEmail({ user, token: verification.token, appUrl: publicAppUrl(request) });
      if (!delivery.sent) {
        await deleteUserAccount(user.id);
        console.error(`Registration email delivery failed (${delivery.reason || "unknown"}) for user ${user.id}.`);
        return send(request, response, 503, { error: "Your account could not be created because the verification email could not be delivered. Please try again later or contact the administrator." });
      }
      await logActivity(user.id, "registration_pending", { emailSent: Boolean(delivery.sent) });
      return send(request, response, 202, { verificationRequired: true, registrationPending: true, email: user.email, emailSent: Boolean(delivery.sent) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/verify") {
      const input = await readJson(request);
      const user = await verifyEmailToken(input.token);
      if (!user) return send(request, response, 400, { error: "This verification link is invalid or has expired." });
      const session = await createSession(user.id);
      await logActivity(user.id, "email_verified");
      await logActivity(user.id, "account_created");
      return send(request, response, 200, { user }, { "set-cookie": sessionCookie(session.token) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/resend-verification") {
      if (!allowLoginAttempt(request)) return send(request, response, 429, { error: "Too many verification requests. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await getUserForVerificationEmail(input.email);
      let emailSent = false;
      if (user) {
        const verification = await createEmailVerificationToken(user.id);
        const delivery = await deliverVerificationEmail({ user, token: verification.token, appUrl: publicAppUrl(request) });
        emailSent = Boolean(delivery.sent);
        await logActivity(user.id, "verification_resent", { emailSent });
        if (!emailSent) {
          console.error(`Verification email resend failed (${delivery.reason || "unknown"}) for user ${user.id}.`);
          return send(request, response, 503, { error: "The verification email could not be delivered. Please try again later or contact the administrator." });
        }
      }
      return send(request, response, 200, { ok: true, deliveryConfigured: isEmailConfigured(), message: "If that unverified account exists, a new verification email has been requested." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/forgot-password") {
      if (!allowLoginAttempt(request)) return send(request, response, 429, { error: "Too many password reset requests. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await getUserForPasswordReset(input.email);
      if (user) {
        const reset = await createPasswordResetToken(user.id);
        const delivery = await deliverPasswordResetEmail({ user, token: reset.token, appUrl: publicAppUrl(request) });
        await logActivity(user.id, "password_reset_requested", { emailSent: Boolean(delivery.sent) });
      }
      return send(request, response, 200, { ok: true, deliveryConfigured: isEmailConfigured(), message: "If an eligible account uses that email, a reset link has been sent." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/reset-password") {
      if (!allowLoginAttempt(request)) return send(request, response, 429, { error: "Too many password reset attempts. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await resetPassword(input.token, input.password);
      if (!user) return send(request, response, 400, { error: "This password reset link is invalid or has expired." });
      clearLoginAttempts(request);
      await logActivity(user.id, "password_reset_completed");
      return send(request, response, 200, { ok: true });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/logout") {
      const token = cookieValue(request, "qr_sentinel_session");
      const user = await getSessionUser(token);
      if (user) await logActivity(user.id, "signed_out");
      await deleteSession(token);
      return send(request, response, 200, { ok: true }, { "set-cookie": sessionCookie("", 0) });
    }
    const user = await requireUser(request, response);
    if (!user) return;
    const userScope = user.role === "admin" ? null : user.id;
    if (request.method === "GET" && url.pathname === "/api/scans") return send(request, response, 200, { scans: await listScans(url.searchParams.get("limit"), userScope) });
    if (request.method === "GET" && url.pathname === "/api/stats") return send(request, response, 200, await getStats(userScope));
    if (request.method === "GET" && url.pathname === "/api/users") {
      if (user.role !== "admin") return send(request, response, 403, { error: "Administrator access required." });
      return send(request, response, 200, { users: await listUsers() });
    }
    if (url.pathname.startsWith("/api/users/")) {
      if (user.role !== "admin") return send(request, response, 403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/users/".length));
      if (!id || id.includes("/")) return send(request, response, 404, { error: "User account not found." });
      if (id === user.id) return send(request, response, 400, { error: "You cannot manage your own administrator account." });
      if (request.method === "PATCH") {
        const input = await readJson(request);
        const statusByAction = { activate: "active", deactivate: "deactivated", archive: "archived", restore: "active" };
        const status = statusByAction[input.action];
        if (!status) return send(request, response, 400, { error: "action must be activate, deactivate, archive, or restore" });
        const target = await updateUserStatus(id, status);
        if (!target) return send(request, response, 404, { error: "User account not found." });
        await logActivity(user.id, `user_${input.action}d`, { targetUserId: target.id, targetUsername: target.username, accountStatus: status });
        return send(request, response, 200, { user: target });
      }
      if (request.method === "DELETE") {
        const input = await readJson(request);
        const confirmedAdmin = await authenticateUser(user.username, input.password);
        if (!confirmedAdmin || confirmedAdmin.id !== user.id) return send(request, response, 401, { error: "Administrator password is incorrect." });
        const target = await deleteUserAccount(id);
        if (!target) return send(request, response, 404, { error: "User account not found." });
        await logActivity(user.id, "user_deleted", { targetUserId: target.id, targetUsername: target.username, targetEmail: target.email });
        return send(request, response, 200, { deleted: true, user: target });
      }
    }
    if (url.pathname === "/api/admin/alert-settings") {
      if (user.role !== "admin") return send(request, response, 403, { error: "Administrator access required." });
      if (request.method === "GET") return send(request, response, 200, { ...(await getAlertSettings()), emailConfigured: isEmailConfigured() });
      if (request.method === "PATCH") {
        const input = await readJson(request);
        const settings = await updateAlertSettings(input.alertEmail, user.id);
        await logActivity(user.id, "alert_email_updated", { alertEmail: settings.alertEmail });
        return send(request, response, 200, { ...settings, emailConfigured: isEmailConfigured() });
      }
    }
    if (request.method === "GET" && url.pathname === "/api/activity") {
      const requestedUserId = user.role === "admin" ? url.searchParams.get("userId") : user.id;
      return send(request, response, 200, { activity: await listActivity(url.searchParams.get("limit"), requestedUserId || null) });
    }
    if (request.method === "GET" && url.pathname === "/api/iocs") return send(request, response, 200, { iocs: await listIocs(user.role !== "admin") });
    if (request.method === "POST" && url.pathname === "/api/iocs") {
      const input = await readJson(request);
      if (!input.indicator || !["url", "domain", "ip"].includes(input.indicatorType)) return send(request, response, 400, { error: "indicator and a valid indicatorType are required" });
      const ioc = await addIoc({ ...input, active: user.role === "admin", confidence: user.role === "admin" ? (input.confidence ?? 100) : 80, submittedByUserId: user.id });
      const pendingReview = user.role !== "admin" && !ioc.active;
      const alreadyActive = user.role !== "admin" && Boolean(ioc.active);
      await logActivity(user.id, alreadyActive ? "indicator_duplicate" : pendingReview ? "indicator_submitted" : "indicator_added", { indicatorType: input.indicatorType, indicator: input.indicator });
      return send(request, response, 201, { ioc, pendingReview, alreadyActive });
    }
    if (request.method === "PATCH" && url.pathname.startsWith("/api/iocs/")) {
      if (user.role !== "admin") return send(request, response, 403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/iocs/".length));
      if (!id || id.includes("/")) return send(request, response, 404, { error: "Threat indicator not found." });
      const input = await readJson(request);
      if (!["approve", "reject"].includes(input.action)) return send(request, response, 400, { error: "action must be approve or reject" });
      const ioc = await reviewIoc(id, input.action);
      if (!ioc) return send(request, response, 404, { error: "Threat indicator not found." });
      await logActivity(user.id, input.action === "approve" ? "indicator_approved" : "indicator_rejected", { indicatorType: ioc.indicator_type, indicator: ioc.indicator });
      return send(request, response, 200, { action: input.action, ioc });
    }
    if (request.method === "DELETE" && url.pathname.startsWith("/api/iocs/")) {
      if (user.role !== "admin") return send(request, response, 403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/iocs/".length));
      if (!id || id.includes("/")) return send(request, response, 404, { error: "Threat indicator not found." });
      const ioc = await deleteIoc(id);
      if (!ioc) return send(request, response, 404, { error: "Threat indicator not found." });
      await logActivity(user.id, "indicator_deleted", { indicatorType: ioc.indicator_type, indicator: ioc.indicator });
      return send(request, response, 200, { deleted: true, ioc });
    }
    if (request.method === "POST" && url.pathname === "/api/analyze") {
      const input = await readJson(request);
      if (!input.payload) return send(request, response, 400, { error: "payload is required" });
      if (input.expectedLabel && !["Safe", "Suspicious", "Malicious"].includes(input.expectedLabel)) return send(request, response, 400, { error: "expectedLabel must be Safe, Suspicious, or Malicious" });
      const analysis = await analyzePayload(input.payload, {
        resolveRedirects: input.resolveRedirects !== false,
        lookupIocs: findIocMatches,
      });
      const scan = await saveScan(analysis, { ...input, userId: user.id });
      await logActivity(user.id, "qr_scanned", { scanId: scan.id, classification: scan.classification, riskScore: scan.riskScore, source: scan.source });
      const threatReport = await reportRiskyScan({ scan, user, addIoc, listIocs, getAlertSettings });
      if (threatReport.required) await logActivity(user.id, "threat_report_queued", { scanId: scan.id, classification: scan.classification, emailStatus: threatReport.emailStatus, queuedIndicators: threatReport.queuedIndicators.length });
      return send(request, response, 201, { ...scan, threatReport });
    }
    return send(request, response, 404, { error: "Not found" });
  } catch (error) {
    const message = error?.message || "Unexpected server error";
    const status = /already registered/i.test(message)
      ? 409
      : /required|limit|JSON|Payload|Username|Password|Gmail|email|credential|authentication|verification|expired|account is|deactivated|archived|account status|Administrator accounts/i.test(message)
        ? 400
        : 500;
    return send(request, response, status, { error: message });
  }
});

server.listen(port, "0.0.0.0", () => {
  console.log(`QRBased Sentinel API ready on http://localhost:${port}`);
});
