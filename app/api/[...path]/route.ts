import { analyzePayload } from "../../../backend/engine.mjs";
import { isEmailConfigured } from "../../../backend/email.mjs";
import { deliverPasswordResetEmail, deliverVerificationEmail, reportRiskyScan } from "../../../backend/notifications.mjs";
import {
  addIoc,
  authenticateUser,
  createEmailVerificationToken,
  createPasswordResetToken,
  createSession,
  deleteIoc,
  deleteSession,
  deleteUserAccount,
  findIocMatches,
  getAlertSettings,
  getSessionUser,
  getStats,
  getUserForPasswordReset,
  getUserForVerificationEmail,
  listActivity,
  listIocs,
  listScans,
  listUsers,
  logActivity,
  registerUser,
  resetPassword,
  reviewIoc,
  saveScan,
  updateAlertSettings,
  updateUserStatus,
  verifyEmailToken,
} from "../../../backend/postgres-database.mjs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function json(status: number, body: unknown, extraHeaders: HeadersInit = {}) {
  return Response.json(body, { status, headers: { "cache-control": "no-store", ...extraHeaders } });
}

async function readJson(request: Request) {
  const contentLength = Number(request.headers.get("content-length") || 0);
  if (contentLength > 131072) throw new Error("Request body exceeds the 128 KB limit.");
  const text = await request.text();
  if (Buffer.byteLength(text, "utf8") > 131072) throw new Error("Request body exceeds the 128 KB limit.");
  return JSON.parse(text || "{}");
}

function cookieValue(request: Request, name: string) {
  for (const cookie of String(request.headers.get("cookie") || "").split(";")) {
    const [key, ...parts] = cookie.trim().split("=");
    if (key === name) return decodeURIComponent(parts.join("="));
  }
  return "";
}

function sessionCookie(token: string, maxAge = 12 * 60 * 60) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `qr_sentinel_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Max-Age=${maxAge}; SameSite=Lax${secure}`;
}

async function currentUser(request: Request) {
  return getSessionUser(cookieValue(request, "qr_sentinel_session"));
}

function clientAddress(request: Request) {
  return request.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
    || request.headers.get("x-real-ip")
    || "unknown";
}

function allowLoginAttempt(request: Request) {
  const address = clientAddress(request);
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

function publicAppUrl(request: Request) {
  return String(process.env.PUBLIC_APP_URL || new URL(request.url).origin).trim();
}

async function handle(request: Request) {
  const url = new URL(request.url);
  try {
    if (request.method === "GET" && url.pathname === "/api/health") {
      return json(200, { status: "ok", database: process.env.DATABASE_URL ? "postgres" : "sqlite", service: "QRBased Sentinel API" });
    }
    if (request.method === "GET" && url.pathname === "/api/auth/me") {
      const user = await currentUser(request);
      return json(user ? 200 : 401, user ? { user } : { error: "Authentication required." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/login") {
      if (!allowLoginAttempt(request)) return json(429, { error: "Too many login attempts. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await authenticateUser(input.email || input.username, input.password);
      if (!user) return json(401, { error: "Invalid email or username, or password." });
      loginAttempts.delete(clientAddress(request));
      const session = await createSession(user.id);
      await logActivity(user.id, "signed_in");
      return json(200, { user }, { "set-cookie": sessionCookie(session.token) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/register") {
      if (!allowLoginAttempt(request)) return json(429, { error: "Too many registration attempts. Try again in a few minutes." });
      if (!isEmailConfigured()) return json(503, { error: "Registration is temporarily unavailable because email verification is not configured. Please contact the administrator." });
      const input = await readJson(request);
      const user = await registerUser(input);
      const verification = await createEmailVerificationToken(user.id);
      const delivery = await deliverVerificationEmail({ user, token: verification.token, appUrl: publicAppUrl(request) });
      if (!delivery.sent) {
        await deleteUserAccount(user.id);
        console.error(`Registration email delivery failed (${delivery.reason || "unknown"}) for user ${user.id}.`);
        return json(503, { error: "Your account could not be created because the verification email could not be delivered. Please try again later or contact the administrator." });
      }
      await logActivity(user.id, "registration_pending", { emailSent: Boolean(delivery.sent) });
      return json(202, { verificationRequired: true, registrationPending: true, email: user.email, emailSent: Boolean(delivery.sent) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/verify") {
      const input = await readJson(request);
      const user = await verifyEmailToken(input.token);
      if (!user) return json(400, { error: "This verification link is invalid or has expired." });
      const session = await createSession(user.id);
      await logActivity(user.id, "email_verified");
      await logActivity(user.id, "account_created");
      return json(200, { user }, { "set-cookie": sessionCookie(session.token) });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/resend-verification") {
      if (!allowLoginAttempt(request)) return json(429, { error: "Too many verification requests. Try again in a few minutes." });
      const input = await readJson(request);
      const pendingUser = await getUserForVerificationEmail(input.email);
      let emailSent = false;
      if (pendingUser) {
        const verification = await createEmailVerificationToken(pendingUser.id);
        const delivery = await deliverVerificationEmail({ user: pendingUser, token: verification.token, appUrl: publicAppUrl(request) });
        emailSent = Boolean(delivery.sent);
        await logActivity(pendingUser.id, "verification_resent", { emailSent });
        if (!emailSent) {
          console.error(`Verification email resend failed (${delivery.reason || "unknown"}) for user ${pendingUser.id}.`);
          return json(503, { error: "The verification email could not be delivered. Please try again later or contact the administrator." });
        }
      }
      return json(200, { ok: true, deliveryConfigured: isEmailConfigured(), message: "If that unverified account exists, a new verification email has been requested." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/forgot-password") {
      if (!allowLoginAttempt(request)) return json(429, { error: "Too many password reset requests. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await getUserForPasswordReset(input.email);
      if (user) {
        const reset = await createPasswordResetToken(user.id);
        const delivery = await deliverPasswordResetEmail({ user, token: reset.token, appUrl: publicAppUrl(request) });
        await logActivity(user.id, "password_reset_requested", { emailSent: Boolean(delivery.sent) });
      }
      return json(200, { ok: true, deliveryConfigured: isEmailConfigured(), message: "If an eligible account uses that email, a reset link has been sent." });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/reset-password") {
      if (!allowLoginAttempt(request)) return json(429, { error: "Too many password reset attempts. Try again in a few minutes." });
      const input = await readJson(request);
      const user = await resetPassword(input.token, input.password);
      if (!user) return json(400, { error: "This password reset link is invalid or has expired." });
      loginAttempts.delete(clientAddress(request));
      await logActivity(user.id, "password_reset_completed");
      return json(200, { ok: true });
    }
    if (request.method === "POST" && url.pathname === "/api/auth/logout") {
      const token = cookieValue(request, "qr_sentinel_session");
      const user = await getSessionUser(token);
      if (user) await logActivity(user.id, "signed_out");
      await deleteSession(token);
      return json(200, { ok: true }, { "set-cookie": sessionCookie("", 0) });
    }

    const user = await currentUser(request);
    if (!user) return json(401, { error: "Authentication required." });
    const userScope = user.role === "admin" ? null : user.id;
    if (request.method === "GET" && url.pathname === "/api/scans") {
      const limit = url.searchParams.get("limit");
      return json(200, { scans: await listScans(limit ? Number(limit) : undefined, userScope) });
    }
    if (request.method === "GET" && url.pathname === "/api/stats") return json(200, await getStats(userScope));
    if (request.method === "GET" && url.pathname === "/api/users") {
      if (user.role !== "admin") return json(403, { error: "Administrator access required." });
      return json(200, { users: await listUsers() });
    }
    if (url.pathname.startsWith("/api/users/")) {
      if (user.role !== "admin") return json(403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/users/".length));
      if (!id || id.includes("/")) return json(404, { error: "User account not found." });
      if (id === user.id) return json(400, { error: "You cannot manage your own administrator account." });
      if (request.method === "PATCH") {
        const input = await readJson(request);
        const statusByAction: Record<string, string> = { activate: "active", deactivate: "deactivated", archive: "archived", restore: "active" };
        const status = statusByAction[input.action];
        if (!status) return json(400, { error: "action must be activate, deactivate, archive, or restore" });
        const target = await updateUserStatus(id, status);
        if (!target) return json(404, { error: "User account not found." });
        await logActivity(user.id, `user_${input.action}d`, { targetUserId: target.id, targetUsername: target.username, accountStatus: status });
        return json(200, { user: target });
      }
      if (request.method === "DELETE") {
        const input = await readJson(request);
        const confirmedAdmin = await authenticateUser(user.username, input.password);
        if (!confirmedAdmin || confirmedAdmin.id !== user.id) return json(401, { error: "Administrator password is incorrect." });
        const target = await deleteUserAccount(id);
        if (!target) return json(404, { error: "User account not found." });
        await logActivity(user.id, "user_deleted", { targetUserId: target.id, targetUsername: target.username, targetEmail: target.email });
        return json(200, { deleted: true, user: target });
      }
    }
    if (url.pathname === "/api/admin/alert-settings") {
      if (user.role !== "admin") return json(403, { error: "Administrator access required." });
      if (request.method === "GET") return json(200, { ...(await getAlertSettings()), emailConfigured: isEmailConfigured() });
      if (request.method === "PATCH") {
        const input = await readJson(request);
        const settings = await updateAlertSettings(input.alertEmail, user.id);
        await logActivity(user.id, "alert_email_updated", { alertEmail: settings.alertEmail });
        return json(200, { ...settings, emailConfigured: isEmailConfigured() });
      }
    }
    if (request.method === "GET" && url.pathname === "/api/activity") {
      const requestedUserId = user.role === "admin" ? url.searchParams.get("userId") : user.id;
      const limit = url.searchParams.get("limit");
      return json(200, { activity: await listActivity(limit ? Number(limit) : undefined, requestedUserId || null) });
    }
    if (request.method === "GET" && url.pathname === "/api/iocs") return json(200, { iocs: await listIocs(user.role !== "admin") });
    if (request.method === "POST" && url.pathname === "/api/iocs") {
      const input = await readJson(request);
      if (!input.indicator || !["url", "domain", "ip"].includes(input.indicatorType)) return json(400, { error: "indicator and a valid indicatorType are required" });
      const ioc = await addIoc({ ...input, active: user.role === "admin", confidence: user.role === "admin" ? (input.confidence ?? 100) : 80, submittedByUserId: user.id });
      const pendingReview = user.role !== "admin" && !ioc.active;
      const alreadyActive = user.role !== "admin" && Boolean(ioc.active);
      await logActivity(user.id, alreadyActive ? "indicator_duplicate" : pendingReview ? "indicator_submitted" : "indicator_added", { indicatorType: input.indicatorType, indicator: input.indicator });
      return json(201, { ioc, pendingReview, alreadyActive });
    }
    if (request.method === "PATCH" && url.pathname.startsWith("/api/iocs/")) {
      if (user.role !== "admin") return json(403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/iocs/".length));
      if (!id || id.includes("/")) return json(404, { error: "Threat indicator not found." });
      const input = await readJson(request);
      if (!["approve", "reject"].includes(input.action)) return json(400, { error: "action must be approve or reject" });
      const ioc = await reviewIoc(id, input.action);
      if (!ioc) return json(404, { error: "Threat indicator not found." });
      await logActivity(user.id, input.action === "approve" ? "indicator_approved" : "indicator_rejected", { indicatorType: ioc.indicator_type, indicator: ioc.indicator });
      return json(200, { action: input.action, ioc });
    }
    if (request.method === "DELETE" && url.pathname.startsWith("/api/iocs/")) {
      if (user.role !== "admin") return json(403, { error: "Administrator access required." });
      const id = decodeURIComponent(url.pathname.slice("/api/iocs/".length));
      if (!id || id.includes("/")) return json(404, { error: "Threat indicator not found." });
      const ioc = await deleteIoc(id);
      if (!ioc) return json(404, { error: "Threat indicator not found." });
      await logActivity(user.id, "indicator_deleted", { indicatorType: ioc.indicator_type, indicator: ioc.indicator });
      return json(200, { deleted: true, ioc });
    }
    if (request.method === "POST" && url.pathname === "/api/analyze") {
      const input = await readJson(request);
      if (!input.payload) return json(400, { error: "payload is required" });
      if (input.expectedLabel && !["Safe", "Suspicious", "Malicious"].includes(input.expectedLabel)) return json(400, { error: "expectedLabel must be Safe, Suspicious, or Malicious" });
      const analysis = await analyzePayload(input.payload, {
        resolveRedirects: input.resolveRedirects !== false,
        lookupIocs: findIocMatches,
      });
      const scan = await saveScan(analysis, { ...input, userId: user.id });
      await logActivity(user.id, "qr_scanned", { scanId: scan.id, classification: scan.classification, riskScore: scan.riskScore, source: scan.source });
      const threatReport = await reportRiskyScan({ scan, user, addIoc, listIocs, getAlertSettings });
      if (threatReport.required) await logActivity(user.id, "threat_report_queued", { scanId: scan.id, classification: scan.classification, emailStatus: threatReport.emailStatus, queuedIndicators: threatReport.queuedIndicators.length });
      return json(201, { ...scan, threatReport });
    }
    return json(404, { error: "Not found" });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected server error";
    const status = /already registered|duplicate key/i.test(message)
      ? 409
      : /required|limit|JSON|Payload|Username|Password|Gmail|email|credential|authentication|verification|expired|account is|deactivated|archived|account status|Administrator accounts/i.test(message)
        ? 400
        : 500;
    return json(status, { error: message });
  }
}

export const GET = handle;
export const POST = handle;
export const PATCH = handle;
export const DELETE = handle;

export function OPTIONS() {
  return new Response(null, { status: 204, headers: { allow: "GET, POST, PATCH, DELETE, OPTIONS" } });
}
