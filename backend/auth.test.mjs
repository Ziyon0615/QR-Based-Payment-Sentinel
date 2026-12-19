import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

async function startApi({ brokenEmailCapture = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), "qr-sentinel-auth-"));
  const port = 18000 + Math.floor(Math.random() * 1000);
  const emailCapturePath = brokenEmailCapture ? directory : join(directory, "emails.jsonl");
  const child = spawn(process.execPath, ["backend/server.mjs"], {
    cwd: process.cwd(),
    env: { ...process.env, NODE_ENV: "test", PORT: String(port), DATABASE_PATH: join(directory, "test.db"), EMAIL_TEST_CAPTURE_PATH: emailCapturePath, PUBLIC_APP_URL: "http://localhost:3000" },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`API exited before startup with code ${child.exitCode}.`);
    try {
      const response = await fetch(`${baseUrl}/api/health`);
      if (response.ok) return { baseUrl, child, directory, emailCapturePath };
    } catch { /* API is still starting. */ }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  child.kill();
  await rm(directory, { recursive: true, force: true });
  throw new Error("API did not start in time.");
}

test("rejects registration and removes the pending account when verification delivery fails", async (context) => {
  const api = await startApi({ brokenEmailCapture: true });
  context.after(async () => {
    api.child.kill();
    await new Promise((resolve) => api.child.once("exit", resolve));
    await rm(api.directory, { recursive: true, force: true });
  });

  async function attemptRegistration() {
    return fetch(`${api.baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "delivery-test@gmail.com", password: "secure-pass-123" }),
    });
  }

  const failedRegistration = await attemptRegistration();
  assert.equal(failedRegistration.status, 503);
  assert.match((await failedRegistration.json()).error, /verification email could not be delivered/i);

  const retry = await attemptRegistration();
  assert.equal(retry.status, 503, "the failed account should be removed so the same email can retry");
});

test("supports a single-use password reset link", async (context) => {
  const api = await startApi();
  context.after(async () => {
    api.child.kill();
    await new Promise((resolve) => api.child.once("exit", resolve));
    await rm(api.directory, { recursive: true, force: true });
  });

  const registration = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "reset-user@example.com", password: "old-password-123" }),
  });
  assert.equal(registration.status, 202);

  let messages = (await readFile(api.emailCapturePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const verificationUrl = messages.find((message) => message.to === "reset-user@example.com")?.text.match(/https?:\/\/\S+/)?.[0];
  assert.ok(verificationUrl);
  const verification = await fetch(`${api.baseUrl}/api/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: new URL(verificationUrl).searchParams.get("verify") }),
  });
  assert.equal(verification.status, 200);

  const requestReset = await fetch(`${api.baseUrl}/api/auth/forgot-password`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "RESET-USER@example.com" }),
  });
  assert.equal(requestReset.status, 200);

  messages = (await readFile(api.emailCapturePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const resetUrl = messages.findLast((message) => message.to === "reset-user@example.com")?.text.match(/https?:\/\/\S+/)?.[0];
  assert.ok(resetUrl);
  const resetToken = new URL(resetUrl).searchParams.get("reset");
  assert.ok(resetToken);

  const reset = await fetch(`${api.baseUrl}/api/auth/reset-password`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: resetToken, password: "new-password-456" }),
  });
  assert.equal(reset.status, 200);

  const reused = await fetch(`${api.baseUrl}/api/auth/reset-password`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: resetToken, password: "another-password-789" }),
  });
  assert.equal(reused.status, 400);

  const oldLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "reset-user@example.com", password: "old-password-123" }),
  });
  assert.equal(oldLogin.status, 401);

  const newLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "reset-user@example.com", password: "new-password-456" }),
  });
  assert.equal(newLogin.status, 200);
});

test("protects application data and supports login, registration, and logout", async (context) => {
  const api = await startApi();
  context.after(async () => {
    api.child.kill();
    await new Promise((resolve) => api.child.once("exit", resolve));
    await rm(api.directory, { recursive: true, force: true });
  });

  const unauthenticated = await fetch(`${api.baseUrl}/api/scans`);
  assert.equal(unauthenticated.status, 401);

  const wrongPassword = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "qradmin", password: "wrong-password" }),
  });
  assert.equal(wrongPassword.status, 401);

  const login = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "qradmin", password: "qradmin123" }),
  });
  assert.equal(login.status, 200);
  assert.equal((await login.json()).user.role, "admin");
  const adminCookie = login.headers.get("set-cookie")?.split(";", 1)[0];
  assert.ok(adminCookie);

  const authorized = await fetch(`${api.baseUrl}/api/scans`, { headers: { cookie: adminCookie } });
  assert.equal(authorized.status, 200);

  const savedAlertSettings = await fetch(`${api.baseUrl}/api/admin/alert-settings`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ alertEmail: "dict-test@example.com" }),
  });
  assert.equal(savedAlertSettings.status, 200);
  assert.equal((await savedAlertSettings.json()).alertEmail, "dict-test@example.com");

  const adminIndicator = await fetch(`${api.baseUrl}/api/iocs`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ indicator: "admin-confirmed.example", indicatorType: "domain", severity: "high", source: "Administrator entry" }),
  });
  assert.equal(adminIndicator.status, 201);
  const adminIndicatorBody = await adminIndicator.json();
  assert.equal(Boolean(adminIndicatorBody.ioc.active), true);
  assert.equal(adminIndicatorBody.ioc.confidence, 100);
  assert.equal(adminIndicatorBody.ioc.contributor_username, "qradmin");

  const registration = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "new_user@example.com", password: "secure-pass-123" }),
  });
  assert.equal(registration.status, 202);
  const registrationBody = await registration.json();
  assert.equal(registrationBody.verificationRequired, true);
  assert.equal(registrationBody.registrationPending, true);
  assert.equal(registrationBody.emailSent, true);
  assert.equal(registration.headers.get("set-cookie"), null);

  const unverifiedLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "NEW_USER@example.com", password: "secure-pass-123" }),
  });
  assert.equal(unverifiedLogin.status, 400);

  const messages = (await readFile(api.emailCapturePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  const verificationMessage = messages.find((message) => message.to === "new_user@example.com");
  assert.ok(verificationMessage);
  const verificationUrl = verificationMessage.text.match(/https?:\/\/\S+/)?.[0];
  assert.ok(verificationUrl);
  const verificationToken = new URL(verificationUrl).searchParams.get("verify");
  assert.ok(verificationToken);

  const verification = await fetch(`${api.baseUrl}/api/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: verificationToken }),
  });
  assert.equal(verification.status, 200);
  const verificationBody = await verification.json();
  assert.equal(verificationBody.user.role, "user");
  assert.equal(verificationBody.user.username, "new_user");
  assert.equal(verificationBody.user.emailVerified, true);
  registrationBody.user = verificationBody.user;
  const userCookie = verification.headers.get("set-cookie")?.split(";", 1)[0];
  assert.ok(userCookie);

  const reusedVerification = await fetch(`${api.baseUrl}/api/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: verificationToken }),
  });
  assert.equal(reusedVerification.status, 400);

  const emailLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "NEW_USER@example.com", password: "secure-pass-123" }),
  });
  assert.equal(emailLogin.status, 200);
  assert.equal((await emailLogin.json()).user.id, registrationBody.user.id);

  const userScan = await fetch(`${api.baseUrl}/api/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ payload: "https://pay.example.com/checkout?amount=100", resolveRedirects: false, source: "test" }),
  });
  assert.equal(userScan.status, 201);

  const userScans = await fetch(`${api.baseUrl}/api/scans`, { headers: { cookie: userCookie } });
  assert.equal(userScans.status, 200);
  const userScansBody = await userScans.json();
  assert.equal(userScansBody.scans.length, 1);
  assert.equal(userScansBody.scans[0].userId, registrationBody.user.id);

  const userStats = await fetch(`${api.baseUrl}/api/stats`, { headers: { cookie: userCookie } });
  assert.equal(userStats.status, 200);
  const userStatsBody = await userStats.json();
  assert.equal(userStatsBody.total, 1);
  assert.equal(userStatsBody.admin, undefined);

  const userActivity = await fetch(`${api.baseUrl}/api/activity`, { headers: { cookie: userCookie } });
  assert.equal(userActivity.status, 200);
  const userActivityBody = await userActivity.json();
  assert.ok(userActivityBody.activity.some((item) => item.action === "qr_scanned"));
  assert.ok(userActivityBody.activity.every((item) => item.userId === registrationBody.user.id));

  const forbiddenUsers = await fetch(`${api.baseUrl}/api/users`, { headers: { cookie: userCookie } });
  assert.equal(forbiddenUsers.status, 403);

  const adminScans = await fetch(`${api.baseUrl}/api/scans`, { headers: { cookie: adminCookie } });
  assert.equal(adminScans.status, 200);
  assert.ok((await adminScans.json()).scans.some((scan) => scan.username === "new_user"));

  const adminStats = await fetch(`${api.baseUrl}/api/stats`, { headers: { cookie: adminCookie } });
  assert.equal(adminStats.status, 200);
  const adminStatsBody = await adminStats.json();
  assert.equal(adminStatsBody.total, 1);
  assert.equal(adminStatsBody.admin.totalUsers, 1);

  const users = await fetch(`${api.baseUrl}/api/users`, { headers: { cookie: adminCookie } });
  assert.equal(users.status, 200);
  assert.ok((await users.json()).users.some((item) => item.username === "new_user" && item.scanCount === 1));

  const selectedUserActivity = await fetch(`${api.baseUrl}/api/activity?userId=${registrationBody.user.id}`, { headers: { cookie: adminCookie } });
  assert.equal(selectedUserActivity.status, 200);
  assert.ok((await selectedUserActivity.json()).activity.every((item) => item.userId === registrationBody.user.id));

  const userIndicator = await fetch(`${api.baseUrl}/api/iocs`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ indicator: "reported.example", indicatorType: "domain", severity: "high", confidence: 100, source: "User report" }),
  });
  assert.equal(userIndicator.status, 201);
  const userIndicatorBody = await userIndicator.json();
  assert.equal(userIndicatorBody.ioc.indicator, "reported.example");
  assert.equal(userIndicatorBody.pendingReview, true);
  assert.equal(Boolean(userIndicatorBody.ioc.active), false);
  assert.equal(userIndicatorBody.ioc.confidence, 80);
  assert.equal(userIndicatorBody.ioc.contributor_username, "new_user");

  const activityAfterIndicator = await fetch(`${api.baseUrl}/api/activity`, { headers: { cookie: userCookie } });
  assert.equal(activityAfterIndicator.status, 200);
  assert.ok((await activityAfterIndicator.json()).activity.some((item) => item.action === "indicator_submitted"));

  const userIndicatorsBeforeApproval = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: userCookie } });
  assert.equal(userIndicatorsBeforeApproval.status, 200);
  assert.ok(!(await userIndicatorsBeforeApproval.json()).iocs.some((item) => item.id === userIndicatorBody.ioc.id));

  const scanBeforeApproval = await fetch(`${api.baseUrl}/api/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ payload: "https://reported.example/pay", resolveRedirects: false, source: "test" }),
  });
  assert.equal(scanBeforeApproval.status, 201);
  assert.ok(!(await scanBeforeApproval.json()).indicators.some((item) => item.category === "Threat intelligence"));

  const adminPendingIndicators = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: adminCookie } });
  assert.equal(adminPendingIndicators.status, 200);
  assert.ok((await adminPendingIndicators.json()).iocs.some((item) => item.id === userIndicatorBody.ioc.id && !item.active && item.contributor_username === "new_user"));

  const forbiddenReview = await fetch(`${api.baseUrl}/api/iocs/${userIndicatorBody.ioc.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(forbiddenReview.status, 403);

  const adminApproval = await fetch(`${api.baseUrl}/api/iocs/${userIndicatorBody.ioc.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(adminApproval.status, 200);
  assert.equal(Boolean((await adminApproval.json()).ioc.active), true);

  const userIndicatorsAfterApproval = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: userCookie } });
  assert.equal(userIndicatorsAfterApproval.status, 200);
  assert.ok((await userIndicatorsAfterApproval.json()).iocs.some((item) => item.id === userIndicatorBody.ioc.id && item.contributor_username === "new_user"));

  const scanAfterApproval = await fetch(`${api.baseUrl}/api/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ payload: "https://reported.example/pay", resolveRedirects: false, source: "test" }),
  });
  assert.equal(scanAfterApproval.status, 201);
  const scanAfterApprovalBody = await scanAfterApproval.json();
  assert.ok(scanAfterApprovalBody.indicators.some((item) => item.category === "Threat intelligence"));
  assert.equal(scanAfterApprovalBody.threatReport.emailSent, true);
  const capturedAfterAlert = (await readFile(api.emailCapturePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
  assert.ok(capturedAfterAlert.some((message) => message.to === "dict-test@example.com" && message.subject.includes("QR Sentinel")));

  const attemptedApprovedOverwrite = await fetch(`${api.baseUrl}/api/iocs`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ indicator: "reported.example", indicatorType: "domain", severity: "medium", source: "Untrusted overwrite" }),
  });
  assert.equal(attemptedApprovedOverwrite.status, 201);
  assert.equal((await attemptedApprovedOverwrite.json()).alreadyActive, true);

  const protectedApprovedIndicators = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: adminCookie } });
  assert.equal(protectedApprovedIndicators.status, 200);
  const protectedApprovedIndicator = (await protectedApprovedIndicators.json()).iocs.find((item) => item.id === userIndicatorBody.ioc.id);
  assert.equal(protectedApprovedIndicator.severity, "high");
  assert.equal(protectedApprovedIndicator.source, "User report");
  assert.equal(protectedApprovedIndicator.contributor_username, "new_user");

  const forbiddenDelete = await fetch(`${api.baseUrl}/api/iocs/${userIndicatorBody.ioc.id}`, {
    method: "DELETE",
    headers: { cookie: userCookie },
  });
  assert.equal(forbiddenDelete.status, 403);

  const adminDelete = await fetch(`${api.baseUrl}/api/iocs/${userIndicatorBody.ioc.id}`, {
    method: "DELETE",
    headers: { cookie: adminCookie },
  });
  assert.equal(adminDelete.status, 200);
  assert.equal((await adminDelete.json()).ioc.id, userIndicatorBody.ioc.id);

  const indicatorsAfterDelete = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: adminCookie } });
  assert.equal(indicatorsAfterDelete.status, 200);
  assert.ok(!(await indicatorsAfterDelete.json()).iocs.some((item) => item.id === userIndicatorBody.ioc.id));

  const activityAfterDelete = await fetch(`${api.baseUrl}/api/activity`, { headers: { cookie: adminCookie } });
  assert.equal(activityAfterDelete.status, 200);
  const activityAfterDeleteBody = await activityAfterDelete.json();
  assert.ok(activityAfterDeleteBody.activity.some((item) => item.action === "indicator_approved"));
  assert.ok(activityAfterDeleteBody.activity.some((item) => item.action === "indicator_deleted"));

  const rejectedIndicator = await fetch(`${api.baseUrl}/api/iocs`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ indicator: "not-a-threat.example", indicatorType: "domain", severity: "medium", source: "User report" }),
  });
  assert.equal(rejectedIndicator.status, 201);
  const rejectedIndicatorBody = await rejectedIndicator.json();

  const adminRejection = await fetch(`${api.baseUrl}/api/iocs/${rejectedIndicatorBody.ioc.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "reject" }),
  });
  assert.equal(adminRejection.status, 200);

  const indicatorsAfterRejection = await fetch(`${api.baseUrl}/api/iocs`, { headers: { cookie: adminCookie } });
  assert.equal(indicatorsAfterRejection.status, 200);
  assert.ok(!(await indicatorsAfterRejection.json()).iocs.some((item) => item.id === rejectedIndicatorBody.ioc.id));

  const duplicate = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "new_user", email: "another@gmail.com", password: "secure-pass-123" }),
  });
  assert.equal(duplicate.status, 409);

  const duplicateEmail = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "different_user", email: "NEW_USER@example.com", password: "secure-pass-123" }),
  });
  assert.equal(duplicateEmail.status, 409);

  const numericUsername = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "123456", email: "numbers@gmail.com", password: "secure-pass-123" }),
  });
  assert.equal(numericUsername.status, 400);

  const nonGmailAddress = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "valid_user", email: "user@example.com", password: "secure-pass-123" }),
  });
  assert.equal(nonGmailAddress.status, 202);

  const statsWithPendingRegistration = await fetch(`${api.baseUrl}/api/stats`, { headers: { cookie: adminCookie } });
  assert.equal(statsWithPendingRegistration.status, 200);
  const statsWithPendingRegistrationBody = await statsWithPendingRegistration.json();
  assert.equal(statsWithPendingRegistrationBody.admin.totalUsers, 1);
  assert.equal(statsWithPendingRegistrationBody.admin.pendingUsers, 1);

  const invalidUsernameCharacters = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "invalid user!", email: "valid@gmail.com", password: "secure-pass-123" }),
  });
  assert.equal(invalidUsernameCharacters.status, 400);

  const shortPassword = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "valid_user", email: "valid@gmail.com", password: "short" }),
  });
  assert.equal(shortPassword.status, 400);

  const missingEmail = await fetch(`${api.baseUrl}/api/auth/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "valid_user", password: "secure-pass-123" }),
  });
  assert.equal(missingEmail.status, 400);

  const forbiddenUserManagement = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: userCookie },
    body: JSON.stringify({ action: "deactivate" }),
  });
  assert.equal(forbiddenUserManagement.status, 403);

  const deactivation = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "deactivate" }),
  });
  assert.equal(deactivation.status, 200);
  assert.equal((await deactivation.json()).user.accountStatus, "deactivated");
  const revokedSession = await fetch(`${api.baseUrl}/api/scans`, { headers: { cookie: userCookie } });
  assert.equal(revokedSession.status, 401);
  const deactivatedLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "new_user@example.com", password: "secure-pass-123" }),
  });
  assert.equal(deactivatedLogin.status, 400);

  const activation = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "activate" }),
  });
  assert.equal(activation.status, 200);
  assert.equal((await activation.json()).user.accountStatus, "active");

  const archive = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "archive" }),
  });
  assert.equal(archive.status, 200);
  assert.equal((await archive.json()).user.accountStatus, "archived");
  const archivedLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "new_user@example.com", password: "secure-pass-123" }),
  });
  assert.equal(archivedLogin.status, 400);

  const restore = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "restore" }),
  });
  assert.equal(restore.status, 200);
  assert.equal((await restore.json()).user.accountStatus, "active");

  const wrongAdminPasswordDelete = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "DELETE",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ password: "wrong-password" }),
  });
  assert.equal(wrongAdminPasswordDelete.status, 401);

  const deleteAccount = await fetch(`${api.baseUrl}/api/users/${registrationBody.user.id}`, {
    method: "DELETE",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ password: "qradmin123" }),
  });
  assert.equal(deleteAccount.status, 200);
  assert.equal((await deleteAccount.json()).deleted, true);
  const deletedLogin = await fetch(`${api.baseUrl}/api/auth/login`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "new_user@example.com", password: "secure-pass-123" }),
  });
  assert.equal(deletedLogin.status, 401);

  const selfManagement = await fetch(`${api.baseUrl}/api/users/${(await (await fetch(`${api.baseUrl}/api/auth/me`, { headers: { cookie: adminCookie } })).json()).user.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ action: "archive" }),
  });
  assert.equal(selfManagement.status, 400);

  const logout = await fetch(`${api.baseUrl}/api/auth/logout`, {
    method: "POST",
    headers: { cookie: adminCookie },
  });
  assert.equal(logout.status, 200);
  const rejectedAfterLogout = await fetch(`${api.baseUrl}/api/scans`, { headers: { cookie: adminCookie } });
  assert.equal(rejectedAfterLogout.status, 401);
});
