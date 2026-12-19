import pg from "pg";
import { attachDatabasePool } from "@vercel/functions";
import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";

const { Pool } = pg;
const globalKey = Symbol.for("qr-sentinel.postgres-pool");
const globalStore = globalThis;

if (!globalStore[globalKey]) {
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 10,
    idleTimeoutMillis: 20_000,
    connectionTimeoutMillis: 10_000,
  });
  if (process.env.VERCEL) attachDatabasePool(pool);
  globalStore[globalKey] = pool;
}

const pool = globalStore[globalKey];

function passwordHash(password, salt) {
  return scryptSync(password, salt, 64).toString("hex");
}

function publicUser(row) {
  return row ? {
    id: row.id,
    username: row.username,
    email: row.email,
    role: row.role,
    emailVerified: Boolean(row.email_verified_at),
    accountStatus: row.account_status || "active",
    createdAt: new Date(row.created_at).toISOString(),
  } : null;
}

function jsonValue(value, fallback) {
  if (value === null || value === undefined) return fallback;
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function hydrateScan(row) {
  const recommendation = row.classification === "Safe"
    ? "No high-risk indicators were detected. Verify the merchant and amount before continuing."
    : row.classification === "Suspicious"
      ? "Pause and verify the merchant or destination through an independent channel."
      : "Do not open the destination or proceed with payment. Report the QR code to the merchant or provider.";
  return {
    ...row,
    indicators: jsonValue(row.indicators_json, []),
    observables: jsonValue(row.observables_json, {}),
    paymentContext: jsonValue(row.payment_context_json, null),
    redirectChain: jsonValue(row.redirect_chain_json, []),
    riskScore: row.risk_score,
    payloadPreview: row.payload_preview,
    payloadType: row.payload_type,
    normalizedUrl: row.normalized_url,
    latencyMs: Number(row.latency_ms),
    createdAt: new Date(row.created_at).toISOString(),
    expectedLabel: row.expected_label,
    userId: row.user_id,
    recommendation,
  };
}
export async function registerUser(input) {
  const email = String(input.email || "").trim().toLowerCase();
  const requestedUsername = String(input.username || "").trim();
  const username = requestedUsername || await availableUsername(pool, email);
  const password = String(input.password || "");
  if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) throw new Error("Username must be 3 to 32 letters, numbers, dots, dashes, or underscores.");
  if (!/[a-zA-Z]/.test(username)) throw new Error("Username cannot contain numbers only. Add at least one letter.");
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Enter a valid email address.");
  if (password.length < 8 || password.length > 128) throw new Error("Password must be between 8 and 128 characters.");

  const existing = await pool.query(
    "SELECT username, email FROM users WHERE lower(username) = lower($1) OR lower(email) = lower($2) LIMIT 1",
    [username, email],
  );
  if (existing.rows.some((row) => row.username.toLowerCase() === username.toLowerCase())) throw new Error("Username is already registered.");
  if (existing.rows.some((row) => row.email?.toLowerCase() === email)) throw new Error("Email address is already registered.");

  const salt = randomBytes(16).toString("hex");
  const user = { id: randomUUID(), username, email, role: "user", emailVerified: false, accountStatus: "active", createdAt: new Date().toISOString() };
  await pool.query(
    "INSERT INTO users (id, username, email, password_hash, password_salt, role, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    [user.id, user.username, user.email, passwordHash(password, salt), salt, user.role, user.createdAt],
  );
  return user;
}

export async function authenticateUser(identifierInput, passwordInput) {
  const identifier = String(identifierInput || "").trim();
  const password = String(passwordInput || "");
  const result = await pool.query("SELECT * FROM users WHERE lower(username) = lower($1) OR lower(email) = lower($1) LIMIT 1", [identifier]);
  const row = result.rows[0];
  if (!row) return null;
  const supplied = Buffer.from(passwordHash(password, row.password_salt), "hex");
  const stored = Buffer.from(row.password_hash, "hex");
  if (supplied.length !== stored.length || !timingSafeEqual(supplied, stored)) return null;
  if ((row.account_status || "active") !== "active") throw new Error(`This account is ${row.account_status}. Contact an administrator.`);
  if (!row.email_verified_at) throw new Error("Verify your email address before signing in.");
  return publicUser(row);
}

export async function createEmailVerificationToken(userId) {
  await pool.query("DELETE FROM email_verification_tokens WHERE user_id = $1 OR expires_at <= NOW()", [userId]);
  const token = randomBytes(32).toString("hex");
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + 30 * 60 * 1000);
  await pool.query(
    "INSERT INTO email_verification_tokens (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    [tokenHash, userId, createdAt, expiresAt],
  );
  return { token, expiresAt };
}

export async function getUserForVerificationEmail(emailInput) {
  const email = String(emailInput || "").trim().toLowerCase();
  const result = await pool.query("SELECT * FROM users WHERE lower(email) = lower($1) AND email_verified_at IS NULL LIMIT 1", [email]);
  return publicUser(result.rows[0]);
}

export async function verifyEmailToken(token) {
  const tokenHash = createHash("sha256").update(String(token || "")).digest("hex");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(`
      SELECT users.* FROM email_verification_tokens
      JOIN users ON users.id = email_verification_tokens.user_id
      WHERE email_verification_tokens.token_hash = $1 AND email_verification_tokens.expires_at > NOW()
      LIMIT 1 FOR UPDATE OF email_verification_tokens
    `, [tokenHash]);
    const row = result.rows[0];
    if (!row) {
      await client.query("ROLLBACK");
      return null;
    }
    const verified = await client.query("UPDATE users SET email_verified_at = NOW() WHERE id = $1 RETURNING *", [row.id]);
    await client.query("DELETE FROM email_verification_tokens WHERE user_id = $1", [row.id]);
    await client.query("COMMIT");
    return publicUser(verified.rows[0]);
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function getUserForPasswordReset(emailInput) {
  const email = String(emailInput || "").trim().toLowerCase();
  const result = await pool.query("SELECT * FROM users WHERE lower(email) = lower($1) AND email_verified_at IS NOT NULL AND account_status = 'active' LIMIT 1", [email]);
  return publicUser(result.rows[0]);
}

export async function createPasswordResetToken(userId) {
  await pool.query("DELETE FROM password_reset_tokens WHERE user_id = $1 OR expires_at <= NOW()", [userId]);
  const token = randomBytes(32).toString("hex");
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + 30 * 60 * 1000);
  await pool.query(
    "INSERT INTO password_reset_tokens (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    [tokenHash, userId, createdAt, expiresAt],
  );
  return { token, expiresAt };
}

export async function resetPassword(token, passwordInput) {
  const password = String(passwordInput || "");
  if (password.length < 8 || password.length > 128) throw new Error("Password must be between 8 and 128 characters.");
  const tokenHash = createHash("sha256").update(String(token || "")).digest("hex");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(`
      SELECT users.* FROM password_reset_tokens
      JOIN users ON users.id = password_reset_tokens.user_id
      WHERE password_reset_tokens.token_hash = $1 AND password_reset_tokens.expires_at > NOW()
        AND users.account_status = 'active'
      LIMIT 1 FOR UPDATE OF password_reset_tokens
    `, [tokenHash]);
    const row = result.rows[0];
    if (!row) {
      await client.query("ROLLBACK");
      return null;
    }
    const salt = randomBytes(16).toString("hex");
    await client.query("UPDATE users SET password_hash = $1, password_salt = $2 WHERE id = $3", [passwordHash(password, salt), salt, row.id]);
    await client.query("DELETE FROM password_reset_tokens WHERE user_id = $1", [row.id]);
    await client.query("DELETE FROM sessions WHERE user_id = $1", [row.id]);
    await client.query("COMMIT");
    return publicUser(row);
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function availableUsername(client, email) {
  let base = email.split("@", 1)[0].replace(/[^a-zA-Z0-9_.-]/g, "").slice(0, 24);
  if (!/[a-zA-Z]/.test(base)) base = "sentineluser";
  if (base.length < 3) base = `${base}user`.slice(0, 24);
  let candidate = base;
  for (let suffix = 1; ; suffix += 1) {
    const existing = await client.query("SELECT id FROM users WHERE lower(username) = lower($1) LIMIT 1", [candidate]);
    if (!existing.rowCount) return candidate;
    candidate = `${base.slice(0, 27)}_${suffix}`.slice(0, 32);
  }
}

export async function createSession(userId) {
  const account = await pool.query("SELECT account_status FROM users WHERE id = $1 LIMIT 1", [userId]);
  if (!account.rows[0] || account.rows[0].account_status !== "active") throw new Error("This account is not active. Contact an administrator.");
  await pool.query("DELETE FROM sessions WHERE expires_at <= NOW()");
  const token = randomBytes(32).toString("hex");
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + 12 * 60 * 60 * 1000);
  await pool.query(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    [tokenHash, userId, createdAt, expiresAt],
  );
  return { token, expiresAt };
}

export async function getSessionUser(token) {
  if (!token) return null;
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const result = await pool.query(`
    SELECT users.* FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = $1 AND sessions.expires_at > NOW() AND users.account_status = 'active'
    LIMIT 1
  `, [tokenHash]);
  return publicUser(result.rows[0]);
}

export async function deleteSession(token) {
  if (!token) return;
  const tokenHash = createHash("sha256").update(token).digest("hex");
  await pool.query("DELETE FROM sessions WHERE token_hash = $1", [tokenHash]);
}

export async function findIocMatches({ urls = [], domains = [], ips = [] }) {
  const candidates = [
    ...urls.map((value) => ["url", value]),
    ...domains.map((value) => ["domain", value]),
    ...ips.map((value) => ["ip", value]),
  ];
  if (!candidates.length) return [];
  const values = [];
  const placeholders = candidates.map(([type, value], index) => {
    values.push(type, value);
    const offset = index * 2;
    return `(indicator_type = $${offset + 1} AND lower(indicator) = lower($${offset + 2}))`;
  });
  const result = await pool.query(`
    SELECT * FROM iocs
    WHERE active = TRUE AND (expires_at IS NULL OR expires_at > NOW())
      AND (${placeholders.join(" OR ")})
  `, values);
  return result.rows;
}

export async function saveScan(result, input) {
  const id = randomUUID();
  const createdAt = new Date().toISOString();
  await pool.query(`
    INSERT INTO scans (
      id, created_at, payload_hash, payload_preview, payload_type,
      normalized_url, domain, risk_score, classification, indicators_json,
      observables_json, payment_context_json, redirect_chain_json, latency_ms,
      source, expected_label, user_id
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, $12::jsonb, $13::jsonb, $14, $15, $16, $17)
  `, [
    id, createdAt, result.payloadHash, result.payloadPreview, result.payloadType,
    result.normalizedUrl || null, result.domain || null, result.riskScore,
    result.classification, JSON.stringify(result.indicators), JSON.stringify(result.observables),
    JSON.stringify(result.paymentContext), JSON.stringify(result.redirectChain), result.latencyMs,
    input.source || "manual", input.expectedLabel || null, input.userId || null,
  ]);
  return { ...result, id, createdAt, source: input.source || "manual", expectedLabel: input.expectedLabel || null, userId: input.userId || null };
}

export async function listScans(limit = 30, userId = null) {
  const safeLimit = Math.min(Math.max(Number(limit) || 30, 1), 200);
  const result = userId
    ? await pool.query(`SELECT scans.*, users.username FROM scans LEFT JOIN users ON users.id = scans.user_id WHERE scans.user_id = $1 ORDER BY scans.created_at DESC LIMIT $2`, [userId, safeLimit])
    : await pool.query(`SELECT scans.*, users.username FROM scans LEFT JOIN users ON users.id = scans.user_id ORDER BY scans.created_at DESC LIMIT $1`, [safeLimit]);
  return result.rows.map(hydrateScan);
}

export async function listIocs(activeOnly = false) {
  const result = await pool.query(`
    SELECT iocs.*, users.username contributor_username
    FROM iocs LEFT JOIN users ON users.id = iocs.submitted_by_user_id
    ${activeOnly ? "WHERE iocs.active = TRUE" : ""}
    ORDER BY iocs.last_seen DESC, iocs.indicator ASC
  `);
  return result.rows;
}

export async function addIoc(input) {
  const timestamp = new Date().toISOString();
  const id = randomUUID();
  const result = await pool.query(`
    INSERT INTO iocs (id, indicator, indicator_type, severity, confidence, source, notes, active, first_seen, last_seen, expires_at, submitted_by_user_id)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11)
    ON CONFLICT (indicator_type, (lower(indicator))) DO UPDATE SET
      severity = CASE WHEN iocs.active AND NOT EXCLUDED.active THEN iocs.severity ELSE EXCLUDED.severity END,
      confidence = CASE WHEN iocs.active AND NOT EXCLUDED.active THEN iocs.confidence ELSE EXCLUDED.confidence END,
      source = CASE WHEN iocs.active AND NOT EXCLUDED.active THEN iocs.source ELSE EXCLUDED.source END,
      notes = CASE WHEN iocs.active AND NOT EXCLUDED.active THEN iocs.notes ELSE EXCLUDED.notes END,
      submitted_by_user_id = COALESCE(iocs.submitted_by_user_id, EXCLUDED.submitted_by_user_id),
      active = iocs.active OR EXCLUDED.active,
      last_seen = EXCLUDED.last_seen,
      expires_at = CASE WHEN iocs.active AND NOT EXCLUDED.active THEN iocs.expires_at ELSE EXCLUDED.expires_at END
    RETURNING *
  `, [
    id, input.indicator.trim(), input.indicatorType, input.severity || "high",
    Number(input.confidence ?? 80), input.source || "Manual entry", input.notes || null,
    Boolean(input.active), timestamp, input.expiresAt || null, input.submittedByUserId || null,
  ]);
  const saved = await pool.query(`
    SELECT iocs.*, users.username contributor_username
    FROM iocs LEFT JOIN users ON users.id = iocs.submitted_by_user_id
    WHERE iocs.id = $1
  `, [result.rows[0].id]);
  return saved.rows[0];
}

export async function deleteIoc(id) {
  const result = await pool.query("DELETE FROM iocs WHERE id = $1 RETURNING *", [id]);
  return result.rows[0] || null;
}

export async function reviewIoc(id, action) {
  const result = action === "approve"
    ? await pool.query("UPDATE iocs SET active = TRUE, last_seen = NOW() WHERE id = $1 RETURNING *", [id])
    : await pool.query("DELETE FROM iocs WHERE id = $1 RETURNING *", [id]);
  return result.rows[0] || null;
}

export async function getStats(userId = null) {
  const where = userId ? " WHERE user_id = $1" : "";
  const parameters = userId ? [userId] : [];
  const [summaryResult, latenciesResult, labeledResult] = await Promise.all([
    pool.query(`
      SELECT COUNT(*)::int total,
        COUNT(*) FILTER (WHERE classification = 'Safe')::int safe,
        COUNT(*) FILTER (WHERE classification = 'Suspicious')::int suspicious,
        COUNT(*) FILTER (WHERE classification = 'Malicious')::int malicious,
        COALESCE(ROUND(AVG(latency_ms)::numeric, 2), 0)::float8 mean_latency
      FROM scans${where}
    `, parameters),
    pool.query(`SELECT latency_ms FROM scans${where} ORDER BY latency_ms`, parameters),
    pool.query(`SELECT classification, expected_label FROM scans${userId ? " WHERE user_id = $1 AND expected_label IS NOT NULL" : " WHERE expected_label IS NOT NULL"}`, parameters),
  ]);
  const summary = summaryResult.rows[0];
  const latencies = latenciesResult.rows.map((row) => Number(row.latency_ms));
  const p95Index = latencies.length ? Math.ceil(latencies.length * 0.95) - 1 : 0;
  let tp = 0, tn = 0, fp = 0, fn = 0;
  for (const row of labeledResult.rows) {
    const actualPositive = row.expected_label !== "Safe";
    const predictedPositive = row.classification !== "Safe";
    if (actualPositive && predictedPositive) tp += 1;
    else if (!actualPositive && !predictedPositive) tn += 1;
    else if (!actualPositive && predictedPositive) fp += 1;
    else fn += 1;
  }
  const ratio = (a, b) => (b ? Number((a / b).toFixed(4)) : null);
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  const stats = {
    total: summary.total || 0,
    safe: summary.safe || 0,
    suspicious: summary.suspicious || 0,
    malicious: summary.malicious || 0,
    meanLatencyMs: summary.mean_latency || 0,
    p95LatencyMs: latencies.length ? latencies[p95Index] : 0,
    evaluation: {
      sampleSize: labeledResult.rows.length,
      tp, tn, fp, fn,
      accuracy: ratio(tp + tn, tp + tn + fp + fn),
      precision,
      recall,
      f1: precision !== null && recall !== null && precision + recall ? Number((2 * precision * recall / (precision + recall)).toFixed(4)) : null,
      falsePositiveRate: ratio(fp, fp + tn),
      falseNegativeRate: ratio(fn, fn + tp),
    },
  };
  if (!userId) {
    const [usersResult, todayResult, dailyResult, topUsersResult] = await Promise.all([
      pool.query(`
        SELECT COUNT(*) FILTER (WHERE users.email_verified_at IS NOT NULL)::int total_users,
          COUNT(*) FILTER (WHERE users.email_verified_at IS NULL AND users.account_status = 'active')::int pending_users,
          COUNT(*) FILTER (WHERE users.email_verified_at IS NOT NULL AND users.account_status = 'active' AND EXISTS (SELECT 1 FROM scans WHERE scans.user_id = users.id))::int active_users
        FROM users WHERE role = 'user'
      `),
      pool.query("SELECT COUNT(*)::int total FROM scans WHERE created_at >= date_trunc('day', NOW())"),
      pool.query(`
        SELECT scan_day::date::text AS day, COUNT(scans.id)::int total
        FROM generate_series(date_trunc('day', NOW()) - interval '6 days', date_trunc('day', NOW()), interval '1 day') AS scan_day
        LEFT JOIN scans ON scans.created_at >= scan_day AND scans.created_at < scan_day + interval '1 day'
        GROUP BY scan_day ORDER BY scan_day
      `),
      pool.query(`
        SELECT users.id, users.username, COUNT(scans.id)::int total
        FROM users LEFT JOIN scans ON scans.user_id = users.id
        WHERE users.role = 'user' AND users.email_verified_at IS NOT NULL
        GROUP BY users.id, users.username
        ORDER BY total DESC, users.username ASC LIMIT 5
      `),
    ]);
    const userSummary = usersResult.rows[0];
    const dailyScans = dailyResult.rows;
    stats.admin = {
      totalUsers: userSummary.total_users || 0,
      pendingUsers: userSummary.pending_users || 0,
      activeUsers: userSummary.active_users || 0,
      scansToday: todayResult.rows[0].total || 0,
      scansLast7Days: dailyScans.reduce((sum, item) => sum + item.total, 0),
      averageScansPerUser: userSummary.total_users ? Number((stats.total / userSummary.total_users).toFixed(1)) : 0,
      dailyScans,
      topUsers: topUsersResult.rows,
    };
  }
  return stats;
}

export async function logActivity(userId, action, detail = {}) {
  const activity = { id: randomUUID(), userId: userId || null, action, detail, createdAt: new Date().toISOString() };
  await pool.query("INSERT INTO audit_logs (id, user_id, action, detail_json, created_at) VALUES ($1, $2, $3, $4::jsonb, $5)", [activity.id, activity.userId, activity.action, JSON.stringify(activity.detail), activity.createdAt]);
  return activity;
}

export async function listActivity(limit = 100, userId = null) {
  const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 300);
  const result = userId
    ? await pool.query(`SELECT audit_logs.*, users.username, users.role FROM audit_logs LEFT JOIN users ON users.id = audit_logs.user_id WHERE audit_logs.user_id = $1 ORDER BY audit_logs.created_at DESC LIMIT $2`, [userId, safeLimit])
    : await pool.query(`SELECT audit_logs.*, users.username, users.role FROM audit_logs LEFT JOIN users ON users.id = audit_logs.user_id ORDER BY audit_logs.created_at DESC LIMIT $1`, [safeLimit]);
  return result.rows.map((row) => ({
    id: row.id,
    userId: row.user_id,
    username: row.username || "System",
    role: row.role || "system",
    action: row.action,
    detail: jsonValue(row.detail_json, {}),
    createdAt: new Date(row.created_at).toISOString(),
  }));
}

export async function listUsers() {
  const result = await pool.query(`
    SELECT users.id, users.username, users.email, users.role, users.email_verified_at, users.account_status, users.status_updated_at, users.created_at,
      COUNT(scans.id)::int scan_count,
      COUNT(scans.id) FILTER (WHERE scans.classification = 'Safe')::int safe_count,
      COUNT(scans.id) FILTER (WHERE scans.classification IN ('Suspicious', 'Malicious'))::int risky_count,
      MAX(scans.created_at) last_scan_at,
      (SELECT MAX(audit_logs.created_at) FROM audit_logs WHERE audit_logs.user_id = users.id) last_activity_at
    FROM users LEFT JOIN scans ON scans.user_id = users.id
    GROUP BY users.id, users.username, users.email, users.role, users.email_verified_at, users.account_status, users.status_updated_at, users.created_at
    ORDER BY users.created_at DESC
  `);
  return result.rows.map((row) => ({
    id: row.id,
    username: row.username,
    email: row.email,
    role: row.role,
    emailVerified: Boolean(row.email_verified_at),
    accountStatus: row.account_status || "active",
    statusUpdatedAt: row.status_updated_at ? new Date(row.status_updated_at).toISOString() : null,
    createdAt: new Date(row.created_at).toISOString(),
    scanCount: row.scan_count || 0,
    safeCount: row.safe_count || 0,
    riskyCount: row.risky_count || 0,
    lastScanAt: row.last_scan_at ? new Date(row.last_scan_at).toISOString() : null,
    lastActivityAt: row.last_activity_at ? new Date(row.last_activity_at).toISOString() : null,
  }));
}

export async function updateUserStatus(userId, status) {
  if (!["active", "deactivated", "archived"].includes(status)) throw new Error("Invalid account status.");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existingResult = await client.query("SELECT * FROM users WHERE id = $1 LIMIT 1 FOR UPDATE", [userId]);
    const existing = existingResult.rows[0];
    if (!existing) {
      await client.query("ROLLBACK");
      return null;
    }
    if (existing.role === "admin") throw new Error("Administrator accounts cannot be managed here.");
    const updated = await client.query("UPDATE users SET account_status = $1, status_updated_at = NOW() WHERE id = $2 RETURNING *", [status, userId]);
    if (status !== "active") await client.query("DELETE FROM sessions WHERE user_id = $1", [userId]);
    await client.query("COMMIT");
    return publicUser(updated.rows[0]);
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function deleteUserAccount(userId) {
  const result = await pool.query("DELETE FROM users WHERE id = $1 AND role <> 'admin' RETURNING *", [userId]);
  if (result.rows[0]) return publicUser(result.rows[0]);
  const existing = await pool.query("SELECT role FROM users WHERE id = $1 LIMIT 1", [userId]);
  if (existing.rows[0]?.role === "admin") throw new Error("Administrator accounts cannot be deleted here.");
  return null;
}

export async function getAlertSettings() {
  const result = await pool.query("SELECT setting_value, updated_at FROM system_settings WHERE setting_key = 'threat_alert_email' LIMIT 1");
  const row = result.rows[0];
  return {
    alertEmail: row?.setting_value || String(process.env.DICT_ALERT_EMAIL || "").trim(),
    updatedAt: row?.updated_at ? new Date(row.updated_at).toISOString() : null,
  };
}

export async function updateAlertSettings(alertEmailInput, adminUserId) {
  const alertEmail = String(alertEmailInput || "").trim().toLowerCase();
  if (alertEmail && (alertEmail.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(alertEmail))) {
    throw new Error("Enter a valid alert email address.");
  }
  const updatedAt = new Date();
  await pool.query(`
    INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by_user_id)
    VALUES ('threat_alert_email', $1, $2, $3)
    ON CONFLICT (setting_key) DO UPDATE SET
      setting_value = EXCLUDED.setting_value,
      updated_at = EXCLUDED.updated_at,
      updated_by_user_id = EXCLUDED.updated_by_user_id
  `, [alertEmail, updatedAt, adminUserId || null]);
  return { alertEmail, updatedAt: updatedAt.toISOString() };
}

