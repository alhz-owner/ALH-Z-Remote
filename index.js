import http from "node:http";
import crypto from "node:crypto";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";
import { WebSocketServer } from "ws";
import { createClient } from "@supabase/supabase-js";
import { z } from "zod";
import { Bot } from "grammy";

dotenv.config();

// ============================================================================
// 1. CONFIGURATION & ENVIRONMENT VALIDATION
// ============================================================================
const PORT = Number(process.env.PORT || 8080);
const HOST = "0.0.0.0";
const NODE_ENV = process.env.NODE_ENV || "production";

const SUPABASE_URL = (process.env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
const SUPABASE_SERVICE_ROLE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || "").trim();
const SUPABASE_ANON_KEY = (process.env.SUPABASE_ANON_KEY || "").trim();

const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const TELEGRAM_ADMIN_IDS = new Set(
  (process.env.TELEGRAM_ADMIN_IDS || "")
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean)
);

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const TURN_HOST = (process.env.TURN_HOST || "").trim();
const TURN_PORT = (process.env.TURN_PORT || "3478").trim();
const TURNS_PORT = (process.env.TURNS_PORT || "5349").trim();
const TURN_STATIC_SECRET = (process.env.TURN_STATIC_SECRET || "").trim();
const STUN_URL = (process.env.STUN_URL || "stun:stun.l.google.com:19302").trim();

const isSupabaseConfigured = Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
const isTurnConfigured = Boolean(TURN_HOST && TURN_STATIC_SECRET);
const isTelegramConfigured = Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_ADMIN_IDS.size > 0);

function logInfo(scope, message, meta = {}) {
  console.log(
    JSON.stringify({
      level: "info",
      ts: new Date().toISOString(),
      scope,
      message,
      ...meta,
    })
  );
}

function logError(scope, message, meta = {}) {
  console.error(
    JSON.stringify({
      level: "error",
      ts: new Date().toISOString(),
      scope,
      message,
      ...meta,
    })
  );
}

if (!isSupabaseConfigured) {
  logError("config", "SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY is missing. Database-backed routes will return 503.");
}

const supabaseAdmin = createClient(
  SUPABASE_URL || "https://unconfigured.supabase.co",
  SUPABASE_SERVICE_ROLE_KEY || "unconfigured-service-role-key",
  { auth: { persistSession: false, autoRefreshToken: false } }
);

// ============================================================================
// 2. CRYPTOGRAPHIC, SECURITY & VALIDATION HELPERS
// ============================================================================
const uuidSchema = z.string().uuid();
const failedPairingAttempts = new Map(); // key -> { count, resetAt }
const wsRateWindow = new Map(); // deviceId -> timestamps[]
const telegramRateWindow = new Map(); // adminId -> timestamps[]
const deviceSockets = new Map(); // deviceId -> Set<WebSocket>

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function generateSixDigitPairCode() {
  return String(crypto.randomInt(100000, 1000000)).padStart(6, "0");
}

function buildIceServers(userId) {
  const servers = [{ urls: [STUN_URL] }];
  if (isTurnConfigured) {
    const ttlSeconds = 3600;
    const expiry = Math.floor(Date.now() / 1000) + ttlSeconds;
    const username = `${expiry}:${userId}`;
    const credential = crypto.createHmac("sha1", TURN_STATIC_SECRET).update(username).digest("base64");
    servers.push({
      urls: [
        `turn:${TURN_HOST}:${TURN_PORT}?transport=udp`,
        `turn:${TURN_HOST}:${TURN_PORT}?transport=tcp`,
        `turns:${TURN_HOST}:${TURNS_PORT}?transport=tcp`,
      ],
      username,
      credential,
    });
  }
  return servers;
}

function checkPairingBruteForce(key) {
  const now = Date.now();
  const entry = failedPairingAttempts.get(key);
  if (!entry || entry.resetAt <= now) {
    return { blocked: false, remaining: 5 };
  }
  if (entry.count >= 5) {
    return { blocked: true, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
  }
  return { blocked: false, remaining: 5 - entry.count };
}

function recordFailedPairingAttempt(key) {
  const now = Date.now();
  const entry = failedPairingAttempts.get(key);
  if (!entry || entry.resetAt <= now) {
    failedPairingAttempts.set(key, { count: 1, resetAt: now + 10 * 60 * 1000 });
  } else {
    entry.count += 1;
    failedPairingAttempts.set(key, entry);
  }
}

function clearFailedPairingAttempts(key) {
  failedPairingAttempts.delete(key);
}

async function logAuditEvent({
  actorUserId = null,
  actorTelegramId = null,
  targetUserId = null,
  targetDeviceId = null,
  eventType,
  severity = "info",
  details = {},
  ipAddress = null,
}) {
  if (!isSupabaseConfigured) return;
  try {
    await supabaseAdmin.from("audit_logs").insert({
      actor_user_id: actorUserId,
      actor_telegram_id: actorTelegramId ? String(actorTelegramId) : null,
      target_user_id: targetUserId,
      target_device_id: targetDeviceId,
      event_type: eventType,
      severity,
      details,
      ip_address: ipAddress,
    });
    if (severity === "critical") {
      await notifyTelegramAdmins(
        `Security Alert: ${eventType}\nSeverity: CRITICAL\nTime: ${new Date().toISOString()}`
      );
    }
  } catch (err) {
    logError("audit", "Failed to insert audit log", { error: err.message });
  }
}

async function getMaintenanceState() {
  if (!isSupabaseConfigured) return { enabled: false, message: "Database unconfigured" };
  try {
    const { data } = await supabaseAdmin
      .from("system_settings")
      .select("value")
      .eq("key", "maintenance_mode")
      .maybeSingle();
    return {
      enabled: Boolean(data?.value?.enabled),
      message: String(data?.value?.message || "System under scheduled maintenance."),
    };
  } catch {
    return { enabled: false, message: "" };
  }
}

async function getPairingTtlSeconds() {
  if (!isSupabaseConfigured) return 180;
  try {
    const { data } = await supabaseAdmin
      .from("system_settings")
      .select("value")
      .eq("key", "pairing_expiration_seconds")
      .maybeSingle();
    const n = Number(data?.value);
    return Number.isFinite(n) && n >= 30 && n <= 900 ? n : 180;
  } catch {
    return 180;
  }
}

function sendToDeviceSockets(deviceId, envelopeObj) {
  const sockets = deviceSockets.get(deviceId);
  if (!sockets || sockets.size === 0) return 0;
  const serialized = JSON.stringify(envelopeObj);
  let delivered = 0;
  for (const ws of sockets) {
    if (ws.readyState === 1) {
      ws.send(serialized);
      delivered += 1;
    }
  }
  return delivered;
}

// ============================================================================
// 3. EXPRESS APP, SECURITY MIDDLEWARE & AUTHENTICATION
// ============================================================================
const app = express();
app.set("trust proxy", 1);

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);

app.use(
  cors({
    origin: (origin, callback) => {
      // Native Android clients (OkHttp / Retrofit / WS) do not send a browser Origin header.
      if (!origin) return callback(null, true);
      if (ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
      return callback(new Error("CORS origin not permitted"));
    },
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "apikey"],
  })
);

app.use(express.json({ limit: "512kb" }));

const globalApiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please slow down and try again shortly." },
});

const strictPairingLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Pairing rate limit exceeded. Wait 60 seconds before retrying." },
});

app.use("/api", globalApiLimiter);

function requireDatabase(req, res, next) {
  if (!isSupabaseConfigured) {
    return res.status(503).json({
      error: "Backend database environment is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.",
    });
  }
  next();
}

async function requireMaintenanceClear(req, res, next) {
  const maintenance = await getMaintenanceState();
  if (maintenance.enabled) {
    return res.status(503).json({
      error: maintenance.message || "Service is temporarily in maintenance mode.",
      maintenance: true,
    });
  }
  next();
}

async function requireSupabaseAuth(req, res, next) {
  try {
    if (!isSupabaseConfigured) {
      return res.status(503).json({ error: "Supabase service is not configured on the server." });
    }
    const authHeader = req.headers.authorization || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return res.status(401).json({ error: "Missing Bearer access token." });
    }

    const { data, error } = await supabaseAdmin.auth.getUser(token);
    if (error || !data?.user) {
      await logAuditEvent({
        eventType: "auth_token_rejected",
        severity: "warning",
        details: { path: req.originalUrl },
        ipAddress: req.ip,
      });
      return res.status(401).json({ error: "Invalid or expired authentication token." });
    }

    // Ensure profile exists and is active
    let { data: profile } = await supabaseAdmin
      .from("profiles")
      .select("id, email, display_name, account_status, role")
      .eq("id", data.user.id)
      .maybeSingle();

    if (!profile) {
      const displayName =
        data.user.user_metadata?.display_name ||
        (data.user.email ? data.user.email.split("@")[0] : "Operator");
      const { data: createdProfile } = await supabaseAdmin
        .from("profiles")
        .upsert({
          id: data.user.id,
          email: data.user.email || `${data.user.id}@alhz.local`,
          display_name: displayName,
          is_verified: Boolean(data.user.email_confirmed_at),
        })
        .select("id, email, display_name, account_status, role")
        .single();
      profile = createdProfile;
    }

    if (profile?.account_status === "suspended") {
      return res.status(403).json({ error: "Account has been suspended by an administrator." });
    }
    if (profile?.account_status === "pending_deletion") {
      return res.status(403).json({ error: "Account is scheduled for deletion." });
    }

    req.user = data.user;
    req.profile = profile;
    next();
  } catch (err) {
    logError("auth", "Authentication middleware failure", { error: err.message });
    return res.status(500).json({ error: "Authentication verification failed." });
  }
}

// ============================================================================
// 4. HEALTH & STATUS ENDPOINTS
// ============================================================================
async function buildHealthReport() {
  let dbConnected = false;
  let dbError = null;
  let maintenance = { enabled: false, message: "" };

  if (isSupabaseConfigured) {
    try {
      const { error } = await supabaseAdmin.from("system_settings").select("key").limit(1);
      if (error) {
        dbError = "Database query check failed";
      } else {
        dbConnected = true;
        maintenance = await getMaintenanceState();
      }
    } catch {
      dbError = "Database unreachable";
    }
  }

  return {
    ok: isSupabaseConfigured && dbConnected,
    service: "alh-z-remote-backend",
    architecture: "single-file-node-esm",
    environment: NODE_ENV,
    uptimeSeconds: Math.floor(process.uptime()),
    config: {
      supabaseConfigured: isSupabaseConfigured,
      anonKeyConfigured: Boolean(SUPABASE_ANON_KEY),
      turnConfigured: isTurnConfigured,
      telegramAdminConfigured: isTelegramConfigured,
    },
    database: {
      connected: dbConnected,
      error: dbError,
    },
    realtime: {
      connectedDevices: deviceSockets.size,
    },
    maintenance,
    timestamp: new Date().toISOString(),
  };
}

app.get("/health", async (_req, res) => {
  const report = await buildHealthReport();
  res.status(report.ok ? 200 : 503).json(report);
});

app.get("/api/status", async (_req, res) => {
  const report = await buildHealthReport();
  res.status(report.ok ? 200 : 503).json(report);
});

// ============================================================================
// 5. DEVICE MANAGEMENT API
// ============================================================================
app.get("/api/devices/me", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabaseAdmin
      .from("devices")
      .select("*, device_status(*)")
      .eq("owner_id", req.user.id)
      .eq("is_revoked", false)
      .order("last_seen_at", { ascending: false });

    if (error) return res.status(500).json({ error: "Failed to load devices." });
    return res.json({ devices: data || [] });
  } catch (err) {
    next(err);
  }
});

app.post("/api/devices/register", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      device_name: z.string().trim().min(1).max(80),
      hardware_fingerprint: z.string().trim().min(8).max(128).optional(),
      manufacturer: z.string().trim().min(1).max(60).default("Android"),
      model: z.string().trim().min(1).max(80).default("Smartphone"),
      android_version: z.string().trim().min(1).max(32).default("14"),
      sdk_int: z.number().int().min(21).max(50).default(34),
      app_version: z.string().trim().min(1).max(32).default("1.0.0"),
      fcm_token: z.string().trim().max(512).optional(),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid device registration payload.", details: parsed.error.flatten() });
    }

    const payload = parsed.data;
    const fingerprint = payload.hardware_fingerprint || crypto.randomUUID();

    const { data: device, error } = await supabaseAdmin
      .from("devices")
      .upsert(
        {
          owner_id: req.user.id,
          device_name: payload.device_name,
          hardware_fingerprint: fingerprint,
          manufacturer: payload.manufacturer,
          model: payload.model,
          android_version: payload.android_version,
          sdk_int: payload.sdk_int,
          app_version: payload.app_version,
          fcm_token: payload.fcm_token || null,
          is_online: true,
          is_verified: true,
          is_revoked: false,
          last_seen_at: new Date().toISOString(),
        },
        { onConflict: "owner_id,hardware_fingerprint" }
      )
      .select("*")
      .single();

    if (error || !device) {
      return res.status(500).json({ error: "Unable to register device." });
    }

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: device.id,
      eventType: "device_registered",
      details: { model: device.model, android_version: device.android_version },
      ipAddress: req.ip,
    });

    return res.status(201).json({ device });
  } catch (err) {
    next(err);
  }
});

app.post("/api/devices/revoke", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      device_id: z.string().uuid(),
      reason: z.string().trim().max(120).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Valid device_id UUID is required." });

    const { device_id, reason } = parsed.data;
    const { data: device } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id")
      .eq("id", device_id)
      .eq("owner_id", req.user.id)
      .maybeSingle();

    if (!device) {
      return res.status(404).json({ error: "Owned device not found." });
    }

    const { error: revErr } = await supabaseAdmin
      .from("devices")
      .update({ is_revoked: true, is_online: false })
      .eq("id", device_id);

    if (revErr) return res.status(500).json({ error: "Failed to revoke device." });

    await supabaseAdmin
      .from("device_pairs")
      .update({ status: "revoked" })
      .or(`controller_device_id.eq.${device_id},target_device_id.eq.${device_id}`);

    await supabaseAdmin
      .from("remote_sessions")
      .update({
        status: "ended",
        ended_at: new Date().toISOString(),
        end_reason: reason || "device_revoked",
      })
      .or(`controller_device_id.eq.${device_id},target_device_id.eq.${device_id}`)
      .in("status", ["requested", "approved", "active"]);

    const sockets = deviceSockets.get(device_id);
    if (sockets) {
      for (const ws of sockets) ws.close(4003, "Device revoked");
      deviceSockets.delete(device_id);
    }

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: device_id,
      eventType: "device_revoked",
      severity: "warning",
      details: { reason: reason || "user_requested" },
      ipAddress: req.ip,
    });

    return res.json({ revoked: true, device_id });
  } catch (err) {
    next(err);
  }
});

app.get("/api/devices/:id/status", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid device UUID." });

    const deviceId = idCheck.data;
    const { data: device } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id, device_name, manufacturer, model, android_version, sdk_int, is_online, is_revoked, last_seen_at, app_version, device_status(*)")
      .eq("id", deviceId)
      .maybeSingle();

    if (!device) return res.status(404).json({ error: "Device not found." });

    let authorized = device.owner_id === req.user.id;
    if (!authorized) {
      const { data: pair } = await supabaseAdmin
        .from("device_pairs")
        .select("id")
        .eq("status", "active")
        .or(
          `and(controller_user_id.eq.${req.user.id},target_device_id.eq.${deviceId}),and(target_user_id.eq.${req.user.id},controller_device_id.eq.${deviceId})`
        )
        .limit(1)
        .maybeSingle();
      authorized = Boolean(pair);
    }

    if (!authorized) return res.status(403).json({ error: "Unauthorized access to device status." });

    return res.json({
      device,
      ws_online: deviceSockets.has(deviceId),
    });
  } catch (err) {
    next(err);
  }
});

// ============================================================================
// 6. PAIRING API (QR CODE & 6-DIGIT PAIR CODE)
// ============================================================================
async function handleCreatePairing(req, res, next) {
  try {
    const schema = z.object({
      target_device_id: z.string().uuid(),
      method: z.enum(["qr_code", "pair_code"]).default("qr_code"),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid pairing creation payload.", details: parsed.error.flatten() });
    }

    const { target_device_id, method } = parsed.data;
    const { data: device } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id, is_revoked")
      .eq("id", target_device_id)
      .eq("owner_id", req.user.id)
      .maybeSingle();

    if (!device || device.is_revoked) {
      return res.status(403).json({ error: "Target device not owned or has been revoked." });
    }

    const ttlSeconds = await getPairingTtlSeconds();
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);
    const rawToken = crypto.randomBytes(24).toString("base64url");
    const pairCode = generateSixDigitPairCode();

    // Expire any previous unused pairing tokens for this target device
    await supabaseAdmin
      .from("pairing_tokens")
      .update({ is_used: true, used_at: new Date().toISOString() })
      .eq("target_device_id", target_device_id)
      .eq("is_used", false);

    const { data: tokenRow, error } = await supabaseAdmin
      .from("pairing_tokens")
      .insert({
        target_device_id,
        target_user_id: req.user.id,
        token_hash: sha256Hex(rawToken),
        pair_code_hash: sha256Hex(pairCode),
        method,
        expires_at: expiresAt.toISOString(),
      })
      .select("id, expires_at")
      .single();

    if (error || !tokenRow) {
      return res.status(500).json({ error: "Failed to persist pairing token." });
    }

    // QR payload never includes permanent user credentials or tokens
    const qrPayload = JSON.stringify({
      v: 1,
      app: "alhz-remote",
      token: rawToken,
      target_device_id,
      exp: expiresAt.getTime(),
    });

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: target_device_id,
      eventType: "pairing_token_created",
      details: { method, ttlSeconds },
      ipAddress: req.ip,
    });

    return res.status(201).json({
      token_id: tokenRow.id,
      target_device_id,
      pair_code: pairCode,
      qr_payload: qrPayload,
      expires_at: expiresAt.getTime(),
    });
  } catch (err) {
    next(err);
  }
}

async function handleVerifyPairing(req, res, next) {
  try {
    const schema = z
      .object({
        controller_device_id: z.string().uuid(),
        qr_token: z.string().trim().min(10).max(256).optional(),
        pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
      })
      .refine((v) => Boolean(v.qr_token || v.pair_code), "Provide either qr_token or pair_code.");

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid pairing verification payload.", details: parsed.error.flatten() });
    }

    const bruteKey = `${req.user.id}:${req.ip}`;
    const bruteStatus = checkPairingBruteForce(bruteKey);
    if (bruteStatus.blocked) {
      await logAuditEvent({
        actorUserId: req.user.id,
        eventType: "pairing_brute_force_blocked",
        severity: "critical",
        details: { retryAfterSec: bruteStatus.retryAfterSec },
        ipAddress: req.ip,
      });
      return res.status(429).json({
        error: `Too many invalid pairing attempts. Retry in ${bruteStatus.retryAfterSec} seconds.`,
      });
    }

    const { controller_device_id, qr_token, pair_code } = parsed.data;
    const { data: controllerDevice } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id, device_name, is_revoked")
      .eq("id", controller_device_id)
      .eq("owner_id", req.user.id)
      .maybeSingle();

    if (!controllerDevice || controllerDevice.is_revoked) {
      return res.status(403).json({ error: "Controller device unauthorized or revoked." });
    }

    const column = qr_token ? "token_hash" : "pair_code_hash";
    const digest = sha256Hex(qr_token || pair_code);

    const { data: tokenRow } = await supabaseAdmin
      .from("pairing_tokens")
      .select("*")
      .eq(column, digest)
      .eq("is_used", false)
      .gt("expires_at", new Date().toISOString())
      .maybeSingle();

    if (!tokenRow) {
      recordFailedPairingAttempt(bruteKey);
      await logAuditEvent({
        actorUserId: req.user.id,
        eventType: "pairing_verification_failed",
        severity: "warning",
        details: { method: qr_token ? "qr_code" : "pair_code" },
        ipAddress: req.ip,
      });
      return res.status(404).json({ error: "Pairing code or QR token is invalid or expired." });
    }

    if (tokenRow.target_device_id === controller_device_id) {
      return res.status(400).json({ error: "Cannot pair a device with itself." });
    }

    // Atomic single-use token consumption to prevent replay attacks
    const { data: consumedRow, error: consumeErr } = await supabaseAdmin
      .from("pairing_tokens")
      .update({ is_used: true, used_at: new Date().toISOString() })
      .eq("id", tokenRow.id)
      .eq("is_used", false)
      .select("id")
      .maybeSingle();

    if (consumeErr || !consumedRow) {
      return res.status(409).json({ error: "Pairing token has already been used." });
    }

    clearFailedPairingAttempts(bruteKey);

    const requestExpiresAt = new Date(Date.now() + 120 * 1000).toISOString();
    const { data: connRequest, error: reqErr } = await supabaseAdmin
      .from("connection_requests")
      .insert({
        pairing_token_id: tokenRow.id,
        controller_device_id,
        target_device_id: tokenRow.target_device_id,
        controller_user_id: req.user.id,
        target_user_id: tokenRow.target_user_id,
        request_type: "pairing",
        status: "pending",
        expires_at: requestExpiresAt,
      })
      .select("*")
      .single();

    if (reqErr || !connRequest) {
      return res.status(500).json({ error: "Failed to create pairing approval request." });
    }

    await supabaseAdmin.from("notifications").insert({
      user_id: tokenRow.target_user_id,
      device_id: tokenRow.target_device_id,
      category: "pairing",
      title: "New Device Pairing Request",
      body: `${controllerDevice.device_name} (${req.profile?.email || req.user.email}) requests pairing approval.`,
      metadata: { request_id: connRequest.id, controller_device_id },
    });

    sendToDeviceSockets(tokenRow.target_device_id, {
      type: "pairing_request",
      request: connRequest,
    });

    await logAuditEvent({
      actorUserId: req.user.id,
      targetUserId: tokenRow.target_user_id,
      targetDeviceId: tokenRow.target_device_id,
      eventType: "pairing_request_created",
      details: { request_id: connRequest.id, method: qr_token ? "qr_code" : "pair_code" },
      ipAddress: req.ip,
    });

    return res.status(201).json({
      request: {
        ...connRequest,
        controller_device_name: controllerDevice.device_name,
        controller_user_email: req.profile?.email || req.user.email || "",
      },
    });
  } catch (err) {
    next(err);
  }
}

async function handleConfirmPairing(req, res, next) {
  try {
    const schema = z.object({
      request_id: z.string().uuid(),
      decision: z.enum(["approved", "rejected"]),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid confirmation payload.", details: parsed.error.flatten() });
    }

    const { request_id, decision } = parsed.data;
    const { data: connRequest } = await supabaseAdmin
      .from("connection_requests")
      .select("*, pairing_tokens(method)")
      .eq("id", request_id)
      .eq("target_user_id", req.user.id)
      .eq("status", "pending")
      .maybeSingle();

    if (!connRequest) {
      return res.status(404).json({ error: "Pending pairing request not found." });
    }

    if (new Date(connRequest.expires_at).getTime() <= Date.now()) {
      await supabaseAdmin.from("connection_requests").update({ status: "expired" }).eq("id", request_id);
      return res.status(410).json({ error: "Pairing request has expired." });
    }

    const { error: updateErr } = await supabaseAdmin
      .from("connection_requests")
      .update({ status: decision, responded_at: new Date().toISOString() })
      .eq("id", request_id);

    if (updateErr) return res.status(500).json({ error: "Failed to update connection request." });

    let pair = null;
    if (decision === "approved" && connRequest.request_type === "pairing") {
      const pairedVia = connRequest.pairing_tokens?.method === "pair_code" ? "pair_code" : "qr_code";
      const { data: createdPair, error: pairErr } = await supabaseAdmin
        .from("device_pairs")
        .upsert(
          {
            controller_device_id: connRequest.controller_device_id,
            target_device_id: connRequest.target_device_id,
            controller_user_id: connRequest.controller_user_id,
            target_user_id: connRequest.target_user_id,
            status: "active",
            paired_via: pairedVia,
          },
          { onConflict: "controller_device_id,target_device_id" }
        )
        .select("*")
        .single();

      if (pairErr || !createdPair) {
        return res.status(500).json({ error: "Failed to persist device pair." });
      }
      pair = createdPair;
    }

    await supabaseAdmin.from("notifications").insert({
      user_id: connRequest.controller_user_id,
      device_id: connRequest.controller_device_id,
      category: "pairing",
      title: decision === "approved" ? "Pairing Approved" : "Pairing Rejected",
      body:
        decision === "approved"
          ? "Target device approved your pairing request."
          : "Target device declined your pairing request.",
      metadata: { request_id, pair_id: pair?.id || null },
    });

    sendToDeviceSockets(connRequest.controller_device_id, {
      type: "pairing_decision",
      request_id,
      decision,
      pair,
    });

    await logAuditEvent({
      actorUserId: req.user.id,
      targetUserId: connRequest.controller_user_id,
      targetDeviceId: connRequest.target_device_id,
      eventType: `pairing_request_${decision}`,
      details: { request_id },
      ipAddress: req.ip,
    });

    return res.json({ status: decision, pair });
  } catch (err) {
    next(err);
  }
}

app.post("/api/pairing/create", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, strictPairingLimiter, handleCreatePairing);
app.post("/api/pairing/generate", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, strictPairingLimiter, handleCreatePairing);

app.post("/api/pairing/verify", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, strictPairingLimiter, handleVerifyPairing);
app.post("/api/pairing/claim", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, strictPairingLimiter, handleVerifyPairing);

app.post("/api/pairing/confirm", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, handleConfirmPairing);
app.post("/api/pairing/respond", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, handleConfirmPairing);

app.get("/api/pairing/:id/status", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid pairing ID." });

    const id = idCheck.data;
    const { data: connReq } = await supabaseAdmin
      .from("connection_requests")
      .select("id, status, request_type, controller_device_id, target_device_id, expires_at, responded_at, created_at")
      .eq("id", id)
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .maybeSingle();

    if (connReq) return res.json({ type: "connection_request", record: connReq });

    const { data: token } = await supabaseAdmin
      .from("pairing_tokens")
      .select("id, target_device_id, method, is_used, used_at, expires_at, created_at")
      .eq("id", id)
      .eq("target_user_id", req.user.id)
      .maybeSingle();

    if (token) return res.json({ type: "pairing_token", record: token });

    return res.status(404).json({ error: "Pairing record not found." });
  } catch (err) {
    next(err);
  }
});

app.delete("/api/pairing/:pairId", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.pairId);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid pair UUID." });

    const pairId = idCheck.data;
    const { data: pair } = await supabaseAdmin
      .from("device_pairs")
      .select("*")
      .eq("id", pairId)
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .maybeSingle();

    if (!pair) return res.status(404).json({ error: "Device pair not found." });

    await supabaseAdmin.from("device_pairs").update({ status: "revoked" }).eq("id", pairId);
    await supabaseAdmin
      .from("remote_sessions")
      .update({ status: "ended", ended_at: new Date().toISOString(), end_reason: "device_unpaired" })
      .eq("pair_id", pairId)
      .in("status", ["requested", "approved", "active"]);

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: pair.target_device_id,
      eventType: "device_unpaired",
      details: { pair_id: pairId },
      ipAddress: req.ip,
    });

    return res.json({ revoked: true });
  } catch (err) {
    next(err);
  }
});

// ============================================================================
// 7. REMOTE SESSION API
// ============================================================================
async function handleCreateSession(req, res, next) {
  try {
    const schema = z.object({
      controller_device_id: z.string().uuid(),
      target_device_id: z.string().uuid(),
      screen_share_enabled: z.boolean().default(true),
      remote_control_enabled: z.boolean().default(false),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid session creation payload.", details: parsed.error.flatten() });
    }

    const { controller_device_id, target_device_id, screen_share_enabled, remote_control_enabled } = parsed.data;
    if (controller_device_id === target_device_id) {
      return res.status(400).json({ error: "Controller and target devices must be distinct." });
    }

    const { data: controllerDevice } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id, is_revoked")
      .eq("id", controller_device_id)
      .eq("owner_id", req.user.id)
      .maybeSingle();

    if (!controllerDevice || controllerDevice.is_revoked) {
      return res.status(403).json({ error: "Controller device unauthorized or revoked." });
    }

    const { data: pair } = await supabaseAdmin
      .from("device_pairs")
      .select("*")
      .eq("controller_device_id", controller_device_id)
      .eq("target_device_id", target_device_id)
      .eq("status", "active")
      .maybeSingle();

    if (!pair) {
      return res.status(403).json({ error: "Devices are not actively paired." });
    }

    // Enforce max active sessions per user
    const { data: limitSetting } = await supabaseAdmin
      .from("system_settings")
      .select("value")
      .eq("key", "max_active_sessions_per_user")
      .maybeSingle();
    const maxSessions = Number(limitSetting?.value || 3);

    const { count: activeCount } = await supabaseAdmin
      .from("remote_sessions")
      .select("*", { count: "exact", head: true })
      .eq("controller_user_id", req.user.id)
      .in("status", ["requested", "approved", "active"]);

    if ((activeCount || 0) >= maxSessions) {
      return res.status(429).json({ error: `Maximum active session limit (${maxSessions}) reached.` });
    }

    const { data: session, error } = await supabaseAdmin
      .from("remote_sessions")
      .insert({
        pair_id: pair.id,
        controller_device_id,
        target_device_id,
        controller_user_id: pair.controller_user_id,
        target_user_id: pair.target_user_id,
        status: "requested",
        screen_share_enabled,
        remote_control_enabled,
        ice_mode: isTurnConfigured ? "TURN" : "STUN",
      })
      .select("*")
      .single();

    if (error || !session) {
      return res.status(500).json({ error: "Failed to create remote session." });
    }

    await supabaseAdmin.from("notifications").insert({
      user_id: pair.target_user_id,
      device_id: target_device_id,
      category: "session",
      title: "Remote Support Session Request",
      body: "An authorized paired device requested a live remote support session.",
      metadata: { session_id: session.id, remote_control_enabled },
    });

    sendToDeviceSockets(target_device_id, {
      type: "session_requested",
      session,
    });

    await logAuditEvent({
      actorUserId: req.user.id,
      targetUserId: pair.target_user_id,
      targetDeviceId: target_device_id,
      eventType: "session_created",
      details: { session_id: session.id, remote_control_enabled },
      ipAddress: req.ip,
    });

    return res.status(201).json({
      session,
      ice_servers: buildIceServers(req.user.id),
    });
  } catch (err) {
    next(err);
  }
}

async function handleTerminateSession(req, res, next) {
  try {
    const idCheck = uuidSchema.safeParse(req.params.id || req.params.sessionId);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

    const sessionId = idCheck.data;
    const { data: session } = await supabaseAdmin
      .from("remote_sessions")
      .select("*")
      .eq("id", sessionId)
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .maybeSingle();

    if (!session) return res.status(404).json({ error: "Session not found." });

    const { error } = await supabaseAdmin
      .from("remote_sessions")
      .update({
        status: "ended",
        ended_at: new Date().toISOString(),
        end_reason: "user_terminated",
      })
      .eq("id", sessionId);

    if (error) return res.status(500).json({ error: "Failed to terminate session." });

    const endEnvelope = {
      type: "session_end",
      session_id: sessionId,
      from_device_id: "server",
      payload: { reason: "user_terminated" },
    };
    sendToDeviceSockets(session.controller_device_id, endEnvelope);
    sendToDeviceSockets(session.target_device_id, endEnvelope);

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: session.target_device_id,
      eventType: "session_terminated",
      details: { session_id: sessionId },
      ipAddress: req.ip,
    });

    return res.json({ terminated: true, ended: true, session_id: sessionId });
  } catch (err) {
    next(err);
  }
}

app.post("/api/sessions/create", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, handleCreateSession);
app.post("/api/sessions/request", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, handleCreateSession);

app.get("/api/sessions", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabaseAdmin
      .from("remote_sessions")
      .select("*")
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .order("started_at", { ascending: false })
      .limit(50);

    if (error) return res.status(500).json({ error: "Failed to list sessions." });
    return res.json({ sessions: data || [] });
  } catch (err) {
    next(err);
  }
});

app.get("/api/sessions/:id", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

    const sessionId = idCheck.data;
    const { data: session } = await supabaseAdmin
      .from("remote_sessions")
      .select("*, session_consents(*)")
      .eq("id", sessionId)
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .maybeSingle();

    if (!session) return res.status(404).json({ error: "Session not found." });
    return res.json({ session, ice_servers: buildIceServers(req.user.id) });
  } catch (err) {
    next(err);
  }
});

app.post("/api/sessions/:id/terminate", requireDatabase, requireSupabaseAuth, handleTerminateSession);
app.post("/api/sessions/:sessionId/end", requireDatabase, requireSupabaseAuth, handleTerminateSession);

app.post("/api/sessions/:sessionId/consent", requireDatabase, requireMaintenanceClear, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.sessionId);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

    const schema = z.object({
      approved: z.boolean(),
      screen_projection_consented: z.boolean().default(true),
      accessibility_control_consented: z.boolean().default(false),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Invalid consent payload." });

    const sessionId = idCheck.data;
    const { data: session } = await supabaseAdmin
      .from("remote_sessions")
      .select("*")
      .eq("id", sessionId)
      .eq("target_user_id", req.user.id)
      .maybeSingle();

    if (!session) return res.status(404).json({ error: "Target session not found." });

    const nextStatus = parsed.data.approved ? "approved" : "rejected";
    await supabaseAdmin
      .from("remote_sessions")
      .update({
        status: nextStatus,
        remote_control_enabled: parsed.data.approved && parsed.data.accessibility_control_consented,
      })
      .eq("id", sessionId);

    if (parsed.data.approved) {
      await supabaseAdmin.from("session_consents").upsert({
        session_id: sessionId,
        target_user_id: req.user.id,
        target_device_id: session.target_device_id,
        screen_projection_consented: parsed.data.screen_projection_consented,
        accessibility_control_consented: parsed.data.accessibility_control_consented,
      });
    }

    sendToDeviceSockets(session.controller_device_id, {
      type: "session_consent",
      session_id: sessionId,
      approved: parsed.data.approved,
    });

    await logAuditEvent({
      actorUserId: req.user.id,
      targetDeviceId: session.target_device_id,
      eventType: parsed.data.approved ? "session_approved" : "session_rejected",
      details: { session_id: sessionId },
      ipAddress: req.ip,
    });

    return res.json({ status: nextStatus, ice_servers: buildIceServers(req.user.id) });
  } catch (err) {
    next(err);
  }
});

app.get("/api/sessions/:sessionId/ice", requireDatabase, requireSupabaseAuth, async (req, res, next) => {
  try {
    const idCheck = uuidSchema.safeParse(req.params.sessionId);
    if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

    const { data: session } = await supabaseAdmin
      .from("remote_sessions")
      .select("id")
      .eq("id", idCheck.data)
      .or(`controller_user_id.eq.${req.user.id},target_user_id.eq.${req.user.id}`)
      .maybeSingle();

    if (!session) return res.status(403).json({ error: "Unauthorized session access." });
    return res.json({ ice_servers: buildIceServers(req.user.id) });
  } catch (err) {
    next(err);
  }
});

// Centralized Express error handlers (no internal stack/secrets leaked in JSON)
app.use((_req, res) => {
  res.status(404).json({ error: "Endpoint not found." });
});

app.use((err, _req, res, _next) => {
  if (err?.message === "CORS origin not permitted") {
    return res.status(403).json({ error: "Origin not permitted by CORS policy." });
  }
  logError("express", "Unhandled route error", { error: err?.message });
  return res.status(500).json({ error: "Internal server error." });
});

// ============================================================================
// 8. WEBSOCKET SIGNALING SERVER (SHARED HTTP SERVER & PORT)
// ============================================================================
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws", maxPayload: 64 * 1024 });

const wsMessageSchema = z.object({
  type: z.enum(["ping", "sdp_offer", "sdp_answer", "ice_candidate", "session_end"]),
  session_id: z.string().uuid().optional(),
  target_device_id: z.string().uuid().optional(),
  payload: z.record(z.any()).optional(),
});

wss.on("connection", async (ws, req) => {
  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("error", (err) => {
    logError("ws", "Socket error", { deviceId: ws.deviceId, error: err.message });
  });

  try {
    if (!isSupabaseConfigured) {
      ws.close(1013, "Service unconfigured");
      return;
    }

    const reqUrl = new URL(req.url || "/", "http://localhost");
    const queryToken = reqUrl.searchParams.get("token");
    const headerAuth = req.headers.authorization || "";
    const bearerToken = headerAuth.startsWith("Bearer ") ? headerAuth.slice(7).trim() : null;
    const token = queryToken || bearerToken;
    const deviceId = reqUrl.searchParams.get("device_id");

    if (!token || !deviceId || !uuidSchema.safeParse(deviceId).success) {
      ws.close(4001, "Missing or invalid token / device_id");
      return;
    }

    const { data: userData, error: authErr } = await supabaseAdmin.auth.getUser(token);
    if (authErr || !userData?.user) {
      await logAuditEvent({
        eventType: "ws_auth_rejected",
        severity: "warning",
        details: { deviceId },
      });
      ws.close(4003, "Unauthorized");
      return;
    }

    const { data: profile } = await supabaseAdmin
      .from("profiles")
      .select("account_status")
      .eq("id", userData.user.id)
      .maybeSingle();

    if (profile?.account_status === "suspended") {
      ws.close(4003, "Account suspended");
      return;
    }

    const { data: device } = await supabaseAdmin
      .from("devices")
      .select("id, owner_id, is_revoked")
      .eq("id", deviceId)
      .eq("owner_id", userData.user.id)
      .maybeSingle();

    if (!device || device.is_revoked) {
      ws.close(4003, "Invalid or revoked device");
      return;
    }

    ws.userId = userData.user.id;
    ws.deviceId = deviceId;

    if (!deviceSockets.has(deviceId)) deviceSockets.set(deviceId, new Set());
    deviceSockets.get(deviceId).add(ws);

    await supabaseAdmin
      .from("devices")
      .update({ is_online: true, last_seen_at: new Date().toISOString() })
      .eq("id", deviceId);

    ws.on("message", async (raw) => {
      try {
        // Per-device WebSocket message rate limiting (max 60 messages / 10 seconds)
        const now = Date.now();
        const recent = (wsRateWindow.get(deviceId) || []).filter((t) => now - t < 10_000);
        if (recent.length >= 60) {
          ws.send(JSON.stringify({ type: "error", message: "WebSocket rate limit exceeded" }));
          return;
        }
        recent.push(now);
        wsRateWindow.set(deviceId, recent);

        const parsedJson = JSON.parse(raw.toString("utf8"));
        const validated = wsMessageSchema.safeParse(parsedJson);
        if (!validated.success) {
          ws.send(JSON.stringify({ type: "error", message: "Invalid signaling message format" }));
          return;
        }

        const msg = validated.data;
        if (msg.type === "ping") {
          ws.isAlive = true;
          ws.send(JSON.stringify({ type: "pong", ts: now }));
          await supabaseAdmin.from("devices").update({ last_seen_at: new Date().toISOString() }).eq("id", deviceId);
          return;
        }

        if (!msg.session_id || !msg.target_device_id) {
          ws.send(JSON.stringify({ type: "error", message: "Missing session_id or target_device_id" }));
          return;
        }

        const { data: session } = await supabaseAdmin
          .from("remote_sessions")
          .select("id, controller_device_id, target_device_id, status")
          .eq("id", msg.session_id)
          .maybeSingle();

        if (!session || !["requested", "approved", "active"].includes(session.status)) {
          ws.send(JSON.stringify({ type: "error", message: "Session is not active" }));
          return;
        }

        const isParticipant =
          (session.controller_device_id === deviceId && session.target_device_id === msg.target_device_id) ||
          (session.target_device_id === deviceId && session.controller_device_id === msg.target_device_id);

        if (!isParticipant) {
          await logAuditEvent({
            actorUserId: ws.userId,
            targetDeviceId: msg.target_device_id,
            eventType: "unauthorized_signaling_attempt",
            severity: "critical",
            details: { session_id: msg.session_id, type: msg.type },
          });
          ws.send(JSON.stringify({ type: "error", message: "Unauthorized session relay" }));
          return;
        }

        if (msg.type === "sdp_answer" && session.status === "approved") {
          await supabaseAdmin.from("remote_sessions").update({ status: "active" }).eq("id", msg.session_id);
        } else if (msg.type === "session_end") {
          await supabaseAdmin
            .from("remote_sessions")
            .update({ status: "ended", ended_at: new Date().toISOString(), end_reason: "peer_disconnected" })
            .eq("id", msg.session_id);
        }

        sendToDeviceSockets(msg.target_device_id, {
          type: msg.type,
          session_id: msg.session_id,
          from_device_id: deviceId,
          payload: msg.payload || {},
        });
      } catch (err) {
        logError("ws", "Message handling error", { deviceId, error: err.message });
      }
    });

    ws.on("close", async () => {
      const set = deviceSockets.get(deviceId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          deviceSockets.delete(deviceId);
          wsRateWindow.delete(deviceId);
          try {
            await supabaseAdmin
              .from("devices")
              .update({ is_online: false, last_seen_at: new Date().toISOString() })
              .eq("id", deviceId);
          } catch {
            // Ignore cleanup failure during shutdown
          }
        }
      }
    });
  } catch (err) {
    logError("ws", "WebSocket handshake failure", { error: err.message });
    ws.close(1011, "Internal server error");
  }
});

const wsHeartbeatInterval = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 30_000);

// ============================================================================
// 9. TELEGRAM ADMIN BOT INTEGRATION
// ============================================================================
let telegramBot = null;

async function notifyTelegramAdmins(text) {
  if (!telegramBot || TELEGRAM_ADMIN_IDS.size === 0) return;
  for (const adminId of TELEGRAM_ADMIN_IDS) {
    try {
      await telegramBot.api.sendMessage(adminId, text);
    } catch (err) {
      logError("telegram", "Failed to notify admin", { adminId, error: err.message });
    }
  }
}

function initializeTelegramBot() {
  if (!TELEGRAM_BOT_TOKEN) {
    logInfo("telegram", "TELEGRAM_BOT_TOKEN not configured; Telegram Admin Bot skipped.");
    return;
  }

  const bot = new Bot(TELEGRAM_BOT_TOKEN);

  bot.use(async (ctx, next) => {
    const senderId = ctx.from?.id ? String(ctx.from.id) : "";
    if (!senderId || !TELEGRAM_ADMIN_IDS.has(senderId)) {
      await logAuditEvent({
        actorTelegramId: senderId || "unknown",
        eventType: "telegram_unauthorized_access_denied",
        severity: "critical",
        details: { command: ctx.message?.text || "" },
      });
      await ctx.reply("Access denied. This bot is restricted to authorized ALH-Z Remote administrators.");
      return;
    }

    const now = Date.now();
    const recent = (telegramRateWindow.get(senderId) || []).filter((t) => now - t < 30_000);
    if (recent.length >= 20) {
      await ctx.reply("Rate limit exceeded. Please wait a moment.");
      return;
    }
    recent.push(now);
    telegramRateWindow.set(senderId, recent);

    await next();
  });

  bot.command("start", async (ctx) => {
    await logAuditEvent({ actorTelegramId: ctx.from.id, eventType: "telegram_admin_start" });
    await ctx.reply(
      "ALH-Z Remote Admin Console\n\nCommands:\n/status — System & database health\n/devices — Registered & online device summary\n/sessions — Active remote sessions\n/maintenance [on|off] — Manage maintenance mode"
    );
  });

  bot.command("status", async (ctx) => {
    const report = await buildHealthReport();
    await ctx.reply(
      `ALH-Z Remote Status\nService: ${report.ok ? "HEALTHY" : "DEGRADED"}\nDatabase: ${report.database.connected ? "Connected" : "Disconnected"}\nConnected Devices (WS): ${report.realtime.connectedDevices}\nMaintenance Mode: ${report.maintenance.enabled ? "ON" : "OFF"}\nUptime: ${report.uptimeSeconds}s`
    );
  });

  bot.command("devices", async (ctx) => {
    if (!isSupabaseConfigured) {
      await ctx.reply("Database is not configured.");
      return;
    }
    const { data: devices } = await supabaseAdmin
      .from("devices")
      .select("id, model, android_version, is_online, is_revoked, last_seen_at")
      .order("last_seen_at", { ascending: false })
      .limit(12);

    if (!devices?.length) {
      await ctx.reply("No registered devices found.");
      return;
    }
    const lines = devices.map((d) => {
      const state = d.is_revoked ? "REVOKED" : d.is_online ? "ONLINE" : "OFFLINE";
      return `• ${d.id.slice(0, 8)} | ${d.model} (Android ${d.android_version}) | ${state}`;
    });
    await ctx.reply(`Device Summary (sanitized):\n\n${lines.join("\n")}`);
  });

  bot.command("sessions", async (ctx) => {
    if (!isSupabaseConfigured) {
      await ctx.reply("Database is not configured.");
      return;
    }
    const { data: sessions } = await supabaseAdmin
      .from("remote_sessions")
      .select("id, status, ice_mode, started_at")
      .in("status", ["requested", "approved", "active"])
      .order("started_at", { ascending: false })
      .limit(12);

    if (!sessions?.length) {
      await ctx.reply("No active remote sessions.");
      return;
    }
    const lines = sessions.map((s) => {
      const mins = Math.max(0, Math.round((Date.now() - new Date(s.started_at).getTime()) / 60000));
      return `• ${s.id.slice(0, 8)} | ${s.status.toUpperCase()} | ${s.ice_mode} | ${mins}m`;
    });
    await ctx.reply(`Active Sessions:\n\n${lines.join("\n")}`);
  });

  bot.command("maintenance", async (ctx) => {
    if (!isSupabaseConfigured) {
      await ctx.reply("Database is not configured.");
      return;
    }
    const arg = (ctx.match || "").trim().toLowerCase();
    const current = await getMaintenanceState();

    if (!arg) {
      await ctx.reply(`Maintenance mode is currently ${current.enabled ? "ON" : "OFF"}.\nUsage: /maintenance on | /maintenance off`);
      return;
    }

    const enable = arg.startsWith("on");
    const nextVal = {
      enabled: enable,
      message: enable ? "System maintenance in progress." : "",
    };
    await supabaseAdmin.from("system_settings").upsert({
      key: "maintenance_mode",
      value: nextVal,
      updated_by_telegram_id: String(ctx.from.id),
    });

    await logAuditEvent({
      actorTelegramId: ctx.from.id,
      eventType: "telegram_maintenance_updated",
      severity: "warning",
      details: nextVal,
    });

    await ctx.reply(`Maintenance mode updated to ${enable ? "ON" : "OFF"}.`);
  });

  bot.catch((err) => {
    logError("telegram", "Bot middleware error", { error: err.message });
  });

  telegramBot = bot;
  bot.start({
    onStart: () => {
      logInfo("telegram", "Telegram Admin Bot started.");
      notifyTelegramAdmins(`ALH-Z Remote Backend deployed and healthy on port ${PORT}.`);
    },
  }).catch((err) => {
    logError("telegram", "Telegram Bot polling failed to start", { error: err.message });
  });
}

// ============================================================================
// 10. SERVER STARTUP & GRACEFUL SHUTDOWN
// ============================================================================
server.listen(PORT, HOST, () => {
  logInfo("server", `ALH-Z Remote single-file backend listening on ${HOST}:${PORT}`);
  initializeTelegramBot();
});

async function gracefulShutdown(signal) {
  logInfo("shutdown", `Received ${signal}. Closing server gracefully...`);
  clearInterval(wsHeartbeatInterval);

  for (const ws of wss.clients) {
    try {
      ws.close(1001, "Server shutting down");
    } catch {
      // Ignore socket close error
    }
  }

  if (telegramBot) {
    try {
      await telegramBot.stop();
    } catch {
      // Ignore bot stop error
    }
  }

  server.close(() => {
    logInfo("shutdown", "HTTP & WebSocket server closed cleanly.");
    process.exit(0);
  });

  setTimeout(() => process.exit(1), 8000).unref();
}

process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
process.on("unhandledRejection", (reason) => {
  logError("process", "Unhandled Promise Rejection", { reason: String(reason) });
});
process.on("uncaughtException", (err) => {
  logError("process", "Uncaught Exception", { error: err.message });
});
