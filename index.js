import http from "node:http";
import crypto from "node:crypto";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";
import { WebSocketServer } from "ws";
import { z } from "zod";

dotenv.config();

// ============================================================================
// 1. CONFIGURATION (ZERO EXTERNAL DATABASE REQUIRED)
// ============================================================================
const PORT = Number(process.env.PORT || 8080);
const HOST = "0.0.0.0";
const NODE_ENV = process.env.NODE_ENV || "production";

const SESSION_SECRET =
  (process.env.SESSION_SECRET || "").trim() ||
  crypto.createHash("sha256").update("alhz-remote-auto-session-secret-v1").digest("hex");

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const TURN_HOST = (process.env.TURN_HOST || "").trim();
const TURN_PORT = (process.env.TURN_PORT || "3478").trim();
const TURNS_PORT = (process.env.TURNS_PORT || "5349").trim();
const TURN_STATIC_SECRET = (process.env.TURN_STATIC_SECRET || "").trim();
const STUN_URL = (process.env.STUN_URL || "stun:stun.l.google.com:19302").trim();

const isTurnConfigured = Boolean(TURN_HOST && TURN_STATIC_SECRET);
const PAIRING_TTL_SECONDS = 180;
const MAX_ACTIVE_SESSIONS_PER_DEVICE = 5;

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

// ============================================================================
// 2. IN-MEMORY AUTOMATIC STORE & CRYPTOGRAPHIC HELPERS
// ============================================================================
const uuidSchema = z.string().uuid();
const devicesById = new Map(); // deviceId -> device object
const pairingTokensById = new Map(); // tokenId -> token object
const connectionRequestsById = new Map(); // requestId -> request object
const devicePairsById = new Map(); // pairId -> pair object
const remoteSessionsById = new Map(); // sessionId -> session object

const failedPairingAttempts = new Map(); // key -> { count, resetAt }
const wsRateWindow = new Map(); // deviceId -> timestamps[]
const deviceSockets = new Map(); // deviceId -> Set<WebSocket>

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function deterministicUuid(input) {
  const bytes = crypto.createHash("sha256").update(String(input)).digest();
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function generateSixDigitPairCode() {
  return String(crypto.randomInt(100000, 1000000)).padStart(6, "0");
}

function signDeviceToken(deviceId, hardwareFingerprint) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    device_id: deviceId,
    fp_hash: sha256Hex(hardwareFingerprint).slice(0, 24),
    iat: nowSec,
    exp: nowSec + 30 * 24 * 60 * 60, // 30 days
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(encodedPayload)
    .digest("base64url");
  return `${encodedPayload}.${signature}`;
}

function verifyDeviceToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encodedPayload, providedSig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(encodedPayload)
    .digest("base64url");
  const a = Buffer.from(providedSig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
    if (!parsed?.device_id || !uuidSchema.safeParse(parsed.device_id).success) return null;
    if (parsed.exp && parsed.exp < Math.floor(Date.now() / 1000)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function buildIceServers(deviceId) {
  const servers = [{ urls: [STUN_URL] }];
  if (isTurnConfigured) {
    const ttlSeconds = 3600;
    const expiry = Math.floor(Date.now() / 1000) + ttlSeconds;
    const username = `${expiry}:${deviceId}`;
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

function ensureDeviceRecord(deviceId, fallback = {}) {
  const existing = devicesById.get(deviceId);
  if (existing) return existing;
  const now = new Date().toISOString();
  const created = {
    id: deviceId,
    owner_id: deviceId,
    device_name: fallback.device_name || "Android Device",
    hardware_fingerprint: fallback.hardware_fingerprint || deviceId,
    manufacturer: fallback.manufacturer || "Android",
    model: fallback.model || "Smartphone",
    android_version: fallback.android_version || "14",
    sdk_int: fallback.sdk_int || 34,
    app_version: fallback.app_version || "1.0.0",
    is_online: true,
    is_verified: true,
    is_revoked: false,
    last_seen_at: now,
    created_at: now,
    updated_at: now,
  };
  devicesById.set(deviceId, created);
  return created;
}

function findActivePair(controllerDeviceId, targetDeviceId) {
  for (const pair of devicePairsById.values()) {
    if (
      pair.status === "active" &&
      pair.controller_device_id === controllerDeviceId &&
      pair.target_device_id === targetDeviceId
    ) {
      return pair;
    }
  }
  return null;
}

function isDevicesActivelyPaired(deviceA, deviceB) {
  for (const pair of devicePairsById.values()) {
    if (pair.status !== "active") continue;
    if (
      (pair.controller_device_id === deviceA && pair.target_device_id === deviceB) ||
      (pair.controller_device_id === deviceB && pair.target_device_id === deviceA)
    ) {
      return true;
    }
  }
  return false;
}

// Cleanup expired pairing tokens and requests every 60s
setInterval(() => {
  const now = Date.now();
  for (const [id, token] of pairingTokensById.entries()) {
    if (new Date(token.expires_at).getTime() + 5 * 60 * 1000 < now) {
      pairingTokensById.delete(id);
    }
  }
  for (const req of connectionRequestsById.values()) {
    if (req.status === "pending" && new Date(req.expires_at).getTime() <= now) {
      req.status = "expired";
    }
  }
}, 60_000).unref();

// ============================================================================
// 3. EXPRESS APP, SECURITY MIDDLEWARE & DEVICE TOKEN AUTH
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
      if (!origin) return callback(null, true);
      if (ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
      return callback(new Error("CORS origin not permitted"));
    },
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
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
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Pairing rate limit exceeded. Wait 60 seconds before retrying." },
});

app.use("/api", globalApiLimiter);

function requireDeviceAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) {
    return res.status(401).json({ error: "Missing Bearer device token." });
  }
  const claims = verifyDeviceToken(token);
  if (!claims) {
    return res.status(401).json({ error: "Invalid or expired device token." });
  }

  const device = ensureDeviceRecord(claims.device_id, {
    hardware_fingerprint: claims.fp_hash,
  });
  if (device.is_revoked) {
    return res.status(403).json({ error: "Device has been revoked." });
  }

  req.deviceId = claims.device_id;
  req.device = device;
  next();
}

// ============================================================================
// 4. HEALTH & STATUS ENDPOINTS
// ============================================================================
function buildHealthReport() {
  return {
    ok: true,
    service: "alh-z-remote-backend",
    architecture: "single-file-automatic",
    environment: NODE_ENV,
    uptimeSeconds: Math.floor(process.uptime()),
    config: {
      automaticMode: true,
      turnConfigured: isTurnConfigured,
    },
    realtime: {
      registeredDevices: devicesById.size,
      connectedDevices: deviceSockets.size,
      activePairs: [...devicePairsById.values()].filter((p) => p.status === "active").length,
      activeSessions: [...remoteSessionsById.values()].filter((s) =>
        ["requested", "approved", "active"].includes(s.status)
      ).length,
    },
    timestamp: new Date().toISOString(),
  };
}

app.get("/health", (_req, res) => {
  res.status(200).json(buildHealthReport());
});

app.get("/api/status", (_req, res) => {
  res.status(200).json(buildHealthReport());
});

// ============================================================================
// 5. AUTOMATIC DEVICE SESSION & MANAGEMENT API
// ============================================================================
app.post("/api/auth/device-session", (req, res, next) => {
  try {
    const schema = z.object({
      hardware_fingerprint: z.string().trim().min(8).max(128),
      device_name: z.string().trim().min(1).max(80).default("Android Device"),
      manufacturer: z.string().trim().min(1).max(60).default("Android"),
      model: z.string().trim().min(1).max(80).default("Smartphone"),
      android_version: z.string().trim().min(1).max(32).default("14"),
      sdk_int: z.number().int().min(21).max(50).default(34),
      app_version: z.string().trim().min(1).max(32).default("1.0.0"),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid device session payload.", details: parsed.error.flatten() });
    }

    const payload = parsed.data;
    const deviceId = deterministicUuid(`alhz:${payload.hardware_fingerprint}`);
    const now = new Date().toISOString();
    const existing = devicesById.get(deviceId);

    const device = {
      id: deviceId,
      owner_id: deviceId,
      device_name: payload.device_name,
      hardware_fingerprint: payload.hardware_fingerprint,
      manufacturer: payload.manufacturer,
      model: payload.model,
      android_version: payload.android_version,
      sdk_int: payload.sdk_int,
      app_version: payload.app_version,
      is_online: true,
      is_verified: true,
      is_revoked: false,
      last_seen_at: now,
      created_at: existing?.created_at || now,
      updated_at: now,
    };

    devicesById.set(deviceId, device);
    const accessToken = signDeviceToken(deviceId, payload.hardware_fingerprint);

    return res.json({
      access_token: accessToken,
      refresh_token: "",
      user_id: deviceId,
      device,
    });
  } catch (err) {
    next(err);
  }
});

app.get("/api/devices/me", requireDeviceAuth, (req, res) => {
  const result = new Map();
  if (!req.device.is_revoked) {
    result.set(req.device.id, req.device);
  }
  for (const pair of devicePairsById.values()) {
    if (pair.status !== "active") continue;
    const peerId =
      pair.controller_device_id === req.deviceId
        ? pair.target_device_id
        : pair.target_device_id === req.deviceId
          ? pair.controller_device_id
          : null;
    if (peerId) {
      const peer = devicesById.get(peerId);
      if (peer && !peer.is_revoked) {
        result.set(peer.id, { ...peer, is_online: deviceSockets.has(peer.id) || peer.is_online });
      }
    }
  }
  return res.json({ devices: [...result.values()] });
});

app.post("/api/devices/register", requireDeviceAuth, (req, res, next) => {
  try {
    const schema = z.object({
      device_name: z.string().trim().min(1).max(80),
      hardware_fingerprint: z.string().trim().min(8).max(128).optional(),
      manufacturer: z.string().trim().min(1).max(60).default("Android"),
      model: z.string().trim().min(1).max(80).default("Smartphone"),
      android_version: z.string().trim().min(1).max(32).default("14"),
      sdk_int: z.number().int().min(21).max(50).default(34),
      app_version: z.string().trim().min(1).max(32).default("1.0.0"),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid device registration payload.", details: parsed.error.flatten() });
    }

    const payload = parsed.data;
    const now = new Date().toISOString();
    const updated = {
      ...req.device,
      device_name: payload.device_name,
      hardware_fingerprint: payload.hardware_fingerprint || req.device.hardware_fingerprint,
      manufacturer: payload.manufacturer,
      model: payload.model,
      android_version: payload.android_version,
      sdk_int: payload.sdk_int,
      app_version: payload.app_version,
      is_online: true,
      is_verified: true,
      is_revoked: false,
      last_seen_at: now,
      updated_at: now,
    };
    devicesById.set(req.deviceId, updated);
    return res.status(201).json({ device: updated });
  } catch (err) {
    next(err);
  }
});

app.post("/api/devices/revoke", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    device_id: z.string().uuid(),
    reason: z.string().trim().max(120).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Valid device_id UUID is required." });

  const { device_id, reason } = parsed.data;
  if (device_id !== req.deviceId) {
    return res.status(403).json({ error: "Cannot revoke another device." });
  }

  req.device.is_revoked = true;
  req.device.is_online = false;
  req.device.updated_at = new Date().toISOString();

  for (const pair of devicePairsById.values()) {
    if (pair.controller_device_id === device_id || pair.target_device_id === device_id) {
      pair.status = "revoked";
    }
  }
  for (const sess of remoteSessionsById.values()) {
    if (
      (sess.controller_device_id === device_id || sess.target_device_id === device_id) &&
      ["requested", "approved", "active"].includes(sess.status)
    ) {
      sess.status = "ended";
      sess.ended_at = new Date().toISOString();
      sess.end_reason = reason || "device_revoked";
    }
  }

  const sockets = deviceSockets.get(device_id);
  if (sockets) {
    for (const ws of sockets) ws.close(4003, "Device revoked");
    deviceSockets.delete(device_id);
  }

  return res.json({ revoked: true, device_id });
});

app.get("/api/devices/:id/status", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid device UUID." });

  const deviceId = idCheck.data;
  const device = devicesById.get(deviceId);
  if (!device) return res.status(404).json({ error: "Device not found." });

  const authorized = deviceId === req.deviceId || isDevicesActivelyPaired(req.deviceId, deviceId);
  if (!authorized) return res.status(403).json({ error: "Unauthorized access to device status." });

  return res.json({
    device,
    ws_online: deviceSockets.has(deviceId),
  });
});

// ============================================================================
// 6. PAIRING API (QR CODE & 6-DIGIT PAIR CODE)
// ============================================================================
function handleCreatePairing(req, res) {
  const schema = z.object({
    target_device_id: z.string().uuid().optional(),
    method: z.enum(["qr_code", "pair_code"]).default("qr_code"),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid pairing creation payload.", details: parsed.error.flatten() });
  }

  const targetDeviceId = parsed.data.target_device_id || req.deviceId;
  if (targetDeviceId !== req.deviceId) {
    return res.status(403).json({ error: "Can only generate pairing credentials for this device." });
  }

  // Mark any previous unused tokens for this target device as used
  const nowIso = new Date().toISOString();
  for (const t of pairingTokensById.values()) {
    if (t.target_device_id === targetDeviceId && !t.is_used) {
      t.is_used = true;
      t.used_at = nowIso;
    }
  }

  const expiresAt = new Date(Date.now() + PAIRING_TTL_SECONDS * 1000);
  const rawToken = crypto.randomBytes(24).toString("base64url");
  const pairCode = generateSixDigitPairCode();
  const tokenId = crypto.randomUUID();

  pairingTokensById.set(tokenId, {
    id: tokenId,
    target_device_id: targetDeviceId,
    target_user_id: targetDeviceId,
    token_hash: sha256Hex(rawToken),
    pair_code_hash: sha256Hex(pairCode),
    method: parsed.data.method,
    is_used: false,
    used_at: null,
    expires_at: expiresAt.toISOString(),
    created_at: nowIso,
  });

  const qrPayload = JSON.stringify({
    v: 1,
    app: "alhz-remote",
    token: rawToken,
    target_device_id: targetDeviceId,
    exp: expiresAt.getTime(),
  });

  return res.status(201).json({
    token_id: tokenId,
    target_device_id: targetDeviceId,
    pair_code: pairCode,
    qr_payload: qrPayload,
    expires_at: expiresAt.getTime(),
  });
}

function handleVerifyPairing(req, res) {
  const schema = z
    .object({
      controller_device_id: z.string().uuid().optional(),
      qr_token: z.string().trim().min(10).max(256).optional(),
      pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
    })
    .refine((v) => Boolean(v.qr_token || v.pair_code), "Provide either qr_token or pair_code.");

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid pairing verification payload.", details: parsed.error.flatten() });
  }

  const controllerDeviceId = parsed.data.controller_device_id || req.deviceId;
  if (controllerDeviceId !== req.deviceId) {
    return res.status(403).json({ error: "Controller device mismatch." });
  }

  const bruteKey = `${controllerDeviceId}:${req.ip}`;
  const bruteStatus = checkPairingBruteForce(bruteKey);
  if (bruteStatus.blocked) {
    return res.status(429).json({
      error: `Too many invalid pairing attempts. Retry in ${bruteStatus.retryAfterSec} seconds.`,
    });
  }

  const { qr_token, pair_code } = parsed.data;
  const matchField = qr_token ? "token_hash" : "pair_code_hash";
  const digest = sha256Hex(qr_token || pair_code);
  const nowMs = Date.now();

  let matchedToken = null;
  for (const t of pairingTokensById.values()) {
    if (!t.is_used && new Date(t.expires_at).getTime() > nowMs && t[matchField] === digest) {
      matchedToken = t;
      break;
    }
  }

  if (!matchedToken) {
    recordFailedPairingAttempt(bruteKey);
    return res.status(404).json({ error: "Pairing code or QR token is invalid or expired." });
  }

  if (matchedToken.target_device_id === controllerDeviceId) {
    return res.status(400).json({ error: "Cannot pair a device with itself." });
  }

  if (findActivePair(controllerDeviceId, matchedToken.target_device_id)) {
    return res.status(409).json({ error: "These devices are already paired and active." });
  }

  // Consume single-use token immediately
  matchedToken.is_used = true;
  matchedToken.used_at = new Date().toISOString();
  clearFailedPairingAttempts(bruteKey);

  const requestExpiresAt = new Date(Date.now() + 120 * 1000).toISOString();

  // Deduplicate existing active pending pairing request
  let connRequest = null;
  for (const r of connectionRequestsById.values()) {
    if (
      r.controller_device_id === controllerDeviceId &&
      r.target_device_id === matchedToken.target_device_id &&
      r.request_type === "pairing" &&
      r.status === "pending" &&
      new Date(r.expires_at).getTime() > nowMs
    ) {
      r.pairing_token_id = matchedToken.id;
      r.expires_at = requestExpiresAt;
      connRequest = r;
      break;
    }
  }

  if (!connRequest) {
    const reqId = crypto.randomUUID();
    connRequest = {
      id: reqId,
      pairing_token_id: matchedToken.id,
      controller_device_id: controllerDeviceId,
      target_device_id: matchedToken.target_device_id,
      controller_user_id: controllerDeviceId,
      target_user_id: matchedToken.target_device_id,
      request_type: "pairing",
      status: "pending",
      expires_at: requestExpiresAt,
      responded_at: null,
      created_at: new Date().toISOString(),
    };
    connectionRequestsById.set(reqId, connRequest);
  }

  const enrichedRequest = {
    ...connRequest,
    controller_device_name: req.device.device_name,
    controller_user_email: req.device.model,
  };

  sendToDeviceSockets(matchedToken.target_device_id, {
    type: "pairing_request",
    request: enrichedRequest,
  });

  return res.status(201).json({ request: enrichedRequest });
}

function handleConfirmPairing(req, res) {
  const schema = z.object({
    request_id: z.string().uuid(),
    decision: z.enum(["approved", "rejected"]),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid confirmation payload.", details: parsed.error.flatten() });
  }

  const { request_id, decision } = parsed.data;
  const connRequest = connectionRequestsById.get(request_id);

  if (!connRequest || connRequest.target_device_id !== req.deviceId || connRequest.status !== "pending") {
    return res.status(404).json({ error: "Pending pairing request not found or already processed." });
  }

  if (new Date(connRequest.expires_at).getTime() <= Date.now()) {
    connRequest.status = "expired";
    return res.status(410).json({ error: "Pairing request has expired." });
  }

  connRequest.status = decision;
  connRequest.responded_at = new Date().toISOString();

  let pair = null;
  if (decision === "approved") {
    const tokenObj = pairingTokensById.get(connRequest.pairing_token_id);
    const pairedVia = tokenObj?.method === "pair_code" ? "pair_code" : "qr_code";

    const existing = findActivePair(connRequest.controller_device_id, connRequest.target_device_id);
    if (existing) {
      pair = existing;
    } else {
      const pairId = crypto.randomUUID();
      pair = {
        id: pairId,
        controller_device_id: connRequest.controller_device_id,
        target_device_id: connRequest.target_device_id,
        controller_user_id: connRequest.controller_device_id,
        target_user_id: connRequest.target_device_id,
        status: "active",
        paired_via: pairedVia,
        created_at: new Date().toISOString(),
      };
      devicePairsById.set(pairId, pair);
    }

    // Expire any older duplicate pending pairing requests
    for (const r of connectionRequestsById.values()) {
      if (
        r.id !== request_id &&
        r.controller_device_id === connRequest.controller_device_id &&
        r.target_device_id === connRequest.target_device_id &&
        r.request_type === "pairing" &&
        r.status === "pending"
      ) {
        r.status = "expired";
      }
    }
  }

  const decisionEnvelope = {
    type: "pairing_decision",
    request_id,
    decision,
    pair,
  };
  sendToDeviceSockets(connRequest.controller_device_id, decisionEnvelope);
  sendToDeviceSockets(connRequest.target_device_id, decisionEnvelope);

  return res.json({ status: decision, pair });
}

app.get("/api/pairing/requests/pending", requireDeviceAuth, (req, res) => {
  const nowMs = Date.now();
  const pending = [];
  for (const r of connectionRequestsById.values()) {
    if (
      r.target_device_id === req.deviceId &&
      r.status === "pending" &&
      new Date(r.expires_at).getTime() > nowMs
    ) {
      const ctrlDev = devicesById.get(r.controller_device_id);
      pending.push({
        ...r,
        controller_device_name: ctrlDev?.device_name || ctrlDev?.model || "Controller Device",
        controller_user_email: ctrlDev?.model || "Paired Device",
      });
    }
  }
  pending.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
  return res.json({ requests: pending });
});

app.post("/api/pairing/create", requireDeviceAuth, strictPairingLimiter, handleCreatePairing);
app.post("/api/pairing/generate", requireDeviceAuth, strictPairingLimiter, handleCreatePairing);

app.post("/api/pairing/verify", requireDeviceAuth, strictPairingLimiter, handleVerifyPairing);
app.post("/api/pairing/claim", requireDeviceAuth, strictPairingLimiter, handleVerifyPairing);

app.post("/api/pairing/confirm", requireDeviceAuth, handleConfirmPairing);
app.post("/api/pairing/respond", requireDeviceAuth, handleConfirmPairing);

app.get("/api/pairing/:id/status", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid pairing ID." });

  const id = idCheck.data;
  const connReq = connectionRequestsById.get(id);
  if (connReq && (connReq.controller_device_id === req.deviceId || connReq.target_device_id === req.deviceId)) {
    return res.json({ type: "connection_request", record: connReq });
  }
  const token = pairingTokensById.get(id);
  if (token && token.target_device_id === req.deviceId) {
    return res.json({ type: "pairing_token", record: token });
  }
  return res.status(404).json({ error: "Pairing record not found." });
});

app.delete("/api/pairing/:pairId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.pairId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid pair UUID." });

  const pair = devicePairsById.get(idCheck.data);
  if (!pair || (pair.controller_device_id !== req.deviceId && pair.target_device_id !== req.deviceId)) {
    return res.status(404).json({ error: "Device pair not found." });
  }
  pair.status = "revoked";
  for (const sess of remoteSessionsById.values()) {
    if (sess.pair_id === pair.id && ["requested", "approved", "active"].includes(sess.status)) {
      sess.status = "ended";
      sess.ended_at = new Date().toISOString();
      sess.end_reason = "device_unpaired";
    }
  }
  return res.json({ revoked: true });
});

// ============================================================================
// 7. REMOTE SESSION API
// ============================================================================
function handleCreateSession(req, res) {
  const schema = z.object({
    controller_device_id: z.string().uuid().optional(),
    target_device_id: z.string().uuid(),
    screen_share_enabled: z.boolean().default(true),
    remote_control_enabled: z.boolean().default(true),
  });

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid session creation payload.", details: parsed.error.flatten() });
  }

  const controllerDeviceId = parsed.data.controller_device_id || req.deviceId;
  const { target_device_id, screen_share_enabled, remote_control_enabled } = parsed.data;
  if (controllerDeviceId !== req.deviceId) {
    return res.status(403).json({ error: "Controller device mismatch." });
  }
  if (controllerDeviceId === target_device_id) {
    return res.status(400).json({ error: "Controller and target devices must be distinct." });
  }

  const pair = findActivePair(controllerDeviceId, target_device_id);
  if (!pair) {
    return res.status(403).json({ error: "Devices are not actively paired." });
  }

  let activeCount = 0;
  for (const s of remoteSessionsById.values()) {
    if (s.controller_device_id === controllerDeviceId && ["requested", "approved", "active"].includes(s.status)) {
      activeCount += 1;
    }
  }
  if (activeCount >= MAX_ACTIVE_SESSIONS_PER_DEVICE) {
    return res.status(429).json({ error: `Maximum active session limit (${MAX_ACTIVE_SESSIONS_PER_DEVICE}) reached.` });
  }

  const sessionId = crypto.randomUUID();
  const targetDev = devicesById.get(target_device_id);
  const session = {
    id: sessionId,
    pair_id: pair.id,
    controller_device_id: controllerDeviceId,
    target_device_id,
    target_device_name: targetDev?.device_name || "Target Device",
    controller_user_id: controllerDeviceId,
    target_user_id: target_device_id,
    status: "requested",
    screen_share_enabled,
    remote_control_enabled,
    ice_mode: isTurnConfigured ? "TURN" : "STUN",
    started_at: new Date().toISOString(),
    ended_at: null,
  };
  remoteSessionsById.set(sessionId, session);

  sendToDeviceSockets(target_device_id, {
    type: "session_requested",
    session,
  });

  return res.status(201).json({
    session,
    ice_servers: buildIceServers(req.deviceId),
  });
}

function handleTerminateSession(req, res) {
  const idCheck = uuidSchema.safeParse(req.params.id || req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const sessionId = idCheck.data;
  const session = remoteSessionsById.get(sessionId);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(404).json({ error: "Session not found." });
  }

  session.status = "ended";
  session.ended_at = new Date().toISOString();
  session.end_reason = "user_terminated";

  const endEnvelope = {
    type: "session_end",
    session_id: sessionId,
    from_device_id: "server",
    payload: { reason: "user_terminated" },
  };
  sendToDeviceSockets(session.controller_device_id, endEnvelope);
  sendToDeviceSockets(session.target_device_id, endEnvelope);

  return res.json({ terminated: true, ended: true, session_id: sessionId });
}

app.post("/api/sessions/create", requireDeviceAuth, handleCreateSession);
app.post("/api/sessions/request", requireDeviceAuth, handleCreateSession);

app.get("/api/sessions", requireDeviceAuth, (req, res) => {
  const list = [];
  for (const s of remoteSessionsById.values()) {
    if (s.controller_device_id === req.deviceId || s.target_device_id === req.deviceId) {
      list.push(s);
    }
  }
  list.sort((a, b) => new Date(b.started_at).getTime() - new Date(a.started_at).getTime());
  return res.json({ sessions: list.slice(0, 30) });
});

app.get("/api/sessions/:id", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const session = remoteSessionsById.get(idCheck.data);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(404).json({ error: "Session not found." });
  }
  return res.json({ session, ice_servers: buildIceServers(req.deviceId) });
});

app.post("/api/sessions/:id/terminate", requireDeviceAuth, handleTerminateSession);
app.post("/api/sessions/:sessionId/end", requireDeviceAuth, handleTerminateSession);

app.post("/api/sessions/:sessionId/consent", requireDeviceAuth, (req, res) => {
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
  const session = remoteSessionsById.get(sessionId);
  if (!session || session.target_device_id !== req.deviceId) {
    return res.status(404).json({ error: "Target session not found." });
  }

  const nextStatus = parsed.data.approved ? "approved" : "rejected";
  session.status = nextStatus;
  session.remote_control_enabled = parsed.data.approved && parsed.data.accessibility_control_consented;

  sendToDeviceSockets(session.controller_device_id, {
    type: "session_consent",
    session_id: sessionId,
    approved: parsed.data.approved,
  });

  return res.json({ status: nextStatus, ice_servers: buildIceServers(req.deviceId) });
});

app.get("/api/sessions/:sessionId/ice", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const session = remoteSessionsById.get(idCheck.data);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }
  return res.json({ ice_servers: buildIceServers(req.deviceId) });
});

// Centralized Express error handlers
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

wss.on("connection", (ws, req) => {
  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("error", (err) => {
    logError("ws", "Socket error", { deviceId: ws.deviceId, error: err.message });
  });

  try {
    const reqUrl = new URL(req.url || "/", "http://localhost");
    const queryToken = reqUrl.searchParams.get("token");
    const headerAuth = req.headers.authorization || "";
    const bearerToken = headerAuth.startsWith("Bearer ") ? headerAuth.slice(7).trim() : null;
    const token = queryToken || bearerToken;
    const deviceId = reqUrl.searchParams.get("device_id");

    const claims = verifyDeviceToken(token);
    if (!claims || !deviceId || claims.device_id !== deviceId) {
      ws.close(4003, "Unauthorized device socket");
      return;
    }

    const device = ensureDeviceRecord(deviceId, { hardware_fingerprint: claims.fp_hash });
    if (device.is_revoked) {
      ws.close(4003, "Revoked device");
      return;
    }

    ws.deviceId = deviceId;
    device.is_online = true;
    device.last_seen_at = new Date().toISOString();

    if (!deviceSockets.has(deviceId)) deviceSockets.set(deviceId, new Set());
    deviceSockets.get(deviceId).add(ws);

    ws.on("message", (raw) => {
      try {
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
          device.last_seen_at = new Date().toISOString();
          return;
        }

        if (!msg.session_id || !msg.target_device_id) {
          ws.send(JSON.stringify({ type: "error", message: "Missing session_id or target_device_id" }));
          return;
        }

        const session = remoteSessionsById.get(msg.session_id);
        if (!session || !["requested", "approved", "active"].includes(session.status)) {
          ws.send(JSON.stringify({ type: "error", message: "Session is not active" }));
          return;
        }

        const isParticipant =
          (session.controller_device_id === deviceId && session.target_device_id === msg.target_device_id) ||
          (session.target_device_id === deviceId && session.controller_device_id === msg.target_device_id);

        if (!isParticipant) {
          ws.send(JSON.stringify({ type: "error", message: "Unauthorized session relay" }));
          return;
        }

        if (msg.type === "sdp_answer" && session.status === "approved") {
          session.status = "active";
        } else if (msg.type === "session_end") {
          session.status = "ended";
          session.ended_at = new Date().toISOString();
          session.end_reason = "peer_disconnected";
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

    ws.on("close", () => {
      const set = deviceSockets.get(deviceId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          deviceSockets.delete(deviceId);
          wsRateWindow.delete(deviceId);
          device.is_online = false;
          device.last_seen_at = new Date().toISOString();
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
// 9. SERVER STARTUP & GRACEFUL SHUTDOWN
// ============================================================================
server.listen(PORT, HOST, () => {
  logInfo("server", `ALH-Z Remote automatic backend listening on ${HOST}:${PORT}`);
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
