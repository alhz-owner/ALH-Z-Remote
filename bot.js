import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

/**
 * ALH-Z Remote — Telegram Bot Integration Module (bot.js)
 *
 * Security Invariants:
 * 1. Keep BOT_TOKEN exclusively on the Render backend server (never inside the Android APK).
 * 2. Production credentials MUST come from Render environment variables:
 *    TELEGRAM_BOT_TOKEN and TELEGRAM_ADMIN_ID.
 * 3. Every incoming Telegram message/command validates sender & chat ID against ADMIN_ID.
 * 4. Bot credentials are never logged or returned in HTTP/WebSocket responses.
 */

// Clearly documented configuration fields (Render env vars override placeholders)
export const BOT_TOKEN = (
  process.env.TELEGRAM_BOT_TOKEN ||
  process.env.BOT_TOKEN ||
  "YOUR_TELEGRAM_BOT_TOKEN"
).trim();

export const ADMIN_ID = (
  process.env.TELEGRAM_ADMIN_ID ||
  process.env.ADMIN_ID ||
  "YOUR_TELEGRAM_ADMIN_ID"
).trim();

const TELEGRAM_API_BASE = (
  process.env.TELEGRAM_API_BASE || "https://api.telegram.org"
).trim().replace(/\/+$/, "");

const PLACEHOLDER_TOKENS = new Set([
  "",
  "YOUR_TELEGRAM_BOT_TOKEN",
  "CHANGE_ME",
  "PLACEHOLDER",
]);

const PLACEHOLDER_ADMINS = new Set([
  "",
  "YOUR_TELEGRAM_ADMIN_ID",
  "CHANGE_ME",
  "PLACEHOLDER",
]);

export function isBotTokenConfigured(token = BOT_TOKEN) {
  return Boolean(token && !PLACEHOLDER_TOKENS.has(token) && token.includes(":"));
}

export function isAdminIdConfigured(adminId = ADMIN_ID) {
  return Boolean(adminId && !PLACEHOLDER_ADMINS.has(adminId) && /^-?\d+$/.test(adminId));
}

export function maskAdminId(adminId = ADMIN_ID) {
  if (!isAdminIdConfigured(adminId)) return "Not configured";
  if (adminId.length <= 4) return "****";
  return `${adminId.slice(0, 2)}***${adminId.slice(-2)}`;
}

export function formatBytesHuman(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function normalizeCategoryLabel(category) {
  switch (String(category || "").toLowerCase()) {
    case "gallery":
    case "photo":
    case "gallery_photo":
      return "Selected Gallery Photo";
    case "video":
    case "gallery_video":
    case "camera_video":
      return "Selected Video";
    case "audio":
    case "audio_file":
      return "Selected Audio File";
    case "audio_recording":
      return "Authorized Audio Recording";
    case "downloads":
    case "download":
      return "Selected Download File";
    case "documents":
    case "document":
      return "Selected Document";
    case "screenshot":
      return "Authorized Screenshot";
    case "screenshot_annotated":
      return "Authorized Annotated Screenshot";
    case "screen_recording":
      return "Authorized Screen Recording";
    case "sms":
      return "User-Approved SMS Item (Redacted)";
    case "notification":
      return "User-Approved Notification (Redacted)";
    default:
      return "Authorized File";
  }
}

export function buildTelegramDeliveryMessage(transfer) {
  const timestamp = transfer.capture_time || transfer.completed_at || transfer.updated_at || transfer.created_at || new Date().toISOString();
  const catLower = String(transfer.category || "").toLowerCase();
  if (catLower === "screenshot_annotated" || (catLower === "screenshot" && transfer.snapshot_id)) {
    const devLabel = transfer.target_device_id
      ? `${transfer.target_device_name || "Android Target Device"} (${transfer.target_device_id})`
      : (transfer.target_device_name || "Android Target Device");
    const countStr = transfer.detected_element_count != null ? String(transfer.detected_element_count) : "0";
    return [
      "ALH-Z REMOTE — SCREENSHOT",
      "",
      `Device: ${devLabel}`,
      `Snapshot ID: ${transfer.snapshot_id || "N/A"}`,
      `Detected Elements: ${countStr}`,
      `Capture Time: ${timestamp}`,
      "",
      "Status: Screenshot Captured Successfully.",
    ].join("\n");
  }
  const lines = [
    "ALH-Z Remote",
    `Target Device: ${transfer.target_device_name || "Android Target Device"}`,
    `File Category: ${normalizeCategoryLabel(transfer.category)}`,
    `File Name: ${transfer.file_name || "unnamed_file"}`,
    `File Size: ${formatBytesHuman(transfer.size_bytes)}`,
    `Transfer Status: ${transfer.status_label || transfer.status || "Delivered"}`,
    `Timestamp: ${timestamp}`,
    `Authorization Status: ${transfer.authorization_status || "Explicitly Approved by Target Owner"}`,
  ];
  return lines.join("\n");
}

export function escapeTelegramHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatTelegramTimestamp(input = new Date()) {
  const d = input instanceof Date ? input : new Date(input);
  const valid = Number.isNaN(d.getTime()) ? new Date() : d;
  return valid.toISOString().slice(0, 19).replace("T", " ");
}

export function buildTargetDeviceDisplay({ deviceName, manufacturer, model } = {}) {
  const cleanName = String(deviceName || "").trim();
  const cleanModel = String(model || "").trim();
  const cleanMfg = String(manufacturer || "").trim();

  if (cleanName && cleanModel) {
    if (cleanName.toLowerCase().includes(cleanModel.toLowerCase())) {
      return cleanName;
    }
    return `${cleanName} (${cleanModel})`;
  }
  if (cleanName) return cleanName;
  if (cleanMfg && cleanModel) return `${cleanMfg} ${cleanModel}`;
  return cleanModel || cleanMfg || "Android Target Device";
}

export function buildPairCodeVerificationHtml({
  targetDeviceName,
  targetDeviceModel,
  targetDeviceManufacturer,
  pairCode,
  timestamp,
} = {}) {
  const deviceLabel = escapeTelegramHtml(
    buildTargetDeviceDisplay({
      deviceName: targetDeviceName,
      manufacturer: targetDeviceManufacturer,
      model: targetDeviceModel,
    })
  );
  const serverTimestamp = escapeTelegramHtml(formatTelegramTimestamp(timestamp || new Date()));
  const safePairCode = escapeTelegramHtml(String(pairCode || "").trim());

  return [
    "<b>ALH-Z REMOTE CONTROL</b>",
    "",
    "<b>TARGET DEVICE</b>",
    "",
    `Target Device: ${deviceLabel}`,
    "",
    `<b>TIMESTAMP:</b> ${serverTimestamp}`,
    "",
    "<b>Pair Code Verification</b>",
    "",
    `<code><b>${safePairCode}</b></code>`,
    "",
    "<b>SUPPORT:</b> <a href=\"https://t.me/TeamALHzOwner\">t.me/TeamALHzOwner</a>",
  ].join("\n");
}

function resolveTelegramSendEndpoint(mimeType, fileName, category) {
  const mime = String(mimeType || "").toLowerCase();
  const lowerName = String(fileName || "").toLowerCase();
  const cat = String(category || "").toLowerCase();

  if (
    mime.startsWith("image/") &&
    !mime.includes("svg") &&
    (cat.includes("photo") || cat === "gallery" || cat === "screenshot" || cat === "screenshot_annotated" || /\.(jpe?g|png|webp)$/i.test(lowerName))
  ) {
    return { method: "sendPhoto", fieldName: "photo" };
  }
  if (
    mime.startsWith("video/") ||
    cat.includes("video") ||
    cat === "screen_recording" ||
    /\.(mp4|mov|mkv|webm)$/i.test(lowerName)
  ) {
    return { method: "sendVideo", fieldName: "video" };
  }
  if (
    mime.startsWith("audio/") ||
    cat.includes("audio") ||
    /\.(m4a|mp3|ogg|wav|aac)$/i.test(lowerName)
  ) {
    return { method: "sendAudio", fieldName: "audio" };
  }
  return { method: "sendDocument", fieldName: "document" };
}

/**
 * Creates and manages the Render-hosted Telegram Bot bridge without exposing secrets.
 *
 * @param {object} deps
 */
export function createTelegramBotBridge(deps) {
  const {
    tempUploadRoot,
    getSnapshotState,
    stopActiveTransfers,
    disconnectActiveSessions,
    logInfo = () => {},
    logError = () => {},
  } = deps;

  const token = String(deps?.botToken ?? BOT_TOKEN).trim();
  const adminId = String(deps?.adminId ?? ADMIN_ID).trim();
  const apiBase = String(deps?.telegramApiBase ?? TELEGRAM_API_BASE).trim().replace(/\/+$/, "");
  const tokenConfigured = isBotTokenConfigured(token);
  const adminConfigured = isAdminIdConfigured(adminId);

  let pollingRunning = false;
  let stopRequested = false;
  let pollAbortController = null;
  let pollOffset = 0;
  let botConnected = false;
  let botUsername = "";
  let lastError = "";
  let lastPollAt = "";
  let consecutiveFailures = 0;
  let confirmationAttemptedForConnection = false;
  let confirmationDelivered = false;
  let hadPreviousConnection = false;

  async function callTelegramJson(method, bodyObj = null, timeoutMs = 15_000) {
    if (!tokenConfigured) {
      throw new Error("TELEGRAM_BOT_TOKEN is not configured on Render.");
    }
    const url = `${apiBase}/bot${token}/${method}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj || {}),
        signal: controller.signal,
      });
      const json = await resp.json().catch(() => ({}));
      if (!resp.ok || !json?.ok) {
        const safeMsg = json?.description || `Telegram API HTTP ${resp.status}`;
        throw new Error(safeMsg);
      }
      return json.result;
    } finally {
      clearTimeout(timer);
    }
  }

  async function sendTextToChat(chatId, text, options = {}) {
    if (!tokenConfigured) return null;
    const chunks = [];
    const raw = String(text || "");
    for (let i = 0; i < raw.length; i += 3800) {
      chunks.push(raw.slice(i, i + 3800));
    }
    let lastRes = null;
    for (const part of chunks) {
      const payload = {
        chat_id: chatId,
        text: part,
        disable_web_page_preview: options.disableWebPagePreview ?? true,
      };
      if (options.parseMode) {
        payload.parse_mode = options.parseMode;
      }
      lastRes = await callTelegramJson("sendMessage", payload);
    }
    return lastRes;
  }

  async function notifyAdminText(text) {
    if (!tokenConfigured || !adminConfigured) return false;
    try {
      await sendTextToChat(adminId, text);
      return true;
    } catch (err) {
      lastError = sanitizeBotError(err?.message);
      logError("telegram", "Admin message failed", { error: lastError });
      return false;
    }
  }

  function sanitizeBotError(msg) {
    const raw = String(msg || "Telegram request failed");
    return tokenConfigured ? raw.split(token).join("[REDACTED_TOKEN]") : raw;
  }

  async function maybeSendConnectionConfirmation(reason = "Connected") {
    if (!tokenConfigured || !adminConfigured || confirmationAttemptedForConnection) {
      return false;
    }
    confirmationAttemptedForConnection = true;
    const snap = getSnapshotState();
    const lines = [
      `ALH-Z Remote — Telegram Bot ${reason}`,
      `Bot Status: Connected & Polling Active`,
      `Bot Username: ${botUsername ? `@${botUsername}` : "Authorized Bot"}`,
      `Authorization: Verified Admin (${maskAdminId(adminId)})`,
      `Backend Status: Online (uptime ${snap.uptimeSeconds}s)`,
      `Connected Devices: ${snap.connectedDevices} / ${snap.registeredDevices}`,
      `Active Sessions: ${snap.activeSessions.length}`,
      `Timestamp: ${new Date().toISOString()}`,
      "",
      "Confirmation: Bot connection established. Send /help to view all commands.",
    ];
    try {
      await sendTextToChat(adminId, lines.join("\n"));
      confirmationDelivered = true;
      lastError = "";
      logInfo("telegram", "Sent Telegram bot connection confirmation message", {
        reason,
        botUsername,
        admin: maskAdminId(adminId),
      });
      return true;
    } catch (err) {
      confirmationDelivered = false;
      const safeErr = sanitizeBotError(err?.message);
      const needsUserStart =
        /can't initiate conversation|chat not found|bot was blocked/i.test(safeErr);
      lastError = needsUserStart
        ? "Bot connected. Open the bot in Telegram and send /start once to receive messages."
        : safeErr;
      logError("telegram", "Bot connection confirmation message failed", {
        reason,
        error: safeErr,
      });
      return false;
    }
  }

  function isAuthorizedSender(message) {
    if (!adminConfigured || !message) return false;
    const fromId = message.from?.id != null ? String(message.from.id) : "";
    const chatId = message.chat?.id != null ? String(message.chat.id) : "";
    return fromId === adminId && chatId === adminId;
  }

  async function handleAuthorizedCommand(command, message) {
    const chatId = String(message.chat.id);
    const snap = getSnapshotState();

    switch (command) {
      case "/start": {
        confirmationAttemptedForConnection = true;
        confirmationDelivered = true;
        lastError = "";
        const lines = [
          "ALH-Z Remote — Telegram Bot Connected",
          `Authorization: Verified Admin (${maskAdminId(adminId)})`,
          `Backend Status: Online (uptime ${snap.uptimeSeconds}s)`,
          `Connected Devices: ${snap.connectedDevices} / ${snap.registeredDevices}`,
          `Active Sessions: ${snap.activeSessions.length}`,
          "",
          "Security Notice: Files, screenshots, recordings, SMS, and notifications are ONLY delivered after explicit consent on the Target Android device.",
          "",
          "Send /help to view all commands.",
        ];
        await sendTextToChat(chatId, lines.join("\n"));
        break;
      }

      case "/help": {
        const helpText = [
          "ALH-Z Remote Bot Commands:",
          "/start — Verify bot & admin authorization",
          "/status — Backend, TURN, Telegram & transfer status",
          "/devices — Paired & connected Android devices",
          "/sessions — Active & recent remote sessions",
          "/stop_transfer — Cancel active authorized transfers",
          "/disconnect — Terminate active remote session(s)",
          "/help — Show this command reference",
        ].join("\n");
        await sendTextToChat(chatId, helpText);
        break;
      }

      case "/status": {
        const lines = [
          "ALH-Z Remote — System Status",
          `Bot Connected: ${botConnected ? "Yes" : "Standby"} (${botUsername ? `@${botUsername}` : "bot"})`,
          `Backend Uptime: ${snap.uptimeSeconds}s`,
          `TURN Relay: ${snap.turnConfigured ? "Configured" : "STUN Only (no TURN env set)"}`,
          `Registered Devices: ${snap.registeredDevices}`,
          `Online Devices (WS): ${snap.connectedDevices}`,
          `Active Sessions: ${snap.activeSessions.length}`,
          `Active File Transfers: ${snap.activeTransfers.length}`,
          `Recent Completed Transfers: ${snap.recentTransfers.length}`,
          `Timestamp: ${new Date().toISOString()}`,
        ];
        await sendTextToChat(chatId, lines.join("\n"));
        break;
      }

      case "/devices": {
        if (!snap.devices.length) {
          await sendTextToChat(chatId, "ALH-Z Remote — No devices registered on backend yet.");
          break;
        }
        const blocks = snap.devices.slice(0, 12).map((d, idx) => {
          const tel = d.telemetry || {};
          return [
            `${idx + 1}. ${d.device_name || "Android Device"}`,
            `   Model: ${d.manufacturer || ""} ${d.model || "Unknown"}`.trim(),
            `   Android: ${d.android_version || "?"} (SDK ${d.sdk_int || "?"})`,
            `   Connection: ${d.is_online ? "Online" : "Offline"} (${d.ws_online ? "WebSocket Live" : "HTTP"})`,
            `   Battery: ${tel.batteryPercent != null ? `${tel.batteryPercent}%` : "Unknown"} | Network: ${tel.networkType || "Unknown"}`,
            `   Background Service: ${d.active_session_status || "Idle"}`,
            `   Last Seen: ${d.last_seen_at || "Unknown"}`,
          ].join("\n");
        });
        await sendTextToChat(chatId, `ALH-Z Remote — Devices (${snap.devices.length})\n\n${blocks.join("\n\n")}`);
        break;
      }

      case "/sessions": {
        if (!snap.sessions.length) {
          await sendTextToChat(chatId, "ALH-Z Remote — No active or recent remote sessions.");
          break;
        }
        const blocks = snap.sessions.slice(0, 10).map((s, idx) => {
          return [
            `${idx + 1}. Session ${s.id.slice(0, 8)} (${String(s.status || "").toUpperCase()})`,
            `   Target: ${s.target_device_name || s.target_device_id}`,
            `   Controller: ${s.controller_device_name || s.controller_device_id}`,
            `   Screen Share: ${s.screen_share_enabled ? "Enabled" : "Off"} | ICE: ${s.ice_mode || "STUN"}`,
            `   Started: ${s.started_at || "Unknown"}`,
          ].join("\n");
        });
        await sendTextToChat(chatId, `ALH-Z Remote — Sessions (${snap.sessions.length})\n\n${blocks.join("\n\n")}`);
        break;
      }

      case "/stop_transfer": {
        const stoppedCount = await stopActiveTransfers("Stopped by Telegram Admin (/stop_transfer)");
        await sendTextToChat(
          chatId,
          stoppedCount > 0
            ? `ALH-Z Remote: Cancelled ${stoppedCount} active transfer(s) and cleaned temporary files.`
            : "ALH-Z Remote: No active Telegram transfers were running."
        );
        break;
      }

      case "/disconnect": {
        const endedCount = await disconnectActiveSessions("Disconnected by Telegram Admin (/disconnect)");
        await sendTextToChat(
          chatId,
          endedCount > 0
            ? `ALH-Z Remote: Terminated ${endedCount} active remote session(s) cleanly.`
            : "ALH-Z Remote: No active remote sessions to disconnect."
        );
        break;
      }

      default: {
        await sendTextToChat(chatId, `Unknown command "${command}". Send /help for supported commands.`);
      }
    }
  }

  async function processUpdate(update) {
    const msg = update?.message || update?.edited_message;
    if (!msg) return;

    const chatId = msg.chat?.id;
    const fromId = msg.from?.id;
    const rawText = String(msg.text || "").trim();
    const command = rawText.split(/\s+/)[0].split("@")[0].toLowerCase();

    if (!isAuthorizedSender(msg)) {
      logError("telegram", "Rejected unauthorized Telegram user", {
        fromId: fromId != null ? String(fromId) : "unknown",
        chatId: chatId != null ? String(chatId) : "unknown",
      });
      if (chatId != null && tokenConfigured) {
        try {
          await sendTextToChat(
            String(chatId),
            "Unauthorized Telegram user. Only the configured ALH-Z Remote Admin ID can control this bot."
          );
        } catch {
          // Ignore reply errors for unauthorized users
        }
      }
      return;
    }

    if (command.startsWith("/")) {
      await handleAuthorizedCommand(command, msg);
    }
  }

  async function pollLoop() {
    while (!stopRequested) {
      try {
        pollAbortController = new AbortController();
        const url = `${TELEGRAM_API_BASE}/bot${token}/getUpdates?timeout=25&offset=${pollOffset}&allowed_updates=${encodeURIComponent(JSON.stringify(["message"]))}`;
        const timer = setTimeout(() => pollAbortController?.abort(), 32_000);
        let resp;
        try {
          resp = await fetch(url, { signal: pollAbortController.signal });
        } finally {
          clearTimeout(timer);
        }
        const json = await resp.json().catch(() => ({}));
        lastPollAt = new Date().toISOString();

        if (!resp.ok || !json?.ok) {
          throw new Error(json?.description || `getUpdates HTTP ${resp.status}`);
        }

        const wasRecovering = hadPreviousConnection && !botConnected;
        consecutiveFailures = 0;
        botConnected = true;
        hadPreviousConnection = true;
        if (!confirmationAttemptedForConnection) {
          if (!botUsername) {
            try {
              const me = await callTelegramJson("getMe", {}, 10_000);
              botUsername = me?.username || "";
            } catch {
              // Non-fatal; proceed with confirmation attempt
            }
          }
          await maybeSendConnectionConfirmation(wasRecovering ? "Reconnected" : "Connected");
        } else if (confirmationDelivered) {
          lastError = "";
        }

        const updates = Array.isArray(json.result) ? json.result : [];
        for (const u of updates) {
          if (typeof u.update_id === "number" && u.update_id >= pollOffset) {
            pollOffset = u.update_id + 1;
          }
          await processUpdate(u);
        }
      } catch (err) {
        if (stopRequested) break;
        const msg = sanitizeBotError(err?.message);
        if (err?.name !== "AbortError") {
          consecutiveFailures += 1;
          botConnected = false;
          if (consecutiveFailures >= 3) {
            confirmationAttemptedForConnection = false;
            confirmationDelivered = false;
          }
          lastError = msg;
          logError("telegram", "Polling cycle error", { attempt: consecutiveFailures, error: msg });
        }
        const backoffMs = Math.min(30_000, 2_000 * Math.pow(2, Math.min(consecutiveFailures, 4)));
        await new Promise((r) => setTimeout(r, backoffMs));
      }
    }
    pollingRunning = false;
  }

  async function start() {
    if (!tokenConfigured || !adminConfigured) {
      botConnected = false;
      lastError = !tokenConfigured
        ? "TELEGRAM_BOT_TOKEN not set on Render (standby)"
        : "TELEGRAM_ADMIN_ID not set on Render (standby)";
      logInfo("telegram", "Telegram bot standby (credentials not configured in Render env)", {
        tokenConfigured,
        adminConfigured,
      });
      return;
    }

    if (pollingRunning) return;
    stopRequested = false;
    pollingRunning = true;
    confirmationAttemptedForConnection = false;

    try {
      const me = await callTelegramJson("getMe", {}, 10_000);
      botUsername = me?.username || "";
      botConnected = true;
      hadPreviousConnection = true;
      lastError = "";
      logInfo("telegram", "Telegram Bot verified & polling started", {
        botUsername,
        admin: maskAdminId(adminId),
      });
      await maybeSendConnectionConfirmation("Connected");
    } catch (err) {
      botConnected = false;
      lastError = sanitizeBotError(err?.message);
      logError("telegram", "Telegram getMe verification failed", { error: lastError });
    }

    pollLoop().catch((err) => {
      logError("telegram", "Fatal poll loop error", { error: sanitizeBotError(err?.message) });
    });
  }

  function stop() {
    stopRequested = true;
    pollingRunning = false;
    botConnected = false;
    try {
      pollAbortController?.abort();
    } catch {
      // Ignore abort errors
    }
  }

  function assertSafeTempPath(filePath) {
    const resolvedRoot = path.resolve(tempUploadRoot);
    const resolvedTarget = path.resolve(filePath);
    if (!resolvedTarget.startsWith(resolvedRoot + path.sep)) {
      throw new Error("Unsafe temporary file path rejected.");
    }
    return resolvedTarget;
  }

  /**
   * Sends a user-approved file or text item to the verified Telegram Admin ID.
   * Always deletes the temporary file from disk after delivery or failure.
   */
  async function deliverAuthorizedFile(transfer, tempFilePath) {
    const safePath = tempFilePath ? assertSafeTempPath(tempFilePath) : null;
    try {
      if (!tokenConfigured || !adminConfigured) {
        return {
          ok: false,
          code: "ERR_TELEGRAM_NOT_CONFIGURED",
          message: "Telegram bot credentials (TELEGRAM_BOT_TOKEN / TELEGRAM_ADMIN_ID) are not configured on Render.",
        };
      }
      if (transfer.status === "cancelled") {
        return { ok: false, code: "ERR_TRANSFER_CANCELLED", message: "Transfer was cancelled before Telegram upload." };
      }

      const caption = buildTelegramDeliveryMessage(transfer);

      if (!safePath) {
        const msgResult = await sendTextToChat(
          adminId,
          transfer.text_preview ? `${caption}\n\nApproved Content:\n${transfer.text_preview}` : caption
        );
        return {
          ok: true,
          telegramMessageId: msgResult?.message_id || null,
          message: "Delivered authorized item to Telegram Admin.",
        };
      }

      const stat = await fsp.stat(safePath);
      if (stat.size > 48 * 1024 * 1024) {
        return {
          ok: false,
          code: "ERR_TELEGRAM_FILE_TOO_LARGE",
          message: "File exceeds Telegram Bot API 50 MB limit.",
        };
      }

      const { method, fieldName } = resolveTelegramSendEndpoint(
        transfer.mime_type,
        transfer.file_name,
        transfer.category
      );

      const fileBytes = await fsp.readFile(safePath);
      const form = new FormData();
      form.append("chat_id", adminId);
      form.append("caption", caption.slice(0, 1024));
      form.append(
        fieldName,
        new Blob([fileBytes], { type: transfer.mime_type || "application/octet-stream" }),
        transfer.file_name || "alhz_file"
      );

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => controller.abort(), 90_000);
      let resp;
      let json;
      try {
        resp = await fetch(`${apiBase}/bot${token}/${method}`, {
          method: "POST",
          body: form,
          signal: controller.signal,
        });
        json = await resp.json().catch(() => ({}));
      } finally {
        clearTimeout(timeoutHandle);
      }

      if (!resp.ok || !json?.ok) {
        const errMsg = sanitizeBotError(json?.description || `Telegram HTTP ${resp.status}`);
        lastError = errMsg;
        return {
          ok: false,
          code: "ERR_TELEGRAM_DELIVERY",
          message: errMsg,
        };
      }

      botConnected = true;
      lastError = "";
      return {
        ok: true,
        telegramMessageId: json.result?.message_id || null,
        message: `Delivered ${transfer.file_name} via Telegram (${method}).`,
      };
    } catch (err) {
      const safeErr = sanitizeBotError(err?.message);
      lastError = safeErr;
      return {
        ok: false,
        code: "ERR_TELEGRAM_EXCEPTION",
        message: safeErr,
      };
    } finally {
      if (safePath && fs.existsSync(safePath)) {
        await fsp.rm(safePath, { force: true }).catch(() => {});
      }
    }
  }

  function getStatusSummary() {
    return {
      configured: tokenConfigured && adminConfigured,
      token_configured: tokenConfigured,
      admin_configured: adminConfigured,
      bot_connected: botConnected,
      bot_username: botUsername || "",
      masked_admin_id: maskAdminId(adminId),
      last_error: lastError,
      last_poll_at: lastPollAt,
    };
  }

  async function sendPairCodeVerificationNotice({
    targetDeviceName,
    targetDeviceModel,
    targetDeviceManufacturer,
    pairCode,
    timestamp = new Date(),
  }) {
    const formattedTimestamp = formatTelegramTimestamp(timestamp);
    const formattedHtml = buildPairCodeVerificationHtml({
      targetDeviceName,
      targetDeviceModel,
      targetDeviceManufacturer,
      pairCode,
      timestamp: formattedTimestamp,
    });

    if (!tokenConfigured || !adminConfigured) {
      return {
        ok: false,
        code: "ERR_TELEGRAM_NOT_CONFIGURED",
        message: "Telegram bot credentials (TELEGRAM_BOT_TOKEN / TELEGRAM_ADMIN_ID) are not configured on Render.",
        formattedHtml,
        timestamp: formattedTimestamp,
      };
    }

    try {
      const msgResult = await sendTextToChat(adminId, formattedHtml, {
        parseMode: "HTML",
        disableWebPagePreview: true,
      });
      botConnected = true;
      lastError = "";
      return {
        ok: true,
        telegramMessageId: msgResult?.message_id || null,
        formattedHtml,
        timestamp: formattedTimestamp,
        message: "Pair Code Verification sent to Telegram Admin.",
      };
    } catch (err) {
      const safeErr = sanitizeBotError(err?.message);
      lastError = safeErr;
      return {
        ok: false,
        code: "ERR_TELEGRAM_EXCEPTION",
        message: safeErr,
        formattedHtml,
        timestamp: formattedTimestamp,
      };
    }
  }

  return {
    start,
    stop,
    deliverAuthorizedFile,
    sendPairCodeVerificationNotice,
    notifyAdminText,
    getStatusSummary,
    generateTransferToken: () => crypto.randomBytes(24).toString("hex"),
  };
}
