import http from "node:http";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import dotenv from "dotenv";
import pairingRoutes from "./pairing/pairingRoutes.js";
import sessionRoutes from "./sessions/sessionRoutes.js";
import { apiLimiter, requireSupabaseAuth, supabaseAdmin } from "./security/security.js";
import { attachSignalingServer } from "./signaling/wsSignalingServer.js";

dotenv.config();

const app = express();
app.use(helmet());
app.use(
  cors({
    origin: (origin, cb) => {
      const allowed = (process.env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
      if (!origin || allowed.includes(origin)) return cb(null, true);
      return cb(new Error("CORS origin not permitted"));
    },
  })
);
app.use(express.json({ limit: "1mb" }));
app.use("/api", apiLimiter);

app.get("/health", async (_req, res) => {
  const { data: maintenance } = await supabaseAdmin
    .from("system_settings")
    .select("value")
    .eq("key", "maintenance_mode")
    .maybeSingle();
  res.json({
    ok: true,
    service: "alh-z-remote-backend",
    maintenance: maintenance?.value || { enabled: false },
  });
});

app.use("/api/pairing", pairingRoutes);
app.use("/api/sessions", sessionRoutes);

app.get("/api/devices/me", requireSupabaseAuth, async (req, res) => {
  const { data, error } = await supabaseAdmin
    .from("devices")
    .select("*, device_status(*)")
    .eq("owner_id", req.user.id)
    .eq("is_revoked", false)
    .order("last_seen_at", { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json({ devices: data });
});

const port = Number(process.env.PORT || 8080);
const server = http.createServer(app);
attachSignalingServer(server);

server.listen(port, () => {
  console.log(`[ALH-Z Remote Backend] HTTP + WSS Signaling listening on port ${port}`);
});
