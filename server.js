// server.ts
import "dotenv/config";
import express2 from "express";
import http4 from "node:http";
import { fileURLToPath } from "node:url";
import path2 from "node:path";
import fs2 from "node:fs";

// server/config.ts
function parseIntEnv(value, fallback, min, max) {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}
function parsePortList(value, fallback) {
  if (!value || !value.trim()) return fallback;
  const ports = value.split(",").map((p) => Number.parseInt(p.trim(), 10)).filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535);
  return ports.length > 0 ? Array.from(new Set(ports)).sort((a, b) => a - b) : fallback;
}
function parseServerList(value, fallback) {
  if (!value || !value.trim()) return fallback;
  const servers = value.split(",").map((s) => s.trim()).filter((s) => /^[0-9a-fA-F.:]+$/.test(s) && s.length <= 64);
  return servers.length > 0 ? Array.from(new Set(servers)).slice(0, 6) : fallback;
}
var DEFAULT_ALLOWED_PORTS = [
  80,
  443,
  8080,
  8443,
  8e3,
  8888,
  21,
  53,
  123,
  587,
  993,
  995,
  5222,
  5228
];
var DEFAULT_DNS_FALLBACKS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
var PERFORMANCE_PROFILES = {
  balanced: {
    id: "balanced",
    label: "Balanced",
    description: "Recommended equilibrium for Railway standard containers (good speed with modest memory).",
    settings: {
      maxConnections: 200,
      connectionTimeoutMs: 15e3,
      idleTimeoutMs: 6e4,
      dnsCacheMaxEntries: 500,
      dnsCacheTtlMs: 6e4,
      monitoringIntervalMs: 2e3,
      rateLimitMaxPerMinute: 180,
      httpKeepAlive: true
    }
  },
  performance: {
    id: "performance",
    label: "Performance",
    description: "Larger DNS cache, higher concurrency cap, faster timeouts, and persistent upstream HTTP keep-alive.",
    settings: {
      maxConnections: 400,
      connectionTimeoutMs: 1e4,
      idleTimeoutMs: 9e4,
      dnsCacheMaxEntries: 2e3,
      dnsCacheTtlMs: 3e5,
      monitoringIntervalMs: 2e3,
      rateLimitMaxPerMinute: 360,
      httpKeepAlive: true
    }
  },
  max_stability: {
    id: "max_stability",
    label: "Maximum Stability",
    description: "Conservative timeouts, stricter per-IP rate limiting, and resilient socket lifecycle for long sessions.",
    settings: {
      maxConnections: 150,
      connectionTimeoutMs: 25e3,
      idleTimeoutMs: 12e4,
      dnsCacheMaxEntries: 800,
      dnsCacheTtlMs: 12e4,
      monitoringIntervalMs: 3e3,
      rateLimitMaxPerMinute: 120,
      httpKeepAlive: false
    }
  },
  low_resource: {
    id: "low_resource",
    label: "Low Resource",
    description: "Minimizes RAM, DNS cache footprint, and telemetry frequency for tight free/hobby containers.",
    settings: {
      maxConnections: 80,
      connectionTimeoutMs: 12e3,
      idleTimeoutMs: 35e3,
      dnsCacheMaxEntries: 150,
      dnsCacheTtlMs: 45e3,
      monitoringIntervalMs: 5e3,
      rateLimitMaxPerMinute: 100,
      httpKeepAlive: false
    }
  }
};
function loadEnvConfig() {
  const apiPort = parseIntEnv(process.env.PORT, 3e3, 1, 65535);
  const isProduction = process.env.NODE_ENV?.trim().toLowerCase() === "production";
  const isRailway = Boolean(
    process.env.RAILWAY_ENVIRONMENT || process.env.RAILWAY_PROJECT_ID || process.env.RAILWAY_SERVICE_ID || process.env.RAILWAY_PUBLIC_DOMAIN
  );
  const publicHost = process.env.PUBLIC_PROXY_HOST?.trim() || process.env.RAILWAY_TCP_PROXY_DOMAIN?.trim() || process.env.RAILWAY_PUBLIC_DOMAIN?.trim() || "";
  const adblockEnvRaw = process.env.ADBLOCK_ENABLED?.trim().toLowerCase();
  const adblockEnabledEnv = adblockEnvRaw === "true" ? true : adblockEnvRaw === "false" ? false : null;
  const adblockAutoUpdateEnv = process.env.ADBLOCK_AUTO_UPDATE?.trim().toLowerCase() === "true";
  const sessionDefaultTtlHours = parseIntEnv(process.env.SESSION_DEFAULT_TTL_HOURS, 168, 1, 720);
  return {
    apiPort,
    isProduction,
    isRailway,
    publicHost,
    proxyBindHost: process.env.PROXY_BIND_HOST?.trim() || "0.0.0.0",
    frontendOrigin: process.env.FRONTEND_ORIGIN?.trim() || "",
    adminSecret: process.env.ADMIN_SECRET?.trim() || "",
    proxyUsernameEnv: process.env.PROXY_USERNAME?.trim() || "",
    proxyPasswordHashEnv: process.env.PROXY_PASSWORD_HASH?.trim() || "",
    adblockEnabledEnv,
    adblockAutoUpdateEnv,
    sessionDefaultTtlHours,
    explicitHttpProxyPort: Boolean(process.env.HTTP_PROXY_PORT?.trim()),
    explicitSocks4ProxyPort: Boolean(process.env.SOCKS4_PROXY_PORT?.trim()),
    explicitSocks5ProxyPort: Boolean(process.env.SOCKS5_PROXY_PORT?.trim()),
    dataDir: process.env.DATA_DIR?.trim() || "",
    defaultSettings: {
      publicHost,
      httpProxyPort: parseIntEnv(process.env.HTTP_PROXY_PORT, 10808, 1024, 65535),
      socks4ProxyPort: parseIntEnv(process.env.SOCKS4_PROXY_PORT, 10804, 1024, 65535),
      socks5ProxyPort: parseIntEnv(process.env.SOCKS5_PROXY_PORT, 10805, 1024, 65535),
      maxConnections: parseIntEnv(process.env.MAX_CONNECTIONS, 200, 5, 5e3),
      connectionTimeoutMs: parseIntEnv(process.env.CONNECTION_TIMEOUT, 15e3, 1e3, 12e4),
      idleTimeoutMs: parseIntEnv(process.env.IDLE_TIMEOUT, 6e4, 5e3, 6e5),
      allowedDestinationPorts: parsePortList(
        process.env.ALLOWED_DESTINATION_PORTS,
        DEFAULT_ALLOWED_PORTS
      ),
      rateLimitMaxPerMinute: parseIntEnv(process.env.RATE_LIMIT_PER_MIN, 180, 10, 5e3),
      bruteForceMaxAttempts: parseIntEnv(process.env.BRUTE_FORCE_MAX_ATTEMPTS, 8, 3, 50),
      bruteForceLockoutMs: parseIntEnv(process.env.BRUTE_FORCE_LOCKOUT_MS, 5 * 60 * 1e3, 1e4, 36e5),
      dnsCacheMaxEntries: parseIntEnv(process.env.DNS_CACHE_MAX_ENTRIES, 500, 50, 1e4),
      dnsCacheTtlMs: parseIntEnv(process.env.DNS_CACHE_TTL_MS, 6e4, 5e3, 36e5),
      dnsFallbackServers: parseServerList(process.env.DNS_FALLBACK_SERVERS, DEFAULT_DNS_FALLBACKS),
      monitoringIntervalMs: 2e3,
      allowIpv6: true,
      performanceMode: "balanced",
      httpKeepAlive: true,
      defaultSessionTtlHours: sessionDefaultTtlHours
    }
  };
}

// server/store.ts
import fs from "node:fs";
import path from "node:path";

// server/security/auth.ts
import crypto from "node:crypto";
var SCRYPT_KEYLEN = 64;
var DEFAULT_ACCESS_TTL_MS = 2 * 60 * 60 * 1e3;
var NON_REMEMBER_REFRESH_TTL_MS = 12 * 60 * 60 * 1e3;
var MAX_SESSIONS = 100;
var ACCESS_COOKIE_NAME = "ax_access";
var REFRESH_COOKIE_NAME = "ax_refresh";
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN).toString("hex");
  return `scrypt:${salt}:${derived}`;
}
function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}
function isValidScryptHash(storedHash) {
  if (!storedHash || typeof storedHash !== "string") return false;
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexKey] = parts;
  if (!salt || salt.length < 8 || /\s/.test(salt)) return false;
  if (!hexKey || hexKey.length !== SCRYPT_KEYLEN * 2 || !/^[0-9a-f]+$/i.test(hexKey)) return false;
  return true;
}
function verifyPasswordHash(plain, storedHash) {
  if (!plain || !isValidScryptHash(storedHash)) return false;
  const [, salt, hexKey] = storedHash.split(":");
  try {
    const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(hexKey, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}
function safeCompareStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const digestA = crypto.createHash("sha256").update(a).digest();
  const digestB = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}
function deriveDeviceLabel(userAgent) {
  const ua = userAgent || "";
  const os2 = /Android/i.test(ua) ? "Android" : /iPhone|iPad|iOS/i.test(ua) ? "iOS" : /Windows/i.test(ua) ? "Windows" : /Mac OS X|Macintosh/i.test(ua) ? "macOS" : /Linux/i.test(ua) ? "Linux" : "Device";
  const browser = /Edg\//i.test(ua) ? "Edge" : /Firefox\//i.test(ua) ? "Firefox" : /Chrome\//i.test(ua) ? "Chrome" : /Safari\//i.test(ua) ? "Safari" : /curl\//i.test(ua) ? "CLI" : "Browser";
  return `${browser} on ${os2}`;
}
var SessionStore = class {
  constructor(initialSessions = [], hooks) {
    this.sessions = /* @__PURE__ */ new Map();
    this.onPersist = hooks?.onPersist;
    const now = Date.now();
    for (const rec of initialSessions) {
      if (rec && rec.id && rec.accessTokenHash && rec.refreshTokenHash && rec.refreshExpiresAt > now) {
        this.sessions.set(rec.id, { ...rec });
      }
    }
  }
  persist() {
    this.onPersist?.(Array.from(this.sessions.values()));
  }
  createSession(opts) {
    this.pruneExpired();
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey) this.sessions.delete(oldestKey);
    }
    const rememberMe = Boolean(opts?.rememberMe);
    const requestedHours = opts?.durationHours ?? (rememberMe ? 168 : 12);
    const clampedHours = Math.max(1, Math.min(720, requestedHours));
    const refreshTtlMs = rememberMe ? clampedHours * 60 * 60 * 1e3 : NON_REMEMBER_REFRESH_TTL_MS;
    const now = Date.now();
    const expiresAt = now + Math.min(DEFAULT_ACCESS_TTL_MS, refreshTtlMs);
    const refreshExpiresAt = now + refreshTtlMs;
    const id = crypto.randomBytes(8).toString("hex");
    const accessToken = crypto.randomBytes(32).toString("hex");
    const refreshToken = crypto.randomBytes(32).toString("hex");
    const userAgent = (opts?.userAgent || "Unknown").slice(0, 200);
    const label = (opts?.label || deriveDeviceLabel(userAgent)).slice(0, 80);
    const record = {
      id,
      accessTokenHash: hashSessionToken(accessToken),
      refreshTokenHash: hashSessionToken(refreshToken),
      role: "admin",
      label,
      userAgent,
      ip: (opts?.ip || "unknown").slice(0, 64),
      rememberMe,
      createdAt: now,
      lastSeenAt: now,
      expiresAt,
      refreshExpiresAt
    };
    this.sessions.set(id, record);
    this.persist();
    return {
      sessionId: id,
      accessToken,
      refreshToken,
      token: accessToken,
      expiresAt,
      refreshExpiresAt,
      rememberMe
    };
  }
  findByAccessToken(token) {
    if (!token || token.length < 32) return null;
    const hash = hashSessionToken(token);
    const now = Date.now();
    for (const rec of this.sessions.values()) {
      if (safeCompareStrings(rec.accessTokenHash, hash)) {
        if (now > rec.expiresAt || now > rec.refreshExpiresAt) {
          return null;
        }
        return rec;
      }
    }
    return null;
  }
  validateToken(token) {
    const rec = this.findByAccessToken(token);
    if (!rec) return false;
    const now = Date.now();
    if (now - rec.lastSeenAt > 6e4) {
      rec.lastSeenAt = now;
      this.persist();
    } else {
      rec.lastSeenAt = now;
    }
    return true;
  }
  getSessionIdForAccessToken(token) {
    return this.findByAccessToken(token)?.id ?? null;
  }
  /**
   * Validates refresh token and rotates BOTH access & refresh tokens atomically.
   * Re-use of a rotated refresh token fails immediately.
   */
  rotateRefreshToken(refreshToken, meta) {
    if (!refreshToken || refreshToken.length < 32) return null;
    const hash = hashSessionToken(refreshToken);
    const now = Date.now();
    let matched = null;
    for (const rec of this.sessions.values()) {
      if (safeCompareStrings(rec.refreshTokenHash, hash)) {
        matched = rec;
        break;
      }
    }
    if (!matched) return null;
    if (now > matched.refreshExpiresAt) {
      this.sessions.delete(matched.id);
      this.persist();
      return null;
    }
    const newAccessToken = crypto.randomBytes(32).toString("hex");
    const newRefreshToken = crypto.randomBytes(32).toString("hex");
    const remainingMs = matched.refreshExpiresAt - now;
    const newExpiresAt = now + Math.min(DEFAULT_ACCESS_TTL_MS, remainingMs);
    matched.accessTokenHash = hashSessionToken(newAccessToken);
    matched.refreshTokenHash = hashSessionToken(newRefreshToken);
    matched.expiresAt = newExpiresAt;
    matched.lastSeenAt = now;
    if (meta?.ip) matched.ip = meta.ip.slice(0, 64);
    if (meta?.userAgent) {
      matched.userAgent = meta.userAgent.slice(0, 200);
      matched.label = deriveDeviceLabel(matched.userAgent);
    }
    this.persist();
    return {
      sessionId: matched.id,
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
      token: newAccessToken,
      expiresAt: newExpiresAt,
      refreshExpiresAt: matched.refreshExpiresAt,
      rememberMe: matched.rememberMe
    };
  }
  listSessions(currentSessionId) {
    this.pruneExpired();
    return Array.from(this.sessions.values()).map((rec) => ({
      id: rec.id,
      label: rec.label,
      userAgent: rec.userAgent,
      ip: rec.ip,
      rememberMe: rec.rememberMe,
      createdAt: rec.createdAt,
      lastSeenAt: rec.lastSeenAt,
      expiresAt: rec.expiresAt,
      refreshExpiresAt: rec.refreshExpiresAt,
      current: Boolean(currentSessionId && rec.id === currentSessionId)
    })).sort((a, b) => b.lastSeenAt - a.lastSeenAt);
  }
  revokeById(id) {
    const deleted = this.sessions.delete(id);
    if (deleted) this.persist();
    return deleted;
  }
  revokeToken(token) {
    const rec = this.findByAccessToken(token);
    if (rec) {
      this.sessions.delete(rec.id);
      this.persist();
    }
  }
  revokeByRefreshToken(refreshToken) {
    if (!refreshToken || refreshToken.length < 32) return;
    const hash = hashSessionToken(refreshToken);
    for (const [id, rec] of this.sessions.entries()) {
      if (safeCompareStrings(rec.refreshTokenHash, hash)) {
        this.sessions.delete(id);
        this.persist();
        return;
      }
    }
  }
  revokeAll() {
    const count = this.sessions.size;
    this.sessions.clear();
    this.persist();
    return count;
  }
  pruneExpired() {
    const now = Date.now();
    let changed = false;
    for (const [key, rec] of this.sessions.entries()) {
      if (now > rec.refreshExpiresAt) {
        this.sessions.delete(key);
        changed = true;
      }
    }
    if (changed) this.persist();
  }
  exportRecords() {
    return Array.from(this.sessions.values());
  }
};
function extractBearerToken(authHeader) {
  if (!authHeader) return void 0;
  const match = /^Bearer\s+([a-f0-9]{32,128})$/i.exec(authHeader.trim());
  return match?.[1];
}
function parseCookieHeader(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}
function buildAuthCookies(params) {
  const now = Date.now();
  const accessMaxAge = Math.max(60, Math.floor((params.expiresAt - now) / 1e3));
  const refreshMaxAge = Math.max(60, Math.floor((params.refreshExpiresAt - now) / 1e3));
  const isSecure = params.secure !== false;
  const attrs = isSecure ? "HttpOnly; Secure; SameSite=None; Partitioned; Path=/" : "HttpOnly; SameSite=Lax; Path=/";
  const accessCookie = `${ACCESS_COOKIE_NAME}=${encodeURIComponent(params.accessToken)}; Max-Age=${accessMaxAge}; ${attrs}`;
  const refreshCookie = params.rememberMe ? `${REFRESH_COOKIE_NAME}=${encodeURIComponent(params.refreshToken)}; Max-Age=${refreshMaxAge}; ${attrs}` : `${REFRESH_COOKIE_NAME}=${encodeURIComponent(params.refreshToken)}; ${attrs}`;
  return [accessCookie, refreshCookie];
}
function buildClearAuthCookies(secure = true) {
  const attrs = secure ? "HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=0" : "HttpOnly; SameSite=Lax; Path=/; Max-Age=0";
  return [
    `${ACCESS_COOKIE_NAME}=; ${attrs}`,
    `${REFRESH_COOKIE_NAME}=; ${attrs}`
  ];
}
function redactSecret(value) {
  if (!value) return "Not configured";
  if (value.length <= 4) return "\u2022\u2022\u2022\u2022";
  return `${value.slice(0, 2)}${"\u2022".repeat(Math.min(8, value.length - 4))}${value.slice(-2)}`;
}

// server/security/proxyAuthConfig.ts
function describeHashProblem(value) {
  if (!value) return "the value is empty";
  if (/^["'`]|["'`]$/.test(value)) return "the value is wrapped in quotes; remove them";
  if (/^PROXY_PASSWORD_HASH\s*=/i.test(value)) return 'the value includes "PROXY_PASSWORD_HASH="; keep only the part after it';
  if (/^\$2[abxy]\$/.test(value)) return "this is a bcrypt hash; only scrypt is supported";
  if (/^\$argon2/.test(value)) return "this is an argon2 hash; only scrypt is supported";
  if (!value.startsWith("scrypt:")) return 'the value does not start with "scrypt:" (a plain password does not work here)';
  const parts = value.split(":");
  if (parts.length !== 3) return 'expected exactly three parts separated by ":"';
  if (parts[1].length < 8 || /\s/.test(parts[1])) return "the salt is shorter than 8 characters or contains spaces";
  if (parts[2].length !== 128) return `the key has ${parts[2].length} characters instead of 128 (truncated or padded)`;
  return "the key contains non-hexadecimal characters";
}
function resolveProxyAuth(env, stored) {
  const fromEnv = Boolean(env.username || env.passwordHash);
  const source = fromEnv ? "env" : "dashboard";
  const { username, passwordHash } = fromEnv ? env : stored;
  const name = username.trim();
  const closed = (state, from = source) => ({
    state,
    source: from,
    username: "",
    passwordHash: null
  });
  if (!name && !passwordHash) return closed("missing", "none");
  if (!name || !passwordHash) return closed("partial");
  if (!isValidScryptHash(passwordHash)) return closed("invalid_hash");
  return { state: "configured", source, username: name, passwordHash };
}
function proxyAuthReason(status, env) {
  if (status.state === "configured") return "";
  if (status.state === "invalid_hash") {
    return status.source === "env" ? `PROXY_PASSWORD_HASH is set but invalid: ${describeHashProblem(env.passwordHash || "")}.` : "The stored dashboard password hash is invalid. Save the credentials again.";
  }
  if (status.state === "partial") {
    if (status.source === "env") {
      return `${env.username ? "PROXY_PASSWORD_HASH" : "PROXY_USERNAME"} is not set.`;
    }
    return "Stored dashboard credentials are incomplete. Save them again.";
  }
  return "PROXY_USERNAME and PROXY_PASSWORD_HASH are not set.";
}
function proxyAuthDiagnostics(status, env) {
  const ready = status.state === "configured";
  return [
    `PROXY_USERNAME_PRESENT=${Boolean(env.username)}`,
    `PROXY_PASSWORD_HASH_PRESENT=${Boolean(env.passwordHash)}`,
    `PROXY_AUTH_INITIALIZED=${ready}`,
    `PROXY_AUTH_SOURCE=${status.source}`,
    "PROXY_AUTH_ALGORITHM=scrypt",
    `PROXY_AUTH_STATUS=${ready ? "ready" : status.state}`
  ];
}

// server/store.ts
var DEFAULT_DATA_DIR = path.resolve(process.cwd(), "data");
function createDefaultAdBlockConfig(enabledOverride) {
  return {
    enabled: enabledOverride ?? false,
    autoUpdateEnabled: false,
    autoUpdateIntervalHours: 24,
    decisionCacheMaxEntries: 4e3,
    failOpen: true,
    categories: {
      general_ads: true,
      banner_ads: true,
      popup_ads: true,
      video_ads: true,
      tracking: true,
      analytics: true,
      malicious: true,
      phishing: true
    },
    customBlocklist: [],
    allowlist: ["github.com", "mozilla.org", "wikipedia.org"],
    regexRules: [],
    disabledSourceIds: [],
    remoteSources: []
  };
}
var StateStore = class {
  constructor(env) {
    this.env = env;
    this.dataDir = env.dataDir ? path.resolve(env.dataDir) : DEFAULT_DATA_DIR;
    this.stateFile = path.resolve(this.dataDir, "ax-state.json");
    this.state = {
      schemaVersion: 2,
      adminPasswordHash: null,
      proxyUsername: env.proxyUsernameEnv || "",
      proxyPasswordHash: env.proxyPasswordHashEnv || null,
      settings: { ...env.defaultSettings },
      adblock: createDefaultAdBlockConfig(env.adblockEnabledEnv),
      adblockFalsePositives: [],
      sessions: [],
      speedTests: [],
      redirectEvents: []
    };
    this.load();
  }
  ensureSafeDataDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true, mode: 448 });
    }
  }
  load() {
    try {
      if (!fs.existsSync(this.stateFile)) return;
      const raw = fs.readFileSync(this.stateFile, "utf8");
      const parsed = JSON.parse(raw);
      if (!parsed.schemaVersion || parsed.schemaVersion < 2) {
        try {
          const backupPath = path.resolve(this.dataDir, "ax-state.v1.bak.json");
          if (backupPath.startsWith(this.dataDir + path.sep) && !fs.existsSync(backupPath)) {
            fs.copyFileSync(this.stateFile, backupPath);
          }
        } catch {
        }
      }
      if (typeof parsed.adminPasswordHash === "string" && parsed.adminPasswordHash.startsWith("scrypt:")) {
        this.state.adminPasswordHash = parsed.adminPasswordHash;
      }
      const envManagesProxyAuth = this.isProxyAuthEnvManaged();
      if (!envManagesProxyAuth && typeof parsed.proxyUsername === "string" && parsed.proxyUsername.trim()) {
        this.state.proxyUsername = parsed.proxyUsername.trim();
      }
      if (!envManagesProxyAuth && typeof parsed.proxyPasswordHash === "string" && isValidScryptHash(parsed.proxyPasswordHash)) {
        this.state.proxyPasswordHash = parsed.proxyPasswordHash;
      }
      if (parsed.settings && typeof parsed.settings === "object") {
        this.state.settings = {
          ...this.state.settings,
          ...parsed.settings,
          publicHost: this.env.publicHost || parsed.settings.publicHost || "",
          httpProxyPort: this.env.explicitHttpProxyPort ? this.env.defaultSettings.httpProxyPort : parsed.settings.httpProxyPort ?? this.env.defaultSettings.httpProxyPort,
          socks4ProxyPort: this.env.explicitSocks4ProxyPort ? this.env.defaultSettings.socks4ProxyPort : parsed.settings.socks4ProxyPort ?? this.env.defaultSettings.socks4ProxyPort,
          socks5ProxyPort: this.env.explicitSocks5ProxyPort ? this.env.defaultSettings.socks5ProxyPort : parsed.settings.socks5ProxyPort ?? this.env.defaultSettings.socks5ProxyPort
        };
      }
      if (parsed.adblock && typeof parsed.adblock === "object") {
        this.state.adblock = {
          ...this.state.adblock,
          ...parsed.adblock,
          enabled: this.env.adblockEnabledEnv !== null ? this.env.adblockEnabledEnv : Boolean(parsed.adblock.enabled),
          categories: {
            ...this.state.adblock.categories,
            ...parsed.adblock.categories ?? {}
          },
          customBlocklist: Array.isArray(parsed.adblock.customBlocklist) ? parsed.adblock.customBlocklist.slice(0, 1e3) : [],
          allowlist: Array.isArray(parsed.adblock.allowlist) ? parsed.adblock.allowlist.slice(0, 1e3) : this.state.adblock.allowlist,
          regexRules: Array.isArray(parsed.adblock.regexRules) ? parsed.adblock.regexRules.slice(0, 50) : [],
          disabledSourceIds: Array.isArray(parsed.adblock.disabledSourceIds) ? parsed.adblock.disabledSourceIds.slice(0, 50) : [],
          remoteSources: Array.isArray(parsed.adblock.remoteSources) ? parsed.adblock.remoteSources.slice(0, 20) : []
        };
      }
      if (Array.isArray(parsed.adblockFalsePositives)) {
        this.state.adblockFalsePositives = parsed.adblockFalsePositives.slice(0, 100);
      }
      if (Array.isArray(parsed.sessions)) {
        const now = Date.now();
        this.state.sessions = parsed.sessions.filter((s) => s && typeof s.refreshExpiresAt === "number" && s.refreshExpiresAt > now).slice(0, 100);
      }
      if (Array.isArray(parsed.speedTests)) {
        this.state.speedTests = parsed.speedTests.slice(0, 50);
      }
      if (Array.isArray(parsed.redirectEvents)) {
        this.state.redirectEvents = parsed.redirectEvents.slice(0, 200);
      }
      this.state.schemaVersion = 2;
    } catch {
    }
  }
  save() {
    try {
      this.ensureSafeDataDir();
      const targetPath = path.resolve(this.stateFile);
      if (!targetPath.startsWith(this.dataDir + path.sep)) {
        throw new Error("Unsafe state file path");
      }
      const tmpPath = `${targetPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), { encoding: "utf8", mode: 384 });
      fs.renameSync(tmpPath, targetPath);
    } catch {
    }
  }
  getState() {
    return this.state;
  }
  isAdminSetupRequired() {
    return false;
  }
  setAdminPasswordHash(hash) {
    this.state.adminPasswordHash = hash;
    this.save();
  }
  isProxyAuthEnvManaged() {
    return Boolean(this.env.proxyUsernameEnv || this.env.proxyPasswordHashEnv);
  }
  envCredentials() {
    return { username: this.env.proxyUsernameEnv, passwordHash: this.env.proxyPasswordHashEnv || null };
  }
  getProxyAuthStatus() {
    return resolveProxyAuth(this.envCredentials(), {
      username: this.state.proxyUsername,
      passwordHash: this.state.proxyPasswordHash
    });
  }
  getProxyAuthReason() {
    return proxyAuthReason(this.getProxyAuthStatus(), this.envCredentials());
  }
  getProxyAuthDiagnostics() {
    return proxyAuthDiagnostics(this.getProxyAuthStatus(), this.envCredentials());
  }
  setProxyCredentials(username, passwordHash) {
    if (this.isProxyAuthEnvManaged()) {
      throw new Error(
        "Proxy credentials are managed by PROXY_USERNAME/PROXY_PASSWORD_HASH environment variables."
      );
    }
    if (!isValidScryptHash(passwordHash)) {
      throw new Error("Invalid proxy password hash format.");
    }
    this.state.proxyUsername = username.trim();
    this.state.proxyPasswordHash = passwordHash;
    this.save();
  }
  updateSettings(partial) {
    this.state.settings = { ...this.state.settings, ...partial };
    this.save();
    return this.state.settings;
  }
  updateAdBlock(partial) {
    this.state.adblock = {
      ...this.state.adblock,
      ...partial,
      categories: {
        ...this.state.adblock.categories,
        ...partial.categories ?? {}
      }
    };
    this.save();
    return this.state.adblock;
  }
  setSessions(sessions) {
    this.state.sessions = sessions.slice(0, 100);
    this.save();
  }
  setFalsePositives(items) {
    this.state.adblockFalsePositives = items.slice(0, 100);
    this.save();
  }
  addSpeedTest(result) {
    this.state.speedTests.unshift(result);
    if (this.state.speedTests.length > 50) {
      this.state.speedTests.length = 50;
    }
    this.save();
  }
  addRedirectEvent(event) {
    this.state.redirectEvents.unshift(event);
    if (this.state.redirectEvents.length > 200) {
      this.state.redirectEvents.length = 200;
    }
    this.save();
  }
  clearRedirectEvents() {
    this.state.redirectEvents = [];
    this.save();
  }
};

// server/security/rateLimiter.ts
var SecurityRateLimiter = class {
  constructor(windowMs = 6e4, maxRequestsPerWindow = 180, maxFailedAttempts = 8, lockoutMs = 5 * 60 * 1e3) {
    this.windowMs = windowMs;
    this.maxRequestsPerWindow = maxRequestsPerWindow;
    this.maxFailedAttempts = maxFailedAttempts;
    this.lockoutMs = lockoutMs;
    this.buckets = /* @__PURE__ */ new Map();
    this.maxBuckets = 5e3;
  }
  updateLimits(opts) {
    if (opts.maxRequestsPerWindow) this.maxRequestsPerWindow = opts.maxRequestsPerWindow;
    if (opts.maxFailedAttempts) this.maxFailedAttempts = opts.maxFailedAttempts;
    if (opts.lockoutMs) this.lockoutMs = opts.lockoutMs;
  }
  getBucket(key) {
    const now = Date.now();
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= this.maxBuckets) {
        this.prune(now);
      }
      bucket = { timestamps: [], failedAttempts: 0, lockedUntil: 0, lastActivity: now };
      this.buckets.set(key, bucket);
    }
    bucket.lastActivity = now;
    return bucket;
  }
  isLockedOut(key) {
    const bucket = this.buckets.get(key);
    if (!bucket) return { locked: false, retryAfterMs: 0 };
    const now = Date.now();
    if (bucket.lockedUntil > now) {
      return { locked: true, retryAfterMs: bucket.lockedUntil - now };
    }
    return { locked: false, retryAfterMs: 0 };
  }
  checkRateLimit(key, customLimit) {
    const now = Date.now();
    const bucket = this.getBucket(key);
    if (bucket.lockedUntil > now) {
      return { allowed: false, remaining: 0, retryAfterMs: bucket.lockedUntil - now };
    }
    const cutoff = now - this.windowMs;
    while (bucket.timestamps.length > 0 && bucket.timestamps[0] < cutoff) {
      bucket.timestamps.shift();
    }
    const limit = customLimit ?? this.maxRequestsPerWindow;
    if (bucket.timestamps.length >= limit) {
      const retryAfterMs = Math.max(500, bucket.timestamps[0] + this.windowMs - now);
      return { allowed: false, remaining: 0, retryAfterMs };
    }
    bucket.timestamps.push(now);
    return { allowed: true, remaining: Math.max(0, limit - bucket.timestamps.length), retryAfterMs: 0 };
  }
  recordAuthFailure(key) {
    const bucket = this.getBucket(key);
    const now = Date.now();
    if (bucket.lockedUntil > now) {
      return { locked: true, attempts: bucket.failedAttempts };
    }
    bucket.failedAttempts += 1;
    if (bucket.failedAttempts >= this.maxFailedAttempts) {
      bucket.lockedUntil = now + this.lockoutMs;
      return { locked: true, attempts: bucket.failedAttempts };
    }
    return { locked: false, attempts: bucket.failedAttempts };
  }
  recordAuthSuccess(key) {
    const bucket = this.buckets.get(key);
    if (bucket) {
      bucket.failedAttempts = 0;
      bucket.lockedUntil = 0;
    }
  }
  getStats() {
    const now = Date.now();
    let lockedIps = 0;
    for (const bucket of this.buckets.values()) {
      if (bucket.lockedUntil > now) lockedIps += 1;
    }
    return { trackedIps: this.buckets.size, lockedIps };
  }
  prune(now = Date.now()) {
    const staleThreshold = now - Math.max(this.windowMs, this.lockoutMs);
    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.lastActivity < staleThreshold && bucket.lockedUntil <= now) {
        this.buckets.delete(key);
      }
    }
    if (this.buckets.size >= this.maxBuckets) {
      const dropCount = Math.floor(this.maxBuckets * 0.2);
      let dropped = 0;
      for (const key of this.buckets.keys()) {
        this.buckets.delete(key);
        dropped += 1;
        if (dropped >= dropCount) break;
      }
    }
  }
  clear(key) {
    if (key) {
      this.buckets.delete(key);
    } else {
      this.buckets.clear();
    }
  }
};

// server/adblock/filterEngine.ts
import net2 from "node:net";
import crypto3 from "node:crypto";

// server/adblock/defaultLists.ts
var CURATED_FILTER_LISTS = [
  {
    id: "ax-general-ads",
    name: "AX General Advertising Core",
    category: "general_ads",
    source: "https://easylist.to/ (curated subset)",
    remoteUrl: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    license: "MIT / GPL-3.0",
    domains: [
      "doubleclick.net",
      "googlesyndication.com",
      "googleadservices.com",
      "adservice.google.com",
      "adnxs.com",
      "adsrvr.org",
      "rubiconproject.com",
      "pubmatic.com",
      "openx.net",
      "casalemedia.com",
      "advertising.com",
      "taboola.com",
      "outbrain.com",
      "mgid.com",
      "criteo.com",
      "criteo.net",
      "adcolony.com",
      "unityads.unity3d.com",
      "applovin.com",
      "vungle.com",
      "mopub.com",
      "chartboost.com",
      "inmobi.com",
      "ads.yahoo.com",
      "ads.tiktok.com",
      "ads.twitter.com"
    ]
  },
  {
    id: "ax-banner-ads",
    name: "AX Banner & Display Networks",
    category: "banner_ads",
    source: "https://github.com/StevenBlack/hosts (curated subset)",
    remoteUrl: "https://adaway.org/hosts.txt",
    license: "MIT / CC BY 3.0",
    domains: [
      "pagead2.googlesyndication.com",
      "tpc.googlesyndication.com",
      "media.net",
      "yieldmo.com",
      "smartadserver.com",
      "indexww.com",
      "33across.com",
      "sovrn.com",
      "bidswitch.net",
      "revcontent.com",
      "sharethrough.com",
      "triplelift.com",
      "gumgum.com",
      "nativo.com",
      "flashtalking.com"
    ]
  },
  {
    id: "ax-popup-ads",
    name: "AX Pop-up & Pop-under Guard",
    category: "popup_ads",
    source: "https://github.com/hagezi/dns-blocklists (curated subset)",
    remoteUrl: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
    license: "GPL-3.0",
    domains: [
      "popads.net",
      "popcash.net",
      "propellerads.com",
      "adcash.com",
      "exoclick.com",
      "juicyads.com",
      "trafficjunky.net",
      "clickadu.com",
      "hilltopads.com",
      "onclickads.net",
      "adsterra.com",
      "highcpmrevenuegate.com",
      "monetag.com"
    ]
  },
  {
    id: "ax-video-ads",
    name: "AX Video Ad Domains",
    category: "video_ads",
    source: "https://oisd.nl/ (curated subset)",
    remoteUrl: "https://small.oisd.nl/domainswild2",
    license: "Custom Non-Commercial / Attribution",
    domains: [
      "imasdk.googleapis.com",
      "spotxchange.com",
      "teads.tv",
      "springserve.com",
      "vidible.tv",
      "freewheel.tv",
      "innovid.com",
      "stickyadstv.com",
      "jwpltx.com",
      "serving-sys.com"
    ]
  },
  {
    id: "ax-tracking",
    name: "AX Cross-Site Tracking Protection",
    category: "tracking",
    source: "https://github.com/AdguardTeam/AdguardDNS (curated subset)",
    remoteUrl: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    license: "GPL-3.0",
    domains: [
      "scorecardresearch.com",
      "quantserve.com",
      "bluekai.com",
      "krxd.net",
      "exelator.com",
      "demdex.net",
      "agkn.com",
      "rlcdn.com",
      "tapad.com",
      "crwdcntrl.net",
      "branch.io",
      "adjust.com",
      "appsflyer.com",
      "kochava.com",
      "braze.com",
      "onesignal.com",
      "pixel.facebook.com",
      "connect.facebook.net",
      "bat.bing.com"
    ]
  },
  {
    id: "ax-analytics",
    name: "AX Telemetry & Analytics Trackers",
    category: "analytics",
    source: "https://github.com/crazy-max/WindowsSpyBlocker (curated subset)",
    remoteUrl: "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
    license: "MIT",
    domains: [
      "google-analytics.com",
      "ssl.google-analytics.com",
      "hotjar.com",
      "mixpanel.com",
      "fullstory.com",
      "segment.io",
      "clarity.ms",
      "browser-intake-datadoghq.com",
      "newrelic.com",
      "amplitude.com",
      "heapanalytics.com",
      "mouseflow.com",
      "luckyorange.com",
      "vortex.data.microsoft.com",
      "telemetry.mozilla.org",
      "metrics.icloud.com"
    ]
  },
  {
    id: "ax-malicious",
    name: "AX Known Malicious & Cryptomining",
    category: "malicious",
    source: "https://urlhaus.abuse.ch/ (curated patterns)",
    remoteUrl: "https://urlhaus.abuse.ch/downloads/hostfile/",
    license: "CC0",
    domains: [
      "malware-test.ax-guard.invalid",
      "coinhive.com",
      "coin-hive.com",
      "cryptoloot.pro",
      "jsecoin.com",
      "mineralt.io",
      "authedmine.com",
      "webminepool.com",
      "deepminer.net"
    ]
  },
  {
    id: "ax-phishing",
    name: "AX Phishing Protection Shield",
    category: "phishing",
    source: "https://phishing.army/ (curated patterns)",
    remoteUrl: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    license: "MIT / Public Domain",
    domains: [
      "phishing-check.ax-guard.invalid",
      "login-verify-account.ax-guard.invalid",
      "secure-bank-alert.ax-guard.invalid"
    ]
  }
];

// server/security/ipGuard.ts
import net from "node:net";
var BLOCKED_HOSTNAMES = /* @__PURE__ */ new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data"
]);
function ipv4ToInt(ip) {
  const parts = ip.split(".").map((octet) => Number.parseInt(octet, 10));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return -1;
  }
  return (parts[0] << 24 >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3] >>> 0;
}
function inCidr4(ipInt, baseIp, prefixLen) {
  const baseInt = ipv4ToInt(baseIp);
  if (baseInt < 0 || ipInt < 0) return false;
  const mask = prefixLen === 0 ? 0 : 4294967295 << 32 - prefixLen >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}
var BLOCKED_IPV4_CIDRS = [
  { base: "0.0.0.0", prefix: 8, reason: "Unspecified/current network (0.0.0.0/8) blocked" },
  { base: "10.0.0.0", prefix: 8, reason: "Private network RFC1918 (10.0.0.0/8) blocked" },
  { base: "100.64.0.0", prefix: 10, reason: "Carrier-grade NAT (100.64.0.0/10) blocked" },
  { base: "127.0.0.0", prefix: 8, reason: "Loopback address (127.0.0.0/8) blocked" },
  { base: "169.254.0.0", prefix: 16, reason: "Link-local / cloud metadata (169.254.0.0/16) blocked" },
  { base: "172.16.0.0", prefix: 12, reason: "Private network RFC1918 (172.16.0.0/12) blocked" },
  { base: "192.0.0.0", prefix: 24, reason: "IETF protocol assignment (192.0.0.0/24) blocked" },
  { base: "192.0.2.0", prefix: 24, reason: "Documentation range TEST-NET-1 blocked" },
  { base: "192.168.0.0", prefix: 16, reason: "Private network RFC1918 (192.168.0.0/16) blocked" },
  { base: "198.18.0.0", prefix: 15, reason: "Benchmark network (198.18.0.0/15) blocked" },
  { base: "198.51.100.0", prefix: 24, reason: "Documentation range TEST-NET-2 blocked" },
  { base: "203.0.113.0", prefix: 24, reason: "Documentation range TEST-NET-3 blocked" },
  { base: "224.0.0.0", prefix: 4, reason: "Multicast range (224.0.0.0/4) blocked" },
  { base: "240.0.0.0", prefix: 4, reason: "Reserved range (240.0.0.0/4) blocked" }
];
function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();
  const mappedPrefix = "::ffff:";
  if (!lower.startsWith(mappedPrefix)) return null;
  const tail = lower.slice(mappedPrefix.length);
  if (net.isIPv4(tail)) {
    return tail;
  }
  const hexParts = tail.split(":");
  if (hexParts.length === 2) {
    const hi = Number.parseInt(hexParts[0], 16);
    const lo = Number.parseInt(hexParts[1], 16);
    if (Number.isInteger(hi) && Number.isInteger(lo) && hi >= 0 && hi <= 65535 && lo >= 0 && lo <= 65535) {
      return `${hi >> 8 & 255}.${hi & 255}.${lo >> 8 & 255}.${lo & 255}`;
    }
  }
  return null;
}
function normalizeHostInput(rawHost) {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  return host;
}
function isBlockedIp(rawIp) {
  const ip = normalizeHostInput(rawIp);
  const family = net.isIP(ip);
  if (family === 4) {
    const ipInt = ipv4ToInt(ip);
    if (ipInt < 0) return { allowed: false, reason: "Invalid IPv4 address" };
    for (const range of BLOCKED_IPV4_CIDRS) {
      if (inCidr4(ipInt, range.base, range.prefix)) {
        return { allowed: false, reason: range.reason };
      }
    }
    return { allowed: true };
  }
  if (family === 6) {
    const mapped = extractMappedIpv4(ip);
    if (mapped) {
      return isBlockedIp(mapped);
    }
    if (ip === "::" || ip === "0:0:0:0:0:0:0:0") {
      return { allowed: false, reason: "IPv6 unspecified address blocked" };
    }
    if (ip === "::1" || ip === "0:0:0:0:0:0:0:1") {
      return { allowed: false, reason: "IPv6 loopback address (::1) blocked" };
    }
    const firstHextet = Number.parseInt(ip.split(":")[0] || "0", 16);
    if (Number.isInteger(firstHextet)) {
      if ((firstHextet & 65024) === 64512) {
        return { allowed: false, reason: "IPv6 unique local address (fc00::/7) blocked" };
      }
      if ((firstHextet & 65472) === 65152) {
        return { allowed: false, reason: "IPv6 link-local address (fe80::/10) blocked" };
      }
      if ((firstHextet & 65280) === 65280) {
        return { allowed: false, reason: "IPv6 multicast address (ff00::/8) blocked" };
      }
    }
    if (ip.startsWith("64:ff9b:") || ip.startsWith("2002:")) {
      return { allowed: false, reason: "IPv6 transition/NAT64 embedded address blocked" };
    }
    return { allowed: true };
  }
  return { allowed: false, reason: "Malformed IP address" };
}
function validateDestinationHost(rawHost) {
  const host = normalizeHostInput(rawHost);
  if (!host || host.length > 255) {
    return { allowed: false, reason: "Empty or oversized destination host" };
  }
  if (host.includes("\0") || /\s/.test(host)) {
    return { allowed: false, reason: "Invalid characters in destination host" };
  }
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { allowed: false, reason: `Internal hostname '${host}' blocked by SSRF policy` };
  }
  if (net.isIP(host)) {
    return isBlockedIp(host);
  }
  if (!/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.startsWith("-") || host.includes("..")) {
    return { allowed: false, reason: "Invalid hostname syntax" };
  }
  return { allowed: true };
}
function validateDestinationPort(port, allowedPorts) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: "Destination port out of range (1-65535)" };
  }
  if (allowedPorts.length > 0 && !allowedPorts.includes(port)) {
    return { allowed: false, reason: `Destination port ${port} is not allowed by outbound policy` };
  }
  return { allowed: true };
}

// server/monitoring/logger.ts
import crypto2 from "node:crypto";
var SECRET_PATTERNS = [
  [/scrypt:[a-zA-Z0-9]+:[a-f0-9]+/gi, "scrypt:[REDACTED]"],
  [/Bearer\s+[a-f0-9]{16,}/gi, "Bearer [REDACTED]"],
  [/Basic\s+[A-Za-z0-9+/=]{8,}/gi, "Basic [REDACTED]"],
  [/(password|secret|token|authorization|cookie)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]"],
  [/\/\/([^:/@\s]+):([^@/\s]+)@/g, "//$1:[REDACTED]@"]
];
function redactLogMessage(raw) {
  let msg = String(raw || "").slice(0, 600);
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    msg = msg.replace(pattern, replacement);
  }
  return msg;
}
var SystemLogger = class {
  constructor(maxEntries = 300) {
    this.entries = [];
    this.maxEntries = maxEntries;
  }
  log(level, category, message) {
    const entry = {
      id: crypto2.randomBytes(5).toString("hex"),
      timestamp: Date.now(),
      level,
      category,
      message: redactLogMessage(message)
    };
    this.entries.unshift(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.length = this.maxEntries;
    }
    return entry;
  }
  info(category, message) {
    return this.log("info", category, message);
  }
  warn(category, message) {
    return this.log("warn", category, message);
  }
  error(category, message) {
    return this.log("error", category, message);
  }
  security(category, message) {
    return this.log("security", category, message);
  }
  getLogs(opts) {
    let out = this.entries;
    if (opts?.level) out = out.filter((e) => e.level === opts.level);
    if (opts?.category) out = out.filter((e) => e.category === opts.category);
    const limit = Math.max(1, Math.min(300, opts?.limit ?? 150));
    return out.slice(0, limit);
  }
  clear() {
    this.entries = [];
  }
};
var systemLogger = new SystemLogger(300);

// server/adblock/filterEngine.ts
var MAX_REMOTE_DOMAINS_PER_SOURCE = 25e3;
var MAX_REGEX_RULES = 50;
var MAX_REGEX_LEN = 120;
var MAX_REMOTE_BYTES = 8 * 1024 * 1024;
var REMOTE_FETCH_TIMEOUT_MS = 12e3;
function normalizeDomain(raw) {
  let d = raw.trim().toLowerCase();
  if (d.startsWith("http://") || d.startsWith("https://")) {
    try {
      d = new URL(d).hostname;
    } catch {
    }
  }
  if (d.startsWith("||")) d = d.slice(2);
  if (d.endsWith("^")) d = d.slice(0, -1);
  if (d.startsWith("*.")) d = d.slice(2);
  if (d.endsWith(".")) d = d.slice(0, -1);
  return d;
}
function isValidDomainPattern(domain) {
  if (!domain || domain.length > 253) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
}
function isSafeRegexPattern(pattern) {
  const trimmed = pattern.trim();
  if (!trimmed) return { safe: false, reason: "Empty pattern" };
  if (trimmed.length > MAX_REGEX_LEN) {
    return { safe: false, reason: `Pattern exceeds max length (${MAX_REGEX_LEN})` };
  }
  if (/\\[1-9]/.test(trimmed)) {
    return { safe: false, reason: "Backreferences are not allowed" };
  }
  if (/\(\?[=!<]/.test(trimmed)) {
    return { safe: false, reason: "Lookaround assertions are not allowed" };
  }
  if (/\([^)]*[+*?][^)]*\)[+*{]/.test(trimmed)) {
    return { safe: false, reason: "Nested quantifiers are rejected for safety" };
  }
  if (/(\.\*){2,}|(\.\+){2,}/.test(trimmed)) {
    return { safe: false, reason: "Repeated unbounded wildcards are rejected for safety" };
  }
  try {
    new RegExp(trimmed, "i");
    return { safe: true };
  } catch (err) {
    return { safe: false, reason: err instanceof Error ? err.message : "Invalid regex" };
  }
}
function parseBlocklistContent(content, maxDomains = MAX_REMOTE_DOMAINS_PER_SOURCE) {
  const lines = content.split(/\r?\n/);
  const domainsSet = /* @__PURE__ */ new Set();
  let validLines = 0;
  let invalidLines = 0;
  let commentLines = 0;
  for (const rawLine of lines) {
    if (domainsSet.size >= maxDomains) break;
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("!") || line.startsWith("[")) {
      commentLines += 1;
      continue;
    }
    let candidate = "";
    if (line.startsWith("||") && line.includes("^")) {
      const m = /^\|\|([a-z0-9.-]+)\^/i.exec(line);
      candidate = m ? m[1] : "";
    } else if (/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+/.test(line)) {
      const parts = line.split(/\s+/);
      candidate = parts[1]?.split("#")[0] || "";
    } else if (!line.includes("/") && !line.includes("$") && !line.includes("##")) {
      candidate = line.split(/\s+/)[0]?.split("#")[0] || "";
    }
    const norm = normalizeDomain(candidate);
    if (norm && norm !== "localhost" && norm !== "localhost.localdomain" && norm !== "local" && norm !== "broadcasthost" && !net2.isIP(norm) && isValidDomainPattern(norm)) {
      domainsSet.add(norm);
      validLines += 1;
    } else {
      invalidLines += 1;
    }
  }
  return {
    domains: Array.from(domainsSet),
    validLines,
    invalidLines,
    commentLines
  };
}
function lookupDomainInSet(domain, set) {
  if (set.has(domain)) return domain;
  let dotIdx = domain.indexOf(".");
  while (dotIdx !== -1) {
    const parent = domain.slice(dotIdx + 1);
    if (set.has(parent)) return parent;
    dotIdx = domain.indexOf(".", dotIdx + 1);
  }
  return null;
}
var AdBlockEngine = class {
  constructor(initialConfig, initialFalsePositives = []) {
    this.allowSet = /* @__PURE__ */ new Set();
    this.customBlockSet = /* @__PURE__ */ new Set();
    this.categorySets = /* @__PURE__ */ new Map();
    this.compiledRegex = [];
    this.remoteSourceCaches = /* @__PURE__ */ new Map();
    this.decisionCache = /* @__PURE__ */ new Map();
    this.lastFilterUpdate = Date.now();
    this.filterUpdateStatus = "Loaded curated local definitions";
    this.updatingSources = /* @__PURE__ */ new Set();
    this.totalCheckedRequests = 0;
    this.totalBlockedRequests = 0;
    this.totalAllowedRequests = 0;
    this.ipLiteralBypassed = 0;
    this.cacheHits = 0;
    this.cacheMisses = 0;
    this.filterErrorCount = 0;
    this.failOpenCount = 0;
    this.uniqueBlockedDomains = /* @__PURE__ */ new Set();
    this.recentTimingsMs = [];
    this.falsePositives = [];
    this.byCategory = {
      general_ads: 0,
      banner_ads: 0,
      popup_ads: 0,
      video_ads: 0,
      tracking: 0,
      analytics: 0,
      malicious: 0,
      phishing: 0
    };
    this.recentBlocked = [];
    this.autoUpdateTimer = null;
    this.config = {
      enabled: Boolean(initialConfig.enabled),
      autoUpdateEnabled: Boolean(initialConfig.autoUpdateEnabled),
      autoUpdateIntervalHours: initialConfig.autoUpdateIntervalHours ?? 24,
      decisionCacheMaxEntries: initialConfig.decisionCacheMaxEntries ?? 4e3,
      failOpen: initialConfig.failOpen ?? true,
      categories: {
        general_ads: initialConfig.categories?.general_ads ?? true,
        banner_ads: initialConfig.categories?.banner_ads ?? true,
        popup_ads: initialConfig.categories?.popup_ads ?? true,
        video_ads: initialConfig.categories?.video_ads ?? true,
        tracking: initialConfig.categories?.tracking ?? true,
        analytics: initialConfig.categories?.analytics ?? true,
        malicious: initialConfig.categories?.malicious ?? true,
        phishing: initialConfig.categories?.phishing ?? true
      },
      customBlocklist: [...initialConfig.customBlocklist ?? []],
      allowlist: [...initialConfig.allowlist ?? []],
      regexRules: [...initialConfig.regexRules ?? []],
      disabledSourceIds: [...initialConfig.disabledSourceIds ?? []],
      remoteSources: [...initialConfig.remoteSources ?? []]
    };
    this.falsePositives = initialFalsePositives.slice(0, 100);
    this.rebuildIndexes();
  }
  getDecisionCacheLimit() {
    return Math.max(100, Math.min(2e4, this.config.decisionCacheMaxEntries ?? 4e3));
  }
  rebuildIndexes() {
    const nextAllow = new Set(
      this.config.allowlist.map(normalizeDomain).filter(isValidDomainPattern)
    );
    const nextCustom = new Set(
      this.config.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern)
    );
    const nextCategories = /* @__PURE__ */ new Map();
    const disabledSet = new Set(this.config.disabledSourceIds ?? []);
    for (const list of CURATED_FILTER_LISTS) {
      if (!this.config.categories[list.category] || disabledSet.has(list.id)) continue;
      let set = nextCategories.get(list.category);
      if (!set) {
        set = /* @__PURE__ */ new Set();
        nextCategories.set(list.category, set);
      }
      for (const domain of list.domains) {
        set.add(normalizeDomain(domain));
      }
      const cachedRemote = this.remoteSourceCaches.get(list.id);
      if (cachedRemote && cachedRemote.status === "active") {
        for (const d of cachedRemote.domains) {
          set.add(d);
        }
      }
    }
    for (const src of this.config.remoteSources ?? []) {
      if (!src.enabled || !this.config.categories[src.category]) continue;
      const cachedRemote = this.remoteSourceCaches.get(src.id);
      if (!cachedRemote || cachedRemote.status !== "active") continue;
      let set = nextCategories.get(src.category);
      if (!set) {
        set = /* @__PURE__ */ new Set();
        nextCategories.set(src.category, set);
      }
      for (const d of cachedRemote.domains) {
        set.add(d);
      }
    }
    const nextRegex = [];
    for (const rule of (this.config.regexRules ?? []).slice(0, MAX_REGEX_RULES)) {
      if (!rule.enabled) continue;
      const safety = isSafeRegexPattern(rule.pattern);
      if (!safety.safe) continue;
      try {
        nextRegex.push({ rule, regex: new RegExp(rule.pattern.trim(), "i") });
      } catch {
      }
    }
    this.allowSet = nextAllow;
    this.customBlockSet = nextCustom;
    this.categorySets = nextCategories;
    this.compiledRegex = nextRegex;
    this.decisionCache.clear();
    this.lastFilterUpdate = Date.now();
  }
  updateConfig(nextConfig) {
    this.config = {
      enabled: Boolean(nextConfig.enabled),
      autoUpdateEnabled: Boolean(nextConfig.autoUpdateEnabled ?? this.config.autoUpdateEnabled),
      autoUpdateIntervalHours: nextConfig.autoUpdateIntervalHours ?? this.config.autoUpdateIntervalHours ?? 24,
      decisionCacheMaxEntries: nextConfig.decisionCacheMaxEntries ?? this.config.decisionCacheMaxEntries ?? 4e3,
      failOpen: nextConfig.failOpen ?? this.config.failOpen ?? true,
      categories: { ...this.config.categories, ...nextConfig.categories },
      customBlocklist: Array.from(
        new Set(nextConfig.customBlocklist.map(normalizeDomain).filter(isValidDomainPattern))
      ),
      allowlist: Array.from(
        new Set(nextConfig.allowlist.map(normalizeDomain).filter(isValidDomainPattern))
      ),
      regexRules: (nextConfig.regexRules ?? this.config.regexRules ?? []).slice(0, MAX_REGEX_RULES),
      disabledSourceIds: nextConfig.disabledSourceIds ?? this.config.disabledSourceIds ?? [],
      remoteSources: nextConfig.remoteSources ?? this.config.remoteSources ?? []
    };
    this.rebuildIndexes();
    this.filterUpdateStatus = `Rules rebuilt (${this.getTotalActiveDomainCount()} active domains, ${this.compiledRegex.length} regex rules)`;
    systemLogger.info("adblock", this.filterUpdateStatus);
  }
  setEnabled(enabled) {
    this.config.enabled = enabled;
    this.decisionCache.clear();
    systemLogger.info("adblock", enabled ? "AX AdBlock enabled" : "AX AdBlock disabled (bypass mode)");
  }
  isEnabled() {
    return this.config.enabled;
  }
  getConfig() {
    return {
      enabled: this.config.enabled,
      autoUpdateEnabled: this.config.autoUpdateEnabled,
      autoUpdateIntervalHours: this.config.autoUpdateIntervalHours,
      decisionCacheMaxEntries: this.config.decisionCacheMaxEntries,
      failOpen: this.config.failOpen,
      categories: { ...this.config.categories },
      customBlocklist: [...this.config.customBlocklist],
      allowlist: [...this.config.allowlist],
      regexRules: [...this.config.regexRules ?? []],
      disabledSourceIds: [...this.config.disabledSourceIds ?? []],
      remoteSources: [...this.config.remoteSources ?? []]
    };
  }
  getTotalActiveDomainCount() {
    let count = this.customBlockSet.size;
    for (const set of this.categorySets.values()) {
      count += set.size;
    }
    return count;
  }
  getFilterLists() {
    const disabledSet = new Set(this.config.disabledSourceIds ?? []);
    const builtIn = CURATED_FILTER_LISTS.map((list) => {
      const cached = this.remoteSourceCaches.get(list.id);
      const isEnabled = Boolean(this.config.categories[list.category]) && !disabledSet.has(list.id);
      return {
        id: list.id,
        name: list.name,
        category: list.category,
        source: list.source,
        remoteUrl: list.remoteUrl,
        license: list.license,
        enabled: isEnabled,
        domainCount: cached ? Math.max(list.domains.length, cached.domains.size) : list.domains.length,
        lastUpdated: cached?.lastUpdated ?? this.lastFilterUpdate,
        status: this.updatingSources.has(list.id) ? "updating" : !isEnabled ? "disabled" : cached?.status === "error" ? "error" : "active",
        validationStatus: cached ? cached.validationStatus : "fallback",
        lastError: cached?.lastError ?? null,
        isRemoteLoaded: Boolean(cached && cached.domains.size > 0)
      };
    });
    const custom = (this.config.remoteSources ?? []).map((src) => {
      const cached = this.remoteSourceCaches.get(src.id);
      return {
        id: src.id,
        name: src.name,
        category: src.category,
        source: src.url,
        remoteUrl: src.url,
        license: "User configured",
        enabled: src.enabled && Boolean(this.config.categories[src.category]),
        domainCount: cached?.domains.size ?? 0,
        lastUpdated: cached?.lastUpdated ?? 0,
        status: this.updatingSources.has(src.id) ? "updating" : !src.enabled ? "disabled" : cached?.status === "error" ? "error" : "active",
        validationStatus: cached ? cached.validationStatus : "fallback",
        lastError: cached?.lastError ?? null,
        isRemoteLoaded: Boolean(cached && cached.domains.size > 0)
      };
    });
    return [...builtIn, ...custom];
  }
  /**
   * Atomically fetches and validates a remote blocklist source over HTTPS.
   * On failure, preserves the previous valid cache untouched.
   */
  async updateSource(sourceId) {
    const builtIn = CURATED_FILTER_LISTS.find((l) => l.id === sourceId);
    const custom = (this.config.remoteSources ?? []).find((s) => s.id === sourceId);
    const url = builtIn?.remoteUrl || custom?.url;
    const name = builtIn?.name || custom?.name || sourceId;
    if (!url) {
      return { ok: false, domainCount: 0, message: `No remote URL configured for source '${sourceId}'.` };
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      return { ok: false, domainCount: 0, message: "Invalid blocklist URL." };
    }
    if (parsedUrl.protocol !== "https:") {
      return { ok: false, domainCount: 0, message: "Only HTTPS blocklist URLs are permitted." };
    }
    const hostCheck = validateDestinationHost(parsedUrl.hostname);
    if (!hostCheck.allowed) {
      return { ok: false, domainCount: 0, message: `Blocked unsafe blocklist host: ${hostCheck.reason}` };
    }
    this.updatingSources.add(sourceId);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REMOTE_FETCH_TIMEOUT_MS);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { "User-Agent": "AX-Proxy-Gateway/2.0" }
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }
      const reader = res.body?.getReader();
      if (!reader) {
        throw new Error("Empty response stream");
      }
      const chunks = [];
      let totalBytes = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > MAX_REMOTE_BYTES) {
          await reader.cancel();
          break;
        }
        chunks.push(value);
      }
      const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
      const parsed = parseBlocklistContent(text, MAX_REMOTE_DOMAINS_PER_SOURCE);
      if (parsed.domains.length < 5) {
        throw new Error(`Validation failed: only ${parsed.domains.length} valid domains parsed.`);
      }
      this.remoteSourceCaches.set(sourceId, {
        domains: new Set(parsed.domains),
        lastUpdated: Date.now(),
        status: "active",
        validationStatus: "valid",
        lastError: null
      });
      this.rebuildIndexes();
      this.filterUpdateStatus = `Updated '${name}' (${parsed.domains.length.toLocaleString()} domains validated)`;
      systemLogger.info("adblock", this.filterUpdateStatus);
      return { ok: true, domainCount: parsed.domains.length, message: this.filterUpdateStatus };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Download failed";
      const prev = this.remoteSourceCaches.get(sourceId);
      if (prev) {
        prev.status = "error";
        prev.lastError = msg;
      } else {
        this.remoteSourceCaches.set(sourceId, {
          domains: /* @__PURE__ */ new Set(),
          lastUpdated: Date.now(),
          status: "error",
          validationStatus: "fallback",
          lastError: msg
        });
      }
      systemLogger.warn("adblock", `Failed to update '${name}', keeping last valid rules: ${msg}`);
      return { ok: false, domainCount: prev?.domains.size ?? 0, message: `Kept last valid list: ${msg}` };
    } finally {
      clearTimeout(timeout);
      this.updatingSources.delete(sourceId);
    }
  }
  async updateAllEnabledSources() {
    const lists = this.getFilterLists().filter((l) => l.enabled && l.remoteUrl);
    const results = [];
    for (const list of lists) {
      const r = await this.updateSource(list.id);
      results.push({ id: list.id, ...r });
    }
    return results;
  }
  startAutoUpdate(intervalHours = 24) {
    this.stopAutoUpdate();
    const ms = Math.max(1, Math.min(168, intervalHours)) * 60 * 60 * 1e3;
    this.autoUpdateTimer = setInterval(() => {
      if (this.config.enabled && this.config.autoUpdateEnabled) {
        void this.updateAllEnabledSources();
      }
    }, ms);
  }
  stopAutoUpdate() {
    if (this.autoUpdateTimer) {
      clearInterval(this.autoUpdateTimer);
      this.autoUpdateTimer = null;
    }
  }
  recordTiming(ms) {
    this.recentTimingsMs.push(ms);
    if (this.recentTimingsMs.length > 200) {
      this.recentTimingsMs.shift();
    }
  }
  recordBlockedStats(decision, protocol) {
    this.totalBlockedRequests += 1;
    if (this.uniqueBlockedDomains.size < 1e4) {
      this.uniqueBlockedDomains.add(decision.domain);
    }
    if (decision.category && decision.category !== "custom" && decision.category !== "regex") {
      this.byCategory[decision.category] += 1;
    } else {
      this.byCategory.general_ads += 1;
    }
    this.pushRecent({
      timestamp: Date.now(),
      domain: decision.domain,
      category: decision.category || "custom",
      source: decision.source || "AX AdBlock",
      protocol
    });
  }
  /**
   * Evaluates a target host against AX AdBlock rules.
   * Zero-overhead bypass when master switch is OFF.
   * IP literals are explicitly marked dnsFiltered=false.
   */
  evaluateDomain(rawHost, recordStats = true, protocol) {
    if (!this.config.enabled) {
      return { blocked: false, domain: rawHost, dnsFiltered: false };
    }
    const start = performance.now();
    const domain = normalizeDomain(rawHost);
    if (!domain) {
      return { blocked: false, domain: rawHost, dnsFiltered: false };
    }
    if (net2.isIP(domain)) {
      if (recordStats) {
        this.totalCheckedRequests += 1;
        this.ipLiteralBypassed += 1;
        this.totalAllowedRequests += 1;
      }
      return {
        blocked: false,
        domain,
        dnsFiltered: false,
        reason: "IP literal (hostname unknown \u2014 domain filtering skipped)"
      };
    }
    if (recordStats) this.totalCheckedRequests += 1;
    const cached = this.decisionCache.get(domain);
    if (cached) {
      if (recordStats) {
        this.cacheHits += 1;
        if (cached.blocked) {
          this.recordBlockedStats(cached, protocol);
        } else {
          this.totalAllowedRequests += 1;
        }
        this.recordTiming(Math.round((performance.now() - start) * 1e3) / 1e3);
      }
      return { ...cached, cached: true, dnsFiltered: true };
    }
    if (recordStats) this.cacheMisses += 1;
    let decision;
    if (lookupDomainInSet(domain, this.allowSet)) {
      decision = {
        blocked: false,
        domain,
        reason: "Allowlisted domain",
        dnsFiltered: true
      };
    } else {
      const customMatch = lookupDomainInSet(domain, this.customBlockSet);
      if (customMatch) {
        decision = {
          blocked: true,
          domain,
          category: "custom",
          source: "Custom Blocklist",
          reason: `Matched custom block rule '${customMatch}'`,
          dnsFiltered: true
        };
      } else {
        let matchedCat = null;
        for (const [category, set] of this.categorySets.entries()) {
          const matched = lookupDomainInSet(domain, set);
          if (matched) {
            matchedCat = {
              blocked: true,
              domain,
              category,
              source: `AX ${category.replace("_", " ")}`,
              reason: `Matched ${category} rule '${matched}'`,
              dnsFiltered: true
            };
            break;
          }
        }
        if (matchedCat) {
          decision = matchedCat;
        } else {
          let regexMatch = null;
          for (const entry of this.compiledRegex) {
            if (entry.regex.test(domain)) {
              regexMatch = {
                blocked: true,
                domain,
                category: entry.rule.category,
                source: "Custom Regex",
                reason: `Matched regex rule '${entry.rule.pattern}'`,
                dnsFiltered: true
              };
              break;
            }
          }
          decision = regexMatch ?? { blocked: false, domain, dnsFiltered: true };
        }
      }
    }
    if (this.decisionCache.size >= this.getDecisionCacheLimit()) {
      const oldestKey = this.decisionCache.keys().next().value;
      if (oldestKey) this.decisionCache.delete(oldestKey);
    }
    this.decisionCache.set(domain, decision);
    if (recordStats) {
      if (decision.blocked) {
        this.recordBlockedStats(decision, protocol);
      } else {
        this.totalAllowedRequests += 1;
      }
      this.recordTiming(Math.round((performance.now() - start) * 1e3) / 1e3);
    }
    return { ...decision, cached: false };
  }
  /**
   * Fail-open wrapper used by the live proxy engine so any filtering exception
   * NEVER crashes or drops legitimate proxy traffic.
   */
  evaluateDomainSafe(rawHost, protocol) {
    try {
      return this.evaluateDomain(rawHost, true, protocol);
    } catch (err) {
      this.filterErrorCount += 1;
      if (this.config.failOpen !== false) {
        this.failOpenCount += 1;
        systemLogger.warn(
          "adblock",
          `Fail-open triggered during evaluation: ${err instanceof Error ? err.message : "unknown error"}`
        );
        return {
          blocked: false,
          domain: rawHost,
          failOpenTriggered: true,
          dnsFiltered: false,
          reason: "Fail-open due to filter engine error"
        };
      }
      return {
        blocked: true,
        domain: rawHost,
        category: "custom",
        reason: "Fail-closed policy active"
      };
    }
  }
  reportFalsePositive(domain, note) {
    const entry = {
      id: crypto3.randomBytes(5).toString("hex"),
      timestamp: Date.now(),
      domain: normalizeDomain(domain),
      note: note.trim().slice(0, 200)
    };
    this.falsePositives.unshift(entry);
    if (this.falsePositives.length > 100) this.falsePositives.length = 100;
    systemLogger.info("adblock", `False positive reported for '${entry.domain}'`);
    return entry;
  }
  clearDecisionCache() {
    this.decisionCache.clear();
  }
  pushRecent(entry) {
    this.recentBlocked.unshift(entry);
    if (this.recentBlocked.length > 100) {
      this.recentBlocked.length = 100;
    }
  }
  getStatistics() {
    const totalAdvertisingBlocked = this.byCategory.general_ads + this.byCategory.banner_ads + this.byCategory.popup_ads + this.byCategory.video_ads;
    const totalTrackerBlocked = this.byCategory.tracking + this.byCategory.analytics;
    const totalMaliciousBlocked = this.byCategory.malicious;
    const totalPhishingBlocked = this.byCategory.phishing;
    const cacheLookups = this.cacheHits + this.cacheMisses;
    const cacheHitRate = cacheLookups > 0 ? Math.round(this.cacheHits / cacheLookups * 1e3) / 10 : 0;
    const avgFilterTimeMs = this.recentTimingsMs.length > 0 ? Math.round(this.recentTimingsMs.reduce((a, b) => a + b, 0) / this.recentTimingsMs.length * 1e3) / 1e3 : 0;
    return {
      enabled: this.config.enabled,
      failOpen: this.config.failOpen !== false,
      totalBlockedDomains: this.getTotalActiveDomainCount(),
      totalCheckedRequests: this.totalCheckedRequests,
      totalBlockedRequests: this.totalBlockedRequests,
      totalUniqueBlockedDomains: this.uniqueBlockedDomains.size,
      totalTrackerBlocked,
      totalAdvertisingBlocked,
      totalMaliciousBlocked,
      totalPhishingBlocked,
      totalAllowedRequests: this.totalAllowedRequests,
      ipLiteralBypassed: this.ipLiteralBypassed,
      cacheHits: this.cacheHits,
      cacheMisses: this.cacheMisses,
      cacheHitRate,
      cacheSize: this.decisionCache.size,
      avgFilterTimeMs,
      filterErrorCount: this.filterErrorCount,
      failOpenCount: this.failOpenCount,
      falsePositiveCount: this.falsePositives.length,
      lastFilterUpdate: this.lastFilterUpdate,
      filterUpdateStatus: this.filterUpdateStatus,
      byCategory: { ...this.byCategory },
      recentBlocked: [...this.recentBlocked],
      falsePositives: [...this.falsePositives]
    };
  }
  refreshFilters() {
    this.rebuildIndexes();
    this.filterUpdateStatus = `Verified ${this.getTotalActiveDomainCount()} active domains`;
    return {
      updatedAt: this.lastFilterUpdate,
      totalDomains: this.getTotalActiveDomainCount(),
      status: this.filterUpdateStatus
    };
  }
};

// server/proxy/connectionManager.ts
import crypto4 from "node:crypto";
var MAX_HISTORY = 150;
var ConnectionManager = class {
  constructor() {
    this.active = /* @__PURE__ */ new Map();
    this.history = [];
    this.counters = {
      http: this.emptyCounters(),
      socks4: this.emptyCounters(),
      socks5: this.emptyCounters()
    };
    this.recentTcpTimesMs = [];
    this.maxConnections = 200;
  }
  emptyCounters() {
    return {
      totalConnections: 0,
      failedConnections: 0,
      blockedConnections: 0,
      adblockBlocked: 0,
      authFailures: 0,
      dnsErrors: 0,
      timeoutCount: 0,
      bytesIn: 0,
      bytesOut: 0
    };
  }
  setMaxConnections(limit) {
    this.maxConnections = limit;
  }
  bucketFor(protocol) {
    if (protocol === "http" || protocol === "https-connect") return "http";
    if (protocol === "socks4" || protocol === "socks4a") return "socks4";
    return "socks5";
  }
  pushHistory(entry) {
    this.history.unshift(entry);
    if (this.history.length > MAX_HISTORY) {
      this.history.length = MAX_HISTORY;
    }
  }
  canAccept() {
    return this.active.size < this.maxConnections;
  }
  getActiveCount() {
    return this.active.size;
  }
  getActiveCountByBucket(bucket) {
    let count = 0;
    for (const item of this.active.values()) {
      if (this.bucketFor(item.meta.protocol) === bucket) count += 1;
    }
    return count;
  }
  register(params) {
    const id = crypto4.randomBytes(6).toString("hex");
    const meta = {
      id,
      protocol: params.protocol,
      clientIp: params.clientSocket.remoteAddress || "unknown",
      clientPort: params.clientSocket.remotePort || 0,
      targetHost: params.targetHost,
      targetPort: params.targetPort,
      resolvedIp: params.resolvedIp ?? null,
      startedAt: Date.now(),
      bytesIn: 0,
      bytesOut: 0,
      dnsTimeMs: params.dnsTimeMs ?? null,
      tcpConnectMs: null,
      state: "connecting",
      username: params.username,
      dnsFiltered: params.dnsFiltered
    };
    const bucket = this.bucketFor(params.protocol);
    this.counters[bucket].totalConnections += 1;
    this.active.set(id, { meta, clientSocket: params.clientSocket, targetSocket: null });
    return meta;
  }
  attachTarget(id, targetSocket, tcpConnectMs) {
    const entry = this.active.get(id);
    if (!entry) return;
    entry.targetSocket = targetSocket;
    entry.meta.tcpConnectMs = tcpConnectMs;
    entry.meta.state = "active";
    this.recentTcpTimesMs.push(tcpConnectMs);
    if (this.recentTcpTimesMs.length > 100) this.recentTcpTimesMs.shift();
  }
  addBytes(id, bytesInDelta, bytesOutDelta) {
    const entry = this.active.get(id);
    if (!entry) return;
    const bucket = this.bucketFor(entry.meta.protocol);
    if (bytesInDelta > 0) {
      entry.meta.bytesIn += bytesInDelta;
      this.counters[bucket].bytesIn += bytesInDelta;
    }
    if (bytesOutDelta > 0) {
      entry.meta.bytesOut += bytesOutDelta;
      this.counters[bucket].bytesOut += bytesOutDelta;
    }
  }
  recordFailure(protocol) {
    this.counters[this.bucketFor(protocol)].failedConnections += 1;
  }
  recordBlocked(protocol) {
    this.counters[this.bucketFor(protocol)].blockedConnections += 1;
  }
  recordAdBlock(protocol, clientIp, targetHost, targetPort, reason) {
    const bucket = this.bucketFor(protocol);
    this.counters[bucket].adblockBlocked += 1;
    this.counters[bucket].blockedConnections += 1;
    this.pushHistory({
      id: crypto4.randomBytes(5).toString("hex"),
      timestamp: Date.now(),
      protocol,
      clientIp,
      targetHost,
      targetPort,
      outcome: "blocked_adblock",
      bytesIn: 0,
      bytesOut: 0,
      durationMs: 0,
      dnsTimeMs: null,
      tcpConnectMs: null,
      reason
    });
  }
  recordAuthFailure(protocol, clientIp) {
    this.counters[this.bucketFor(protocol)].authFailures += 1;
    this.counters[this.bucketFor(protocol)].blockedConnections += 1;
    if (clientIp) {
      this.pushHistory({
        id: crypto4.randomBytes(5).toString("hex"),
        timestamp: Date.now(),
        protocol,
        clientIp,
        targetHost: "(auth)",
        targetPort: 0,
        outcome: "auth_failed",
        bytesIn: 0,
        bytesOut: 0,
        durationMs: 0,
        dnsTimeMs: null,
        tcpConnectMs: null,
        reason: "Authentication failed"
      });
    }
  }
  recordDnsError(protocol, clientIp, targetHost, targetPort, reason) {
    this.counters[this.bucketFor(protocol)].dnsErrors += 1;
    this.pushHistory({
      id: crypto4.randomBytes(5).toString("hex"),
      timestamp: Date.now(),
      protocol,
      clientIp,
      targetHost,
      targetPort,
      outcome: "dns_error",
      bytesIn: 0,
      bytesOut: 0,
      durationMs: 0,
      dnsTimeMs: null,
      tcpConnectMs: null,
      reason
    });
  }
  recordTimeout(protocol) {
    this.counters[this.bucketFor(protocol)].timeoutCount += 1;
  }
  remove(id, outcome = "completed", reason) {
    const entry = this.active.get(id);
    if (!entry) return;
    this.active.delete(id);
    this.pushHistory({
      id: entry.meta.id,
      timestamp: Date.now(),
      protocol: entry.meta.protocol,
      clientIp: entry.meta.clientIp,
      targetHost: entry.meta.targetHost,
      targetPort: entry.meta.targetPort,
      outcome,
      bytesIn: entry.meta.bytesIn,
      bytesOut: entry.meta.bytesOut,
      durationMs: Math.max(0, Date.now() - entry.meta.startedAt),
      dnsTimeMs: entry.meta.dnsTimeMs,
      tcpConnectMs: entry.meta.tcpConnectMs,
      reason
    });
  }
  terminate(id) {
    const entry = this.active.get(id);
    if (!entry) return false;
    entry.meta.state = "closing";
    try {
      entry.targetSocket?.destroy();
    } catch {
    }
    try {
      entry.clientSocket.destroy();
    } catch {
    }
    this.remove(id, "completed", "Terminated by admin");
    return true;
  }
  terminateAll() {
    const count = this.active.size;
    for (const id of Array.from(this.active.keys())) {
      this.terminate(id);
    }
    return count;
  }
  getActiveConnections() {
    return Array.from(this.active.values()).map((item) => ({ ...item.meta })).sort((a, b) => b.startedAt - a.startedAt);
  }
  getHistory(limit = 100) {
    return this.history.slice(0, Math.max(1, Math.min(MAX_HISTORY, limit)));
  }
  getBucketCounters(bucket) {
    return { ...this.counters[bucket] };
  }
  getAggregateCounters() {
    const values = Object.values(this.counters);
    return values.reduce(
      (acc, cur) => ({
        totalConnections: acc.totalConnections + cur.totalConnections,
        failedConnections: acc.failedConnections + cur.failedConnections,
        blockedConnections: acc.blockedConnections + cur.blockedConnections,
        adblockBlocked: acc.adblockBlocked + cur.adblockBlocked,
        authFailures: acc.authFailures + cur.authFailures,
        dnsErrors: acc.dnsErrors + cur.dnsErrors,
        timeoutCount: acc.timeoutCount + cur.timeoutCount,
        bytesIn: acc.bytesIn + cur.bytesIn,
        bytesOut: acc.bytesOut + cur.bytesOut
      }),
      this.emptyCounters()
    );
  }
  getAverageTcpConnectMs() {
    if (this.recentTcpTimesMs.length === 0) return null;
    const sum = this.recentTcpTimesMs.reduce((a, b) => a + b, 0);
    return Math.round(sum / this.recentTcpTimesMs.length * 100) / 100;
  }
};

// server/proxy/dnsCache.ts
import dns from "node:dns/promises";
import net3 from "node:net";
var SafeDnsResolver = class {
  constructor(maxEntries = 500, ttlMs = 6e4, allowIpv6 = true, fallbackServers = DEFAULT_DNS_FALLBACKS) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.allowIpv6 = allowIpv6;
    this.cache = /* @__PURE__ */ new Map();
    this.recentTimingsMs = [];
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
    this.errors = 0;
    this.fallbackUses = 0;
    this.fallbackServers = [...fallbackServers];
  }
  configure(opts) {
    if (opts.maxEntries) {
      this.maxEntries = opts.maxEntries;
      while (this.cache.size > this.maxEntries) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey) {
          this.cache.delete(oldestKey);
          this.evictions += 1;
        } else {
          break;
        }
      }
    }
    if (opts.ttlMs) this.ttlMs = opts.ttlMs;
    if (typeof opts.allowIpv6 === "boolean") this.allowIpv6 = opts.allowIpv6;
    if (Array.isArray(opts.fallbackServers) && opts.fallbackServers.length > 0) {
      this.fallbackServers = opts.fallbackServers.slice(0, 6);
    }
  }
  recordTiming(ms) {
    this.recentTimingsMs.push(ms);
    if (this.recentTimingsMs.length > 100) {
      this.recentTimingsMs.shift();
    }
  }
  getAverageDnsTimeMs() {
    if (this.recentTimingsMs.length === 0) return null;
    const sum = this.recentTimingsMs.reduce((a, b) => a + b, 0);
    return Math.round(sum / this.recentTimingsMs.length * 100) / 100;
  }
  getCacheStats() {
    const total = this.hits + this.misses;
    return {
      entries: this.cache.size,
      maxEntries: this.maxEntries,
      ttlMs: this.ttlMs,
      hits: this.hits,
      misses: this.misses,
      hitRate: total > 0 ? Math.round(this.hits / total * 1e3) / 10 : 0,
      evictions: this.evictions,
      errors: this.errors,
      fallbackUses: this.fallbackUses,
      fallbackServers: [...this.fallbackServers],
      avgDnsTimeMs: this.getAverageDnsTimeMs()
    };
  }
  clearCache() {
    this.cache.clear();
  }
  invalidate(rawHost) {
    return this.cache.delete(normalizeHostInput(rawHost));
  }
  async lookupWithFallback(host) {
    try {
      const records = await dns.lookup(host, { all: true, verbatim: false });
      if (records && records.length > 0) {
        return { records, resolverUsed: "system" };
      }
    } catch (primaryErr) {
      if (this.fallbackServers.length === 0) throw primaryErr;
      try {
        const resolver = new dns.Resolver({ timeout: 2500, tries: 1 });
        resolver.setServers(this.fallbackServers);
        const v4 = await resolver.resolve4(host).catch(() => []);
        const v6 = this.allowIpv6 ? await resolver.resolve6(host).catch(() => []) : [];
        const combined = [
          ...v4.map((address) => ({ address, family: 4 })),
          ...v6.map((address) => ({ address, family: 6 }))
        ];
        if (combined.length > 0) {
          this.fallbackUses += 1;
          return { records: combined, resolverUsed: "fallback" };
        }
      } catch {
      }
      throw primaryErr;
    }
    return { records: [], resolverUsed: "system" };
  }
  async resolveAndValidate(rawHost) {
    const start = performance.now();
    const host = normalizeHostInput(rawHost);
    const hostCheck = validateDestinationHost(host);
    if (!hostCheck.allowed) {
      return {
        allowed: false,
        dnsTimeMs: Math.round((performance.now() - start) * 100) / 100,
        cached: false,
        reason: hostCheck.reason
      };
    }
    if (net3.isIP(host)) {
      const ipCheck = isBlockedIp(host);
      return {
        allowed: ipCheck.allowed,
        address: ipCheck.allowed ? host : void 0,
        addresses: ipCheck.allowed ? [host] : void 0,
        dnsTimeMs: 0,
        cached: false,
        resolverUsed: "literal",
        isIpLiteral: true,
        reason: ipCheck.reason
      };
    }
    const now = Date.now();
    const existing = this.cache.get(host);
    if (existing && existing.expiresAt > now && existing.addresses.length > 0) {
      this.hits += 1;
      this.cache.delete(host);
      this.cache.set(host, existing);
      for (const addr of existing.addresses) {
        const recheck = isBlockedIp(addr);
        if (!recheck.allowed) {
          this.cache.delete(host);
          return {
            allowed: false,
            dnsTimeMs: 0,
            cached: true,
            reason: `DNS rebinding protection: ${recheck.reason}`
          };
        }
      }
      return {
        allowed: true,
        address: existing.addresses[0],
        addresses: existing.addresses,
        dnsTimeMs: 0.1,
        cached: true,
        resolverUsed: existing.resolverUsed
      };
    }
    this.misses += 1;
    try {
      const { records, resolverUsed } = await this.lookupWithFallback(host);
      const dnsTimeMs = Math.round((performance.now() - start) * 100) / 100;
      this.recordTiming(dnsTimeMs);
      if (!records || records.length === 0) {
        this.errors += 1;
        return {
          allowed: false,
          dnsTimeMs,
          cached: false,
          reason: `DNS lookup returned no addresses for '${host}'`
        };
      }
      for (const rec of records) {
        const check = isBlockedIp(rec.address);
        if (!check.allowed) {
          return {
            allowed: false,
            dnsTimeMs,
            cached: false,
            reason: `DNS resolution for '${host}' (${rec.address}) blocked: ${check.reason}`
          };
        }
      }
      const preferred = records.filter((r) => this.allowIpv6 ? true : r.family === 4);
      const sorted = [
        ...preferred.filter((r) => r.family === 4),
        ...preferred.filter((r) => r.family === 6)
      ];
      if (sorted.length === 0) {
        return {
          allowed: false,
          dnsTimeMs,
          cached: false,
          reason: `No permitted IP family address found for '${host}'`
        };
      }
      const addresses = sorted.map((r) => r.address);
      if (this.cache.size >= this.maxEntries) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey) {
          this.cache.delete(oldestKey);
          this.evictions += 1;
        }
      }
      this.cache.set(host, {
        addresses,
        expiresAt: now + this.ttlMs,
        resolvedAt: now,
        resolverUsed
      });
      return {
        allowed: true,
        address: addresses[0],
        addresses,
        dnsTimeMs,
        cached: false,
        resolverUsed
      };
    } catch (err) {
      this.errors += 1;
      const dnsTimeMs = Math.round((performance.now() - start) * 100) / 100;
      this.recordTiming(dnsTimeMs);
      const message = err instanceof Error ? err.message : "DNS resolution failed";
      return {
        allowed: false,
        dnsTimeMs,
        cached: false,
        reason: message
      };
    }
  }
};

// server/proxy/httpProxy.ts
import http from "node:http";
import net4 from "node:net";
import { URL as URL2 } from "node:url";
function parseBasicProxyAuth(headerValue) {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return null;
  const match = /^basic\s+(.+)$/i.exec(raw.trim());
  if (!match) return null;
  const encoded = match[1].trim();
  if (!encoded) return null;
  try {
    const decoded = Buffer.from(encoded, "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    if (sep === -1) return null;
    return { username: decoded.slice(0, sep), password: decoded.slice(sep + 1) };
  } catch {
    return null;
  }
}
var HttpProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
    this.keepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 64, maxFreeSockets: 16, timeout: 3e4 });
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  authenticate(clientIp, headerValue) {
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    if (lock.locked) {
      return { ok: false, statusCode: 429, message: "Too many failed auth attempts. Temporarily locked." };
    }
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (!rl.allowed) {
      return { ok: false, statusCode: 429, message: "Proxy rate limit exceeded." };
    }
    if (!this.deps.hasProxyCredentials()) {
      const authState = this.deps.getProxyAuthState?.().state ?? "missing";
      const message = authState === "invalid_hash" ? "Proxy credentials invalid: PROXY_PASSWORD_HASH must be in scrypt:<salt>:<128-hex> format." : authState === "partial" ? "Proxy credentials incomplete. Set both PROXY_USERNAME and PROXY_PASSWORD_HASH." : "Proxy credentials not configured. Set PROXY_USERNAME and PROXY_PASSWORD_HASH or configure in dashboard.";
      return {
        ok: false,
        statusCode: 503,
        message
      };
    }
    const creds = parseBasicProxyAuth(headerValue);
    if (!creds) {
      return { ok: false, statusCode: 407, message: "Proxy authentication required." };
    }
    if (!this.deps.verifyProxyCredentials(creds.username, creds.password)) {
      this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
      return { ok: false, statusCode: 407, message: "Invalid proxy credentials." };
    }
    this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
    return { ok: true, statusCode: 200, message: "OK", username: creds.username };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = http.createServer((req, res) => {
      void this.handleHttpForward(req, res);
    });
    server.on("connect", (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket, head);
    });
    server.on("clientError", (_err, socket) => {
      if (socket.writable) {
        socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      } else {
        socket.destroy();
      }
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.keepAliveAgent.destroy();
    this.status = "stopped";
  }
  async handleHttpForward(req, res) {
    const clientIp = req.socket.remoteAddress || "unknown";
    const auth = this.authenticate(clientIp, req.headers["proxy-authorization"]);
    if (!auth.ok) {
      if (auth.statusCode === 407) {
        this.deps.connectionManager.recordAuthFailure("http", clientIp);
      } else {
        this.deps.connectionManager.recordBlocked("http");
      }
      const headers = {
        "Content-Type": "text/plain; charset=utf-8",
        "Connection": "close"
      };
      if (auth.statusCode === 407) {
        headers["Proxy-Authenticate"] = 'Basic realm="AX Proxy Gateway"';
      }
      res.writeHead(auth.statusCode, headers);
      res.end(auth.message);
      return;
    }
    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("Connection limit reached");
      return;
    }
    let targetUrl;
    try {
      const rawUrl = req.url || "";
      if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
        targetUrl = new URL2(rawUrl);
      } else if (req.headers.host) {
        targetUrl = new URL2(`http://${req.headers.host}${rawUrl}`);
      } else {
        throw new Error("Missing target host");
      }
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Invalid proxy request URL");
      return;
    }
    if (targetUrl.protocol !== "http:") {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Use CONNECT for HTTPS tunneling");
      return;
    }
    const targetHost = targetUrl.hostname;
    const targetPort = targetUrl.port ? Number.parseInt(targetUrl.port, 10) : 80;
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("http");
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(portCheck.reason || "Port blocked");
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, "http");
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock("http", clientIp, targetHost, targetPort, adDecision.reason);
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(`Blocked by AX AdBlock (${adDecision.category})`);
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes("ENOTFOUND") || resolved.reason?.includes("DNS lookup") || resolved.reason?.includes("EAI_AGAIN")) {
        this.deps.connectionManager.recordDnsError("http", clientIp, targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked("http");
      }
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end(resolved.reason || "Destination blocked");
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "http",
      clientSocket: req.socket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      dnsFiltered: adDecision.dnsFiltered,
      username: auth.username || "unknown"
    });
    const sanitizedHeaders = { ...req.headers };
    delete sanitizedHeaders["proxy-authorization"];
    delete sanitizedHeaders["proxy-connection"];
    const connectStart = performance.now();
    const proxyReq = http.request(
      {
        host: resolved.address,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: req.method,
        headers: {
          ...sanitizedHeaders,
          host: targetUrl.host
        },
        timeout: timeouts.connectionTimeoutMs,
        agent: this.deps.getHttpKeepAlive?.() ? this.keepAliveAgent : false
      },
      (proxyRes) => {
        const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
        if (proxyRes.socket) {
          this.deps.connectionManager.attachTarget(conn.id, proxyRes.socket, tcpConnectMs);
        }
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.on("data", (chunk) => {
          this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
        });
        proxyRes.pipe(res);
        proxyRes.on("end", () => {
          this.deps.connectionManager.remove(conn.id);
        });
        proxyRes.on("error", () => {
          this.deps.connectionManager.recordFailure("http");
          this.deps.connectionManager.remove(conn.id);
        });
      }
    );
    proxyReq.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("http");
      this.deps.connectionManager.remove(conn.id);
      proxyReq.destroy();
      if (!res.headersSent) {
        res.writeHead(504, { "Content-Type": "text/plain" });
        res.end("Upstream connection timed out");
      }
    });
    proxyReq.on("error", (err) => {
      this.deps.connectionManager.recordFailure("http");
      this.deps.connectionManager.remove(conn.id);
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain" });
        res.end(`Upstream error: ${err.message}`);
      }
    });
    req.on("data", (chunk) => {
      this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
    });
    res.on("close", () => {
      if (!res.writableEnded) {
        proxyReq.destroy();
        this.deps.connectionManager.remove(conn.id);
      }
    });
    req.pipe(proxyReq);
  }
  async handleConnect(req, clientSocket, head) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const auth = this.authenticate(clientIp, req.headers["proxy-authorization"]);
    if (!auth.ok) {
      if (auth.statusCode === 407) {
        this.deps.connectionManager.recordAuthFailure("https-connect", clientIp);
      } else {
        this.deps.connectionManager.recordBlocked("https-connect");
      }
      const reason = auth.statusCode === 407 ? "Proxy Authentication Required" : auth.statusCode === 429 ? "Too Many Requests" : "Service Unavailable";
      const body = `${auth.message}
`;
      const challenge = auth.statusCode === 407 ? 'Proxy-Authenticate: Basic realm="AX Proxy Gateway"\r\n' : "";
      clientSocket.end(
        `HTTP/1.1 ${auth.statusCode} ${reason}\r
${challenge}Content-Type: text/plain; charset=utf-8\r
Content-Length: ${Buffer.byteLength(body)}\r
Connection: close\r
\r
${body}`
      );
      return;
    }
    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end("HTTP/1.1 503 Connection Limit Reached\r\nConnection: close\r\n\r\n");
      return;
    }
    const authority = req.url || "";
    let targetHost = "";
    let targetPort = 443;
    if (authority.startsWith("[")) {
      const closeBracket = authority.indexOf("]");
      if (closeBracket === -1) {
        clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
      }
      targetHost = authority.slice(1, closeBracket);
      const portPart = authority.slice(closeBracket + 1);
      if (portPart.startsWith(":")) targetPort = Number.parseInt(portPart.slice(1), 10);
    } else {
      const colonIdx = authority.lastIndexOf(":");
      if (colonIdx !== -1) {
        targetHost = authority.slice(0, colonIdx);
        targetPort = Number.parseInt(authority.slice(colonIdx + 1), 10);
      } else {
        targetHost = authority;
      }
    }
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("https-connect");
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-Reason: ${portCheck.reason}\r
\r
`);
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, "https-connect");
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock("https-connect", clientIp, targetHost, targetPort, adDecision.reason);
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-AdBlock: ${adDecision.category}\r
\r
`);
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes("ENOTFOUND") || resolved.reason?.includes("DNS lookup") || resolved.reason?.includes("EAI_AGAIN")) {
        this.deps.connectionManager.recordDnsError("https-connect", clientIp, targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked("https-connect");
      }
      clientSocket.end(`HTTP/1.1 403 Forbidden\r
X-AX-Reason: ${resolved.reason || "Blocked"}\r
\r
`);
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "https-connect",
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username: auth.username || "unknown"
    });
    const connectStart = performance.now();
    const targetSocket = net4.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setNoDelay(true);
      clientSocket.setNoDelay(true);
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, head.length);
        targetSocket.write(head);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("https-connect");
      if (!established && clientSocket.writable) {
        clientSocket.end("HTTP/1.1 504 Gateway Timeout\r\n\r\n");
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("https-connect");
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure("https-connect");
      if (!established && clientSocket.writable) {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/socks4Proxy.ts
import net5 from "node:net";

// server/proxy/socksProtocol.ts
function parseSocks4Request(buffer) {
  if (buffer.length < 8) return { complete: false, valid: true };
  const version = buffer[0];
  if (version !== 4) {
    return { complete: true, valid: false, error: `Invalid SOCKS4 version byte: ${version}` };
  }
  const command = buffer[1];
  const port = buffer.readUInt16BE(2);
  const ipBytes = [buffer[4], buffer[5], buffer[6], buffer[7]];
  const isSocks4a = ipBytes[0] === 0 && ipBytes[1] === 0 && ipBytes[2] === 0 && ipBytes[3] !== 0;
  const userEnd = buffer.indexOf(0, 8);
  if (userEnd === -1) {
    if (buffer.length > 512) {
      return { complete: true, valid: false, error: "SOCKS4 user ID exceeded limit" };
    }
    return { complete: false, valid: true };
  }
  const userId = buffer.subarray(8, userEnd).toString("utf8");
  if (isSocks4a) {
    const domainEnd = buffer.indexOf(0, userEnd + 1);
    if (domainEnd === -1) {
      if (buffer.length > 1024) {
        return { complete: true, valid: false, error: "SOCKS4a domain exceeded limit" };
      }
      return { complete: false, valid: true };
    }
    const domain = buffer.subarray(userEnd + 1, domainEnd).toString("ascii").trim();
    return {
      complete: true,
      valid: true,
      isSocks4a: true,
      command,
      port,
      host: domain,
      userId,
      bytesConsumed: domainEnd + 1
    };
  }
  return {
    complete: true,
    valid: true,
    isSocks4a: false,
    command,
    port,
    host: ipBytes.join("."),
    userId,
    bytesConsumed: userEnd + 1
  };
}
function buildSocks4Reply(granted) {
  return Buffer.from([0, granted ? 90 : 91, 0, 0, 0, 0, 0, 0]);
}
function formatIpv6FromBuffer(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16));
  }
  return groups.join(":");
}
function parseSocks5ConnectRequest(buffer) {
  if (buffer.length < 4) return { complete: false, valid: true };
  if (buffer[0] !== 5) {
    return { complete: true, valid: false, error: `Invalid SOCKS5 version byte: ${buffer[0]}` };
  }
  const command = buffer[1];
  const atyp = buffer[3];
  if (atyp === 1) {
    if (buffer.length < 10) return { complete: false, valid: true };
    const host = `${buffer[4]}.${buffer[5]}.${buffer[6]}.${buffer[7]}`;
    const port = buffer.readUInt16BE(8);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: 10 };
  }
  if (atyp === 3) {
    if (buffer.length < 5) return { complete: false, valid: true };
    const domainLen = buffer[4];
    if (domainLen === 0) return { complete: true, valid: false, error: "Empty SOCKS5 domain length" };
    const totalLen = 5 + domainLen + 2;
    if (buffer.length < totalLen) return { complete: false, valid: true };
    const host = buffer.subarray(5, 5 + domainLen).toString("ascii").trim();
    const port = buffer.readUInt16BE(5 + domainLen);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: totalLen };
  }
  if (atyp === 4) {
    if (buffer.length < 22) return { complete: false, valid: true };
    const host = formatIpv6FromBuffer(buffer.subarray(4, 20));
    const port = buffer.readUInt16BE(20);
    return { complete: true, valid: true, command, atyp, host, port, bytesConsumed: 22 };
  }
  return { complete: true, valid: false, error: `Unsupported SOCKS5 address type: ${atyp}` };
}
function buildSocks5Reply(replyCode) {
  return Buffer.from([5, replyCode, 0, 1, 0, 0, 0, 0, 0, 0]);
}
function parseSocks5Auth(buffer) {
  if (buffer.length < 2) return { complete: false, valid: true };
  if (buffer[0] !== 1) {
    return { complete: true, valid: false, error: `Invalid SOCKS5 auth version: ${buffer[0]}` };
  }
  const uLen = buffer[1];
  if (buffer.length < 2 + uLen + 1) return { complete: false, valid: true };
  const username = buffer.subarray(2, 2 + uLen).toString("utf8");
  const pLenOffset = 2 + uLen;
  const pLen = buffer[pLenOffset];
  const totalLen = pLenOffset + 1 + pLen;
  if (buffer.length < totalLen) return { complete: false, valid: true };
  const password = buffer.subarray(pLenOffset + 1, totalLen).toString("utf8");
  return { complete: true, valid: true, username, password, bytesConsumed: totalLen };
}

// server/proxy/socks4Proxy.ts
var Socks4ProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = net5.createServer((clientSocket) => {
      this.handleClient(clientSocket);
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.status = "stopped";
  }
  handleClient(clientSocket) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const timeouts = this.deps.getTimeouts();
    clientSocket.setTimeout(timeouts.connectionTimeoutMs);
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (lock.locked || !rl.allowed || !this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("socks4");
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    let buffer = Buffer.alloc(0);
    let handshakeDone = false;
    const onError = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    const onTimeout = () => {
      if (!handshakeDone) {
        this.deps.connectionManager.recordTimeout("socks4");
        clientSocket.destroy();
      }
    };
    clientSocket.once("error", onError);
    clientSocket.once("timeout", onTimeout);
    const onData = (chunk) => {
      if (handshakeDone) return;
      buffer = Buffer.concat([buffer, chunk]);
      const parsed = parseSocks4Request(buffer);
      if (!parsed.complete) return;
      handshakeDone = true;
      clientSocket.removeListener("data", onData);
      clientSocket.removeListener("timeout", onTimeout);
      if (!parsed.valid || parsed.command !== 1 || !parsed.host || !parsed.port) {
        this.deps.connectionManager.recordFailure("socks4");
        clientSocket.end(buildSocks4Reply(false));
        return;
      }
      const protocol = parsed.isSocks4a ? "socks4a" : "socks4";
      const leftover = parsed.bytesConsumed ? buffer.subarray(parsed.bytesConsumed) : Buffer.alloc(0);
      void this.connectUpstream(clientSocket, clientIp, protocol, parsed.host, parsed.port, parsed.userId || "", leftover);
    };
    clientSocket.on("data", onData);
  }
  async connectUpstream(clientSocket, clientIp, protocol, targetHost, targetPort, userId, leftover) {
    if (!this.deps.hasProxyCredentials() || !this.deps.verifySocks4UserId(userId)) {
      this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
      this.deps.connectionManager.recordAuthFailure(protocol, clientIp);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked(protocol);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, protocol);
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock(protocol, clientIp, targetHost, targetPort, adDecision.reason);
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes("ENOTFOUND") || resolved.reason?.includes("DNS lookup") || resolved.reason?.includes("EAI_AGAIN")) {
        this.deps.connectionManager.recordDnsError(protocol, clientIp, targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked(protocol);
      }
      clientSocket.end(buildSocks4Reply(false));
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol,
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      dnsFiltered: adDecision.dnsFiltered,
      username: userId
    });
    const connectStart = performance.now();
    const targetSocket = net5.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setNoDelay(true);
      clientSocket.setNoDelay(true);
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      if (!clientSocket.writable) {
        cleanup();
        return;
      }
      clientSocket.write(buildSocks4Reply(true));
      if (leftover.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, leftover.length);
        targetSocket.write(leftover);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout(protocol);
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks4Reply(false));
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout(protocol);
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure(protocol);
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks4Reply(false));
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/socks5Proxy.ts
import net6 from "node:net";
var Socks5ProxyServer = class {
  constructor(deps) {
    this.deps = deps;
    this.server = null;
    this.status = "stopped";
    this.lastError = null;
    this.currentPort = 0;
    this.currentHost = "0.0.0.0";
  }
  getStatus() {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError
    };
  }
  async start(port, bindHost = "0.0.0.0") {
    if (this.server && this.status === "running") return;
    this.status = "starting";
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;
    const server = net6.createServer((clientSocket) => {
      this.handleClient(clientSocket);
    });
    server.on("error", (err) => {
      this.lastError = err.message;
      this.status = "error";
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.lastError = err.message;
        this.status = "error";
        reject(err);
      };
      server.once("error", onError);
      server.listen(port, bindHost, () => {
        server.removeListener("error", onError);
        this.server = server;
        this.status = "running";
        resolve();
      });
    });
  }
  async stop() {
    if (!this.server) {
      this.status = "stopped";
      return;
    }
    this.status = "stopping";
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.status = "stopped";
  }
  handleClient(clientSocket) {
    const clientIp = clientSocket.remoteAddress || "unknown";
    const timeouts = this.deps.getTimeouts();
    clientSocket.setTimeout(timeouts.connectionTimeoutMs);
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (lock.locked || !rl.allowed || !this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(Buffer.from([5, 255]));
      return;
    }
    let stage = "greeting";
    let buffer = Buffer.alloc(0);
    let authedUser = "";
    const onTimeout = () => {
      if (stage !== "tunnel") {
        this.deps.connectionManager.recordTimeout("socks5");
        clientSocket.destroy();
      }
    };
    clientSocket.once("timeout", onTimeout);
    clientSocket.on("error", () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
    });
    const onData = (chunk) => {
      if (stage === "tunnel") return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 2048) {
        this.deps.connectionManager.recordFailure("socks5");
        clientSocket.destroy();
        return;
      }
      if (stage === "greeting") {
        if (buffer.length < 2) return;
        if (buffer[0] !== 5) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(Buffer.from([5, 255]));
          return;
        }
        const nMethods = buffer[1];
        if (buffer.length < 2 + nMethods) return;
        const methods = buffer.subarray(2, 2 + nMethods);
        buffer = buffer.subarray(2 + nMethods);
        if (!methods.includes(2) || !this.deps.hasProxyCredentials()) {
          this.deps.connectionManager.recordBlocked("socks5");
          clientSocket.end(Buffer.from([5, 255]));
          return;
        }
        stage = "auth";
        clientSocket.write(Buffer.from([5, 2]));
      }
      if (stage === "auth") {
        const auth = parseSocks5Auth(buffer);
        if (!auth.complete) return;
        if (!auth.valid || !auth.username || auth.password === void 0) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(Buffer.from([1, 1]));
          return;
        }
        buffer = buffer.subarray(auth.bytesConsumed || 0);
        if (!this.deps.verifyProxyCredentials(auth.username, auth.password)) {
          this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
          this.deps.connectionManager.recordAuthFailure("socks5", clientIp);
          clientSocket.end(Buffer.from([1, 1]));
          return;
        }
        this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
        authedUser = auth.username;
        stage = "request";
        clientSocket.write(Buffer.from([1, 0]));
      }
      if (stage === "request") {
        const req = parseSocks5ConnectRequest(buffer);
        if (!req.complete) return;
        stage = "tunnel";
        clientSocket.removeListener("data", onData);
        clientSocket.removeListener("timeout", onTimeout);
        if (!req.valid || !req.host || !req.port) {
          this.deps.connectionManager.recordFailure("socks5");
          clientSocket.end(buildSocks5Reply(8));
          return;
        }
        if (req.command !== 1) {
          this.deps.connectionManager.recordBlocked("socks5");
          clientSocket.end(buildSocks5Reply(7));
          return;
        }
        const leftover = buffer.subarray(req.bytesConsumed || 0);
        void this.connectUpstream(clientSocket, req.host, req.port, authedUser, leftover);
      }
    };
    clientSocket.on("data", onData);
  }
  async connectUpstream(clientSocket, targetHost, targetPort, username, leftover) {
    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked("socks5");
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, "socks5");
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock("socks5", clientSocket.remoteAddress || "unknown", targetHost, targetPort, adDecision.reason);
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes("ENOTFOUND") || resolved.reason?.includes("DNS lookup") || resolved.reason?.includes("EAI_AGAIN")) {
        this.deps.connectionManager.recordDnsError("socks5", clientSocket.remoteAddress || "unknown", targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked("socks5");
      }
      clientSocket.end(buildSocks5Reply(2));
      return;
    }
    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: "socks5",
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      dnsFiltered: adDecision.dnsFiltered,
      username
    });
    const connectStart = performance.now();
    const targetSocket = net6.connect({ host: resolved.address, port: targetPort });
    let established = false;
    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };
    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);
    targetSocket.once("connect", () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setNoDelay(true);
      clientSocket.setNoDelay(true);
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);
      if (!clientSocket.writable) {
        cleanup();
        return;
      }
      clientSocket.write(buildSocks5Reply(0));
      if (leftover.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, leftover.length);
        targetSocket.write(leftover);
      }
      targetSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on("data", (chunk) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("socks5");
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks5Reply(6));
      }
      cleanup();
    });
    clientSocket.on("timeout", () => {
      this.deps.connectionManager.recordTimeout("socks5");
      cleanup();
    });
    targetSocket.on("error", () => {
      this.deps.connectionManager.recordFailure("socks5");
      if (!established && clientSocket.writable) {
        clientSocket.end(buildSocks5Reply(5));
      }
      cleanup();
    });
    clientSocket.on("error", cleanup);
    targetSocket.on("close", cleanup);
    clientSocket.on("close", cleanup);
  }
};

// server/proxy/proxyManager.ts
var ProxyManager = class {
  constructor(store, rateLimiter, adblock, bindHost = "0.0.0.0") {
    this.store = store;
    this.rateLimiter = rateLimiter;
    this.adblock = adblock;
    this.connectionManager = new ConnectionManager();
    this.bindHost = bindHost;
    const settings = store.getState().settings;
    this.connectionManager.setMaxConnections(settings.maxConnections);
    this.dnsResolver = new SafeDnsResolver(
      settings.dnsCacheMaxEntries,
      settings.dnsCacheTtlMs,
      settings.allowIpv6,
      settings.dnsFallbackServers
    );
    const deps = {
      connectionManager: this.connectionManager,
      dnsResolver: this.dnsResolver,
      rateLimiter: this.rateLimiter,
      adblock: this.adblock,
      verifyProxyCredentials: (username, password) => {
        const auth = this.store.getProxyAuthStatus();
        if (auth.state !== "configured" || !auth.passwordHash) return false;
        const userOk = safeCompareStrings(username, auth.username);
        const passOk = verifyPasswordHash(password, auth.passwordHash);
        return userOk && passOk;
      },
      verifySocks4UserId: (userId) => {
        const auth = this.store.getProxyAuthStatus();
        if (auth.state !== "configured") return false;
        return Boolean(userId) && safeCompareStrings(userId, auth.username);
      },
      hasProxyCredentials: () => this.store.getProxyAuthStatus().state === "configured",
      getProxyAuthState: () => {
        const auth = this.store.getProxyAuthStatus();
        return { state: auth.state, source: auth.source };
      },
      getAllowedPorts: () => this.store.getState().settings.allowedDestinationPorts,
      getTimeouts: () => ({
        connectionTimeoutMs: this.store.getState().settings.connectionTimeoutMs,
        idleTimeoutMs: this.store.getState().settings.idleTimeoutMs
      }),
      getHttpKeepAlive: () => Boolean(this.store.getState().settings.httpKeepAlive)
    };
    this.httpProxy = new HttpProxyServer(deps);
    this.socks4Proxy = new Socks4ProxyServer(deps);
    this.socks5Proxy = new Socks5ProxyServer(deps);
  }
  applySettings() {
    const settings = this.store.getState().settings;
    this.connectionManager.setMaxConnections(settings.maxConnections);
    this.dnsResolver.configure({
      maxEntries: settings.dnsCacheMaxEntries,
      ttlMs: settings.dnsCacheTtlMs,
      allowIpv6: settings.allowIpv6,
      fallbackServers: settings.dnsFallbackServers
    });
    this.rateLimiter.updateLimits({
      maxRequestsPerWindow: settings.rateLimitMaxPerMinute,
      maxFailedAttempts: settings.bruteForceMaxAttempts,
      lockoutMs: settings.bruteForceLockoutMs
    });
  }
  async startAll() {
    this.applySettings();
    const settings = this.store.getState().settings;
    const errors = [];
    const tasks = [
      { label: "HTTP/HTTPS CONNECT", fn: () => this.httpProxy.start(settings.httpProxyPort, this.bindHost) },
      { label: "SOCKS4/4a", fn: () => this.socks4Proxy.start(settings.socks4ProxyPort, this.bindHost) },
      { label: "SOCKS5", fn: () => this.socks5Proxy.start(settings.socks5ProxyPort, this.bindHost) }
    ];
    for (const task of tasks) {
      try {
        await task.fn();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push(`${task.label}: ${msg}`);
      }
    }
    return { ok: errors.length === 0, errors };
  }
  async stopAll() {
    this.connectionManager.terminateAll();
    await Promise.all([
      this.httpProxy.stop(),
      this.socks4Proxy.stop(),
      this.socks5Proxy.stop()
    ]);
  }
  async restartAll() {
    await this.stopAll();
    return this.startAll();
  }
  isAnyRunning() {
    return this.httpProxy.getStatus().status === "running" || this.socks4Proxy.getStatus().status === "running" || this.socks5Proxy.getStatus().status === "running";
  }
  getProtocolStatuses(displayHost) {
    const http5 = this.httpProxy.getStatus();
    const socks4 = this.socks4Proxy.getStatus();
    const socks5 = this.socks5Proxy.getStatus();
    const httpCounters = this.connectionManager.getBucketCounters("http");
    const s4Counters = this.connectionManager.getBucketCounters("socks4");
    const s5Counters = this.connectionManager.getBucketCounters("socks5");
    const settings = this.store.getState().settings;
    return [
      {
        id: "http",
        name: "HTTP / HTTPS CONNECT",
        protocolsSupported: ["http", "https-connect"],
        port: http5.port || settings.httpProxyPort,
        host: displayHost,
        status: http5.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("http"),
        totalConnections: httpCounters.totalConnections,
        failedConnections: httpCounters.failedConnections,
        blockedConnections: httpCounters.blockedConnections,
        adblockBlocked: httpCounters.adblockBlocked,
        authFailures: httpCounters.authFailures,
        dnsErrors: httpCounters.dnsErrors,
        timeoutCount: httpCounters.timeoutCount,
        bytesIn: httpCounters.bytesIn,
        bytesOut: httpCounters.bytesOut,
        authMethod: "Basic Proxy-Authorization",
        lastError: http5.lastError
      },
      {
        id: "socks4",
        name: "SOCKS4 / SOCKS4a",
        protocolsSupported: ["socks4", "socks4a"],
        port: socks4.port || settings.socks4ProxyPort,
        host: displayHost,
        status: socks4.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("socks4"),
        totalConnections: s4Counters.totalConnections,
        failedConnections: s4Counters.failedConnections,
        blockedConnections: s4Counters.blockedConnections,
        adblockBlocked: s4Counters.adblockBlocked,
        authFailures: s4Counters.authFailures,
        dnsErrors: s4Counters.dnsErrors,
        timeoutCount: s4Counters.timeoutCount,
        bytesIn: s4Counters.bytesIn,
        bytesOut: s4Counters.bytesOut,
        authMethod: "User ID match (configured proxy username)",
        lastError: socks4.lastError
      },
      {
        id: "socks5",
        name: "SOCKS5 (RFC 1928 / 1929)",
        protocolsSupported: ["socks5"],
        port: socks5.port || settings.socks5ProxyPort,
        host: displayHost,
        status: socks5.status,
        activeConnections: this.connectionManager.getActiveCountByBucket("socks5"),
        totalConnections: s5Counters.totalConnections,
        failedConnections: s5Counters.failedConnections,
        blockedConnections: s5Counters.blockedConnections,
        adblockBlocked: s5Counters.adblockBlocked,
        authFailures: s5Counters.authFailures,
        dnsErrors: s5Counters.dnsErrors,
        timeoutCount: s5Counters.timeoutCount,
        bytesIn: s5Counters.bytesIn,
        bytesOut: s5Counters.bytesOut,
        authMethod: "Username / Password (0x02)",
        lastError: socks5.lastError
      }
    ];
  }
};

// server/monitoring/telemetry.ts
import os from "node:os";
import { monitorEventLoopDelay } from "node:perf_hooks";
var TelemetryMonitor = class {
  constructor(connectionManager, dnsResolver, intervalMs = 2e3) {
    this.connectionManager = connectionManager;
    this.dnsResolver = dnsResolver;
    this.intervalMs = intervalMs;
    this.history1s = [];
    this.history1m = [];
    this.lastSampleTime = Date.now();
    this.lastBytesIn = 0;
    this.lastBytesOut = 0;
    this.lastCpuTimes = this.readCpuTimes();
    this.lastMinuteAggregateTime = Date.now();
    this.pendingMinuteSamples = [];
    this.peakDownloadBps = 0;
    this.peakUploadBps = 0;
    this.timer = null;
    this.loopHistogram = null;
    try {
      this.loopHistogram = monitorEventLoopDelay({ resolution: 20 });
    } catch {
      this.loopHistogram = null;
    }
  }
  setSampleListener(cb) {
    this.onSample = cb;
  }
  setIntervalMs(nextMs) {
    const clamped = Math.max(1e3, Math.min(3e4, nextMs));
    if (clamped === this.intervalMs) return;
    this.intervalMs = clamped;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = setInterval(() => this.collectSample(), this.intervalMs);
    }
  }
  readCpuTimes() {
    const cpus = os.cpus();
    let idle = 0;
    let total = 0;
    for (const cpu of cpus) {
      idle += cpu.times.idle;
      total += cpu.times.user + cpu.times.nice + cpu.times.sys + cpu.times.idle + cpu.times.irq;
    }
    return { idle, total };
  }
  computeCpuPercent() {
    const cur = this.readCpuTimes();
    const idleDelta = cur.idle - this.lastCpuTimes.idle;
    const totalDelta = cur.total - this.lastCpuTimes.total;
    this.lastCpuTimes = cur;
    if (totalDelta <= 0) return 0;
    const busy = Math.max(0, 1 - idleDelta / totalDelta);
    return Math.round(busy * 1e3) / 10;
  }
  readEventLoopLagMs() {
    if (!this.loopHistogram) return null;
    const meanMs = this.loopHistogram.mean / 1e6;
    this.loopHistogram.reset();
    if (!Number.isFinite(meanMs) || meanMs < 0) return 0;
    return Math.round(Math.max(0, meanMs - 20) * 100) / 100;
  }
  start() {
    if (this.timer) return;
    try {
      this.loopHistogram?.enable();
    } catch {
    }
    this.collectSample();
    this.timer = setInterval(() => {
      this.collectSample();
    }, this.intervalMs);
  }
  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    try {
      this.loopHistogram?.disable();
    } catch {
    }
  }
  collectSample() {
    const now = Date.now();
    const dtSec = Math.max(0.25, (now - this.lastSampleTime) / 1e3);
    const agg = this.connectionManager.getAggregateCounters();
    const deltaIn = Math.max(0, agg.bytesIn - this.lastBytesIn);
    const deltaOut = Math.max(0, agg.bytesOut - this.lastBytesOut);
    const downloadBps = Math.round(deltaIn * 8 / dtSec);
    const uploadBps = Math.round(deltaOut * 8 / dtSec);
    this.lastSampleTime = now;
    this.lastBytesIn = agg.bytesIn;
    this.lastBytesOut = agg.bytesOut;
    if (downloadBps > this.peakDownloadBps) this.peakDownloadBps = downloadBps;
    if (uploadBps > this.peakUploadBps) this.peakUploadBps = uploadBps;
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = Math.max(0, totalMem - freeMem);
    const sample = {
      timestamp: now,
      downloadBps,
      uploadBps,
      cpuPercent: this.computeCpuPercent(),
      ramUsedBytes: usedMem,
      ramTotalBytes: totalMem,
      activeConnections: this.connectionManager.getActiveCount(),
      latencyMs: this.connectionManager.getAverageTcpConnectMs(),
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs(),
      eventLoopLagMs: this.readEventLoopLagMs()
    };
    this.history1s.push(sample);
    if (this.history1s.length > 1800) {
      this.history1s.shift();
    }
    this.pendingMinuteSamples.push(sample);
    if (now - this.lastMinuteAggregateTime >= 6e4 && this.pendingMinuteSamples.length > 0) {
      const n = this.pendingMinuteSamples.length;
      const avg = (fn) => Math.round(this.pendingMinuteSamples.reduce((acc, s) => acc + fn(s), 0) / n);
      const latVals = this.pendingMinuteSamples.map((s) => s.latencyMs).filter((v) => v !== null);
      const dnsVals = this.pendingMinuteSamples.map((s) => s.dnsAvgMs).filter((v) => v !== null);
      const lagVals = this.pendingMinuteSamples.map((s) => s.eventLoopLagMs ?? null).filter((v) => v !== null);
      this.history1m.push({
        timestamp: now,
        downloadBps: avg((s) => s.downloadBps),
        uploadBps: avg((s) => s.uploadBps),
        cpuPercent: Math.round(this.pendingMinuteSamples.reduce((a, s) => a + s.cpuPercent, 0) / n * 10) / 10,
        ramUsedBytes: avg((s) => s.ramUsedBytes),
        ramTotalBytes: totalMem,
        activeConnections: avg((s) => s.activeConnections),
        latencyMs: latVals.length ? Math.round(latVals.reduce((a, b) => a + b, 0) / latVals.length * 10) / 10 : null,
        dnsAvgMs: dnsVals.length ? Math.round(dnsVals.reduce((a, b) => a + b, 0) / dnsVals.length * 10) / 10 : null,
        eventLoopLagMs: lagVals.length ? Math.round(lagVals.reduce((a, b) => a + b, 0) / lagVals.length * 100) / 100 : null
      });
      if (this.history1m.length > 1440) {
        this.history1m.shift();
      }
      this.pendingMinuteSamples = [];
      this.lastMinuteAggregateTime = now;
    }
    this.onSample?.(sample);
    return sample;
  }
  getLatestSnapshot() {
    const latest = this.history1s[this.history1s.length - 1] ?? {
      timestamp: Date.now(),
      downloadBps: 0,
      uploadBps: 0,
      cpuPercent: 0,
      ramUsedBytes: Math.max(0, os.totalmem() - os.freemem()),
      ramTotalBytes: os.totalmem(),
      activeConnections: 0,
      latencyMs: null,
      dnsAvgMs: null,
      eventLoopLagMs: 0
    };
    const windowSamples = this.history1s.slice(-30);
    const avgDownloadBps = windowSamples.length ? Math.round(windowSamples.reduce((a, s) => a + s.downloadBps, 0) / windowSamples.length) : 0;
    const avgUploadBps = windowSamples.length ? Math.round(windowSamples.reduce((a, s) => a + s.uploadBps, 0) / windowSamples.length) : 0;
    return {
      ...latest,
      avgDownloadBps,
      avgUploadBps,
      peakDownloadBps: this.peakDownloadBps,
      peakUploadBps: this.peakUploadBps,
      uptimeSeconds: Math.floor(process.uptime()),
      nodeVersion: process.version,
      platform: os.platform(),
      arch: os.arch(),
      cpuCores: os.cpus().length,
      ramPercent: latest.ramTotalBytes > 0 ? Math.round(latest.ramUsedBytes / latest.ramTotalBytes * 1e3) / 10 : 0,
      processRssBytes: process.memoryUsage().rss,
      processHeapUsedBytes: process.memoryUsage().heapUsed,
      resourceWarning: latest.cpuPercent >= 85 || latest.ramTotalBytes > 0 && latest.ramUsedBytes / latest.ramTotalBytes >= 0.88,
      dnsAvgMs: this.dnsResolver.getAverageDnsTimeMs(),
      tcpConnectAvgMs: this.connectionManager.getAverageTcpConnectMs()
    };
  }
  getHistory(range) {
    const now = Date.now();
    if (range === "1m") {
      return this.history1s.filter((s) => now - s.timestamp <= 6e4);
    }
    if (range === "5m") {
      return this.history1s.filter((s) => now - s.timestamp <= 5 * 6e4);
    }
    if (range === "1h") {
      const sliced = this.history1s.filter((s) => now - s.timestamp <= 60 * 6e4);
      if (sliced.length <= 120) return sliced;
      const step = Math.ceil(sliced.length / 120);
      return sliced.filter((_, idx) => idx % step === 0);
    }
    const buckets = this.history1m.filter((s) => now - s.timestamp <= 24 * 60 * 6e4);
    return buckets.length > 0 ? buckets : this.history1s.slice(-60);
  }
};

// server/api/routes.ts
import express from "express";
import crypto7 from "node:crypto";
import { z } from "zod";

// server/adblock/redirectGuard.ts
import crypto5 from "node:crypto";
var KNOWN_PHISHING_DOMAINS = /* @__PURE__ */ new Set([
  "phishing-check.ax-guard.invalid",
  "secure-login-verify-account.example",
  "bank-update-alert.invalid"
]);
var KNOWN_MALWARE_DOMAINS = /* @__PURE__ */ new Set([
  "malware-test.ax-guard.invalid",
  "coinhive.com",
  "coin-hive.com",
  "cryptoloot.pro"
]);
var SUSPICIOUS_TLDS = /* @__PURE__ */ new Set([".zip", ".mov", ".click", ".country", ".gq", ".tk", ".ml"]);
var SUSPICIOUS_KEYWORDS = ["login-verify", "account-suspended", "free-gift-claim", "wallet-sync", "urgent-verify"];
function evaluateRedirectRisk(params) {
  const domain = normalizeDomain(params.rawUrlOrDomain);
  const redirectCount = Math.max(0, Math.min(50, params.redirectCount ?? 0));
  let category = "safe";
  let severity = "low";
  let action = "allowed";
  let allowBypass = true;
  let reason = "No known phishing, malware, or excessive redirect indicators detected.";
  if (KNOWN_MALWARE_DOMAINS.has(domain)) {
    category = "malware";
    severity = "critical";
    action = "blocked";
    allowBypass = false;
    reason = "Domain matches known malware distribution list. Bypass is disabled for safety.";
  } else if (KNOWN_PHISHING_DOMAINS.has(domain)) {
    category = "phishing";
    severity = "critical";
    action = "blocked";
    allowBypass = false;
    reason = "Domain matches known phishing list. Bypass is disabled for safety.";
  } else if (redirectCount >= 5) {
    category = "excessive_redirect";
    severity = "medium";
    action = "warned";
    allowBypass = true;
    reason = `Excessive redirect chain detected (${redirectCount} hops). Verify destination before continuing.`;
  } else {
    const matchedTld = Array.from(SUSPICIOUS_TLDS).find((tld) => domain.endsWith(tld));
    const matchedKeyword = SUSPICIOUS_KEYWORDS.find((kw) => domain.includes(kw));
    const isPunycode = domain.includes("xn--");
    if (matchedKeyword || isPunycode || matchedTld) {
      category = "suspicious";
      severity = "medium";
      action = "warned";
      allowBypass = true;
      const clues = [];
      if (isPunycode) clues.push("punycode/IDN homograph pattern");
      if (matchedKeyword) clues.push(`suspicious keyword "${matchedKeyword}"`);
      if (matchedTld) clues.push(`high-abuse TLD "${matchedTld}"`);
      reason = `Suspicious domain heuristic triggered: ${clues.join(", ")}.`;
    }
  }
  const event = {
    id: crypto5.randomBytes(6).toString("hex"),
    timestamp: Date.now(),
    domain,
    sourceDomain: params.sourceDomain ? normalizeDomain(params.sourceDomain) : void 0,
    reason,
    category,
    action,
    severity,
    redirectCount: redirectCount > 0 ? redirectCount : void 0
  };
  return { domain, category, severity, action, allowBypass, reason, event };
}

// server/monitoring/speedTest.ts
import crypto6 from "node:crypto";
import dns2 from "node:dns/promises";
import net7 from "node:net";
var SPEED_TEST_MAX_BYTES = 2 * 1024 * 1024;
var SPEED_TEST_DEFAULT_BYTES = 1024 * 1024;
async function runServerOutboundProbe() {
  const startedAt = Date.now();
  const t0 = performance.now();
  let dnsTimeMs = null;
  let tcpConnectMs = null;
  const pings = [];
  let note = "Measured from backend host toward public DNS/HTTPS endpoint.";
  const probeHost = "example.com";
  let resolvedIp = null;
  try {
    const dnsStart = performance.now();
    const lookup = await dns2.lookup(probeHost, { family: 4 });
    dnsTimeMs = Math.round((performance.now() - dnsStart) * 100) / 100;
    resolvedIp = lookup.address;
  } catch (err) {
    note = `DNS lookup unavailable in this environment (${err instanceof Error ? err.message : "error"}).`;
  }
  if (resolvedIp) {
    for (let i = 0; i < 3; i += 1) {
      const ms = await measureTcpHandshake(resolvedIp, 443, 3e3);
      if (ms !== null) pings.push(ms);
    }
    if (pings.length > 0) {
      tcpConnectMs = Math.round(pings.reduce((a, b) => a + b, 0) / pings.length * 100) / 100;
    } else {
      note = "Outbound TCP port 443 unreachable from this host (sandbox or firewall restricted).";
    }
  }
  let downloadMbps = 0;
  let bytesDownloaded = 0;
  const dlStart = performance.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5e3);
    const resp = await fetch("https://example.com/", {
      method: "GET",
      signal: controller.signal
    });
    const buf = Buffer.from(await resp.arrayBuffer());
    clearTimeout(timer);
    bytesDownloaded = buf.length;
    const elapsedSec = Math.max(0.01, (performance.now() - dlStart) / 1e3);
    downloadMbps = Math.round(bytesDownloaded * 8 / elapsedSec / 1e6 * 100) / 100;
  } catch {
  }
  const avgPing = pings.length ? Math.round(pings.reduce((a, b) => a + b, 0) / pings.length * 100) / 100 : 0;
  let jitterMs = 0;
  if (pings.length >= 2) {
    const diffs = [];
    for (let i = 1; i < pings.length; i += 1) {
      diffs.push(Math.abs(pings[i] - pings[i - 1]));
    }
    jitterMs = Math.round(diffs.reduce((a, b) => a + b, 0) / diffs.length * 100) / 100;
  }
  const packetLossPercent = Math.round((3 - pings.length) / 3 * 100);
  return {
    id: crypto6.randomBytes(6).toString("hex"),
    timestamp: Date.now(),
    downloadMbps,
    uploadMbps: 0,
    pingMs: avgPing,
    jitterMs,
    packetLossPercent,
    dnsTimeMs,
    tcpConnectMs,
    durationMs: Math.round(performance.now() - startedAt + (performance.now() - t0) - (performance.now() - startedAt)),
    testServer: `${probeHost}:443 (${resolvedIp || "unresolved"})`,
    bytesDownloaded,
    bytesUploaded: 0,
    scope: "server_outbound",
    note
  };
}
function measureTcpHandshake(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = net7.connect({ host, port });
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(val);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(Math.round((performance.now() - start) * 100) / 100));
    socket.once("timeout", () => finish(null));
    socket.once("error", () => finish(null));
  });
}

// server/diagnostics/runner.ts
import net8 from "node:net";
import http2 from "node:http";
function timed(fn, meta) {
  const start = performance.now();
  return fn().then((res) => ({
    ...meta,
    status: res.status,
    detail: res.detail,
    responseTimeMs: Math.round((performance.now() - start) * 100) / 100,
    checkedAt: Date.now()
  })).catch((err) => ({
    ...meta,
    status: "ERROR",
    detail: err instanceof Error ? err.message : String(err),
    responseTimeMs: Math.round((performance.now() - start) * 100) / 100,
    checkedAt: Date.now()
  }));
}
function testTcpConnect(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const socket = net8.connect({ host, port });
    let settled = false;
    const finish = (ok, error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, error });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false, "Timed out"));
    socket.once("error", (err) => finish(false, err.message));
  });
}
function testHttpProxyNoAuth(port) {
  return new Promise((resolve, reject) => {
    const req = http2.request(
      {
        host: "127.0.0.1",
        port,
        path: "http://example.com/",
        method: "GET",
        timeout: 2500
      },
      (res) => {
        let body = "";
        res.on("data", (chunk) => {
          body += chunk.toString();
        });
        res.on("end", () => resolve({ statusCode: res.statusCode || 0, body }));
      }
    );
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("HTTP proxy check timed out"));
    });
    req.on("error", reject);
    req.end();
  });
}
function testSocks4HandshakeReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net8.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      const packet = Buffer.from([4, 1, 0, 80, 127, 0, 0, 1, 98, 97, 100, 0]);
      socket.write(packet);
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS4 handshake timed out"));
    });
    socket.once("error", reject);
  });
}
function testSocks4aHandshakeReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net8.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      const user = Buffer.from("unauth\0", "ascii");
      const domain = Buffer.from("localhost\0", "ascii");
      const header = Buffer.from([4, 1, 0, 80, 0, 0, 0, 1]);
      socket.write(Buffer.concat([header, user, domain]));
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS4a handshake timed out"));
    });
    socket.once("error", reject);
  });
}
function testSocks5NoAuthReject(port) {
  return new Promise((resolve, reject) => {
    const socket = net8.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      socket.write(Buffer.from([5, 1, 0]));
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      resolve(chunk[1] ?? -1);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("SOCKS5 handshake timed out"));
    });
    socket.once("error", reject);
  });
}
async function runDiagnosticsSuite(params) {
  const { proxyManager, adblock, store, apiPort } = params;
  const settings = store.getState().settings;
  const results = [];
  results.push(
    await timed(async () => {
      const check = await testTcpConnect("127.0.0.1", settings.httpProxyPort);
      return check.ok ? { status: "PASS", detail: `HTTP/HTTPS CONNECT listener reachable on port ${settings.httpProxyPort}` } : { status: "FAILED", detail: `Listener unreachable on port ${settings.httpProxyPort}: ${check.error}` };
    }, { id: "proxy-http-port", group: "proxy", name: "HTTP Proxy Listener" })
  );
  results.push(
    await timed(async () => {
      const res = await testHttpProxyNoAuth(settings.httpProxyPort);
      if (res.statusCode === 407) {
        return { status: "PASS", detail: "Unauthenticated HTTP proxy request rejected with 407 Proxy Authentication Required" };
      }
      if (res.statusCode === 503) {
        return { status: "FAILED", detail: "Proxy credentials not yet configured (503). Configure credentials in Proxy Manager." };
      }
      return { status: "FAILED", detail: `Unexpected HTTP status ${res.statusCode}: ${res.body.slice(0, 80)}` };
    }, { id: "proxy-http-auth", group: "proxy", name: "HTTP Proxy Auth Enforcement" })
  );
  results.push(
    await timed(async () => {
      const code = await testSocks4HandshakeReject(settings.socks4ProxyPort);
      return code === 91 ? { status: "PASS", detail: "SOCKS4 frame parsed and unauthorized request rejected (reply 0x5B)" } : { status: "FAILED", detail: `Unexpected SOCKS4 reply code: 0x${code.toString(16)}` };
    }, { id: "proxy-socks4", group: "proxy", name: "SOCKS4 Protocol & Rejection" })
  );
  results.push(
    await timed(async () => {
      const code = await testSocks4aHandshakeReject(settings.socks4ProxyPort);
      return code === 91 ? { status: "PASS", detail: "SOCKS4a domain frame parsed and unauthorized request rejected (reply 0x5B)" } : { status: "FAILED", detail: `Unexpected SOCKS4a reply code: 0x${code.toString(16)}` };
    }, { id: "proxy-socks4a", group: "proxy", name: "SOCKS4a Protocol & Rejection" })
  );
  results.push(
    await timed(async () => {
      const method = await testSocks5NoAuthReject(settings.socks5ProxyPort);
      return method === 255 ? { status: "PASS", detail: "SOCKS5 rejected NO_AUTH (0x00) negotiation with 0xFF (open proxy prevented)" } : { status: "FAILED", detail: `Unexpected SOCKS5 method selection: 0x${method.toString(16)}` };
    }, { id: "proxy-socks5", group: "proxy", name: "SOCKS5 Auth Enforcement" })
  );
  results.push(
    await timed(async () => {
      const res = await proxyManager.dnsResolver.resolveAndValidate("example.com");
      return res.allowed && res.address ? { status: "PASS", detail: `Resolved example.com -> ${res.address} in ${res.dnsTimeMs} ms (${res.cached ? "cached" : "fresh"})` } : { status: "FAILED", detail: res.reason || "DNS lookup failed" };
    }, { id: "proxy-dns", group: "proxy", name: "DNS Resolution & Cache" })
  );
  results.push(
    await timed(async () => {
      const check = await testTcpConnect("127.0.0.1", apiPort);
      return check.ok ? { status: "PASS", detail: `API TCP socket accepting connections on port ${apiPort}` } : { status: "FAILED", detail: `API port unreachable: ${check.error}` };
    }, { id: "net-tcp-api", group: "network", name: "Local TCP Connectivity" })
  );
  results.push(
    await timed(async () => {
      const res = await fetch(`http://127.0.0.1:${apiPort}/api/health`);
      if (res.ok) {
        return { status: "PASS", detail: `Health endpoint returned HTTP ${res.status}` };
      }
      return { status: "FAILED", detail: `Health endpoint returned HTTP ${res.status}` };
    }, { id: "net-health", group: "network", name: "API Health Check" })
  );
  results.push(
    await timed(async () => {
      const blockedCases = ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "::1", "::ffff:127.0.0.1"];
      const failures = blockedCases.filter((ip) => isBlockedIp(ip).allowed);
      return failures.length === 0 ? { status: "PASS", detail: `All ${blockedCases.length} loopback/private/mapped IPv6 targets blocked` } : { status: "FAILED", detail: `Unblocked private targets: ${failures.join(", ")}` };
    }, { id: "sec-private-ip", group: "security", name: "Private IP & Loopback Blocking" })
  );
  results.push(
    await timed(async () => {
      const metaTargets = ["169.254.169.254", "metadata.google.internal", "localhost"];
      const failures = metaTargets.filter((t) => validateDestinationHost(t).allowed);
      return failures.length === 0 ? { status: "PASS", detail: "Cloud metadata and localhost endpoints blocked" } : { status: "FAILED", detail: `Unblocked metadata targets: ${failures.join(", ")}` };
    }, { id: "sec-metadata", group: "security", name: "Cloud Metadata SSRF Guard" })
  );
  results.push(
    await timed(async () => {
      const port22 = validateDestinationPort(22, settings.allowedDestinationPorts);
      const port443 = validateDestinationPort(443, settings.allowedDestinationPorts);
      return !port22.allowed && port443.allowed ? { status: "PASS", detail: "Port 22 restricted while port 443 permitted by outbound policy" } : { status: "FAILED", detail: `Unexpected port policy (22 allowed=${port22.allowed}, 443 allowed=${port443.allowed})` };
    }, { id: "sec-port-policy", group: "security", name: "Outbound Port Restrictions" })
  );
  results.push(
    await timed(async () => {
      const rl = new SecurityRateLimiter(6e4, 2, 2, 1e4);
      const r1 = rl.checkRateLimit("diag-test");
      const r2 = rl.checkRateLimit("diag-test");
      const r3 = rl.checkRateLimit("diag-test");
      return r1.allowed && r2.allowed && !r3.allowed ? { status: "PASS", detail: "Sliding-window rate limiter enforced threshold cleanly" } : { status: "FAILED", detail: "Rate limiter did not block request exceeding threshold" };
    }, { id: "sec-ratelimit", group: "security", name: "Rate Limiting Policy" })
  );
  results.push(
    await timed(async () => {
      const res = await fetch(`http://127.0.0.1:${apiPort}/api/status`);
      return res.status === 401 ? { status: "PASS", detail: "Unauthenticated dashboard API call rejected with HTTP 401" } : { status: "FAILED", detail: `Expected HTTP 401 on /api/status, received ${res.status}` };
    }, { id: "sec-api-auth", group: "security", name: "Unauthorized API Access Block" })
  );
  results.push(
    await timed(async () => {
      const lists = adblock.getFilterLists();
      const total = lists.reduce((acc, l) => acc + l.domainCount, 0);
      return lists.length > 0 && total > 0 ? { status: "PASS", detail: `${lists.length} curated filter lists loaded (${total} total domain signatures)` } : { status: "FAILED", detail: "No AdBlock filter lists loaded" };
    }, { id: "adb-lists", group: "adblock", name: "AdBlock Filter List Loading" })
  );
  results.push(
    await timed(async () => {
      const wasEnabled = adblock.isEnabled();
      adblock.setEnabled(true);
      const blocked = adblock.evaluateDomain("ads.doubleclick.net", false);
      const allowed = adblock.evaluateDomain("github.com", false);
      adblock.setEnabled(false);
      const bypassed = adblock.evaluateDomain("ads.doubleclick.net", false);
      adblock.setEnabled(wasEnabled);
      const ok = blocked.blocked && !allowed.blocked && !bypassed.blocked;
      return ok ? { status: "PASS", detail: "ON blocks ad subdomains, allowlist overrides, OFF bypasses cleanly" } : { status: "FAILED", detail: `Unexpected decision (blocked=${blocked.blocked}, allowlisted=${allowed.blocked}, offBypass=${bypassed.blocked})` };
    }, { id: "adb-toggle", group: "adblock", name: "AdBlock ON/OFF & Allowlist Behavior" })
  );
  return results;
}

// server/tools/networkTools.ts
import dns3 from "node:dns/promises";
import net9 from "node:net";
import http3 from "node:http";
async function runDnsLookupTool(rawDomain, customResolver) {
  const domain = rawDomain.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  const hostCheck = validateDestinationHost(domain);
  if (!hostCheck.allowed) {
    return {
      domain,
      resolver: customResolver || "system",
      durationMs: 0,
      ipv4: [],
      ipv6: [],
      cname: [],
      ok: false,
      error: hostCheck.reason || "Disallowed hostname"
    };
  }
  const start = performance.now();
  try {
    let ipv4 = [];
    let ipv6 = [];
    let cname = [];
    let usedResolver = "system";
    if (customResolver && /^[0-9a-fA-F.:]+$/.test(customResolver.trim())) {
      const resolver = new dns3.Resolver({ timeout: 3e3, tries: 1 });
      resolver.setServers([customResolver.trim()]);
      usedResolver = customResolver.trim();
      [ipv4, ipv6, cname] = await Promise.all([
        resolver.resolve4(domain).catch(() => []),
        resolver.resolve6(domain).catch(() => []),
        resolver.resolveCname(domain).catch(() => [])
      ]);
    } else {
      const records = await dns3.lookup(domain, { all: true });
      ipv4 = records.filter((r) => r.family === 4).map((r) => r.address);
      ipv6 = records.filter((r) => r.family === 6).map((r) => r.address);
      cname = await dns3.resolveCname(domain).catch(() => []);
    }
    const durationMs = Math.round((performance.now() - start) * 100) / 100;
    const ok = ipv4.length > 0 || ipv6.length > 0 || cname.length > 0;
    return {
      domain,
      resolver: usedResolver,
      durationMs,
      ipv4,
      ipv6,
      cname,
      ok,
      error: ok ? void 0 : "No DNS records returned"
    };
  } catch (err) {
    return {
      domain,
      resolver: customResolver || "system",
      durationMs: Math.round((performance.now() - start) * 100) / 100,
      ipv4: [],
      ipv6: [],
      cname: [],
      ok: false,
      error: err instanceof Error ? err.message : "DNS lookup failed"
    };
  }
}
async function runDnsResolverComparison(domain, fallbacks) {
  const targets = [void 0, ...fallbacks.slice(0, 3)];
  const results = await Promise.all(targets.map((r) => runDnsLookupTool(domain, r)));
  return { domain, results };
}
async function checkServerPublicIp() {
  const start = performance.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5e3);
  try {
    const res = await fetch("https://ipinfo.io/json", {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "AX-Proxy-Gateway/2.0" }
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return {
      ok: true,
      ip: data.ip,
      city: data.city,
      region: data.region,
      country: data.country,
      org: data.org,
      source: "ipinfo.io",
      durationMs: Math.round((performance.now() - start) * 100) / 100
    };
  } catch (err) {
    systemLogger.warn("tools", `Public IP check failed: ${err instanceof Error ? err.message : "error"}`);
    return {
      ok: false,
      source: "ipinfo.io",
      durationMs: Math.round((performance.now() - start) * 100) / 100,
      error: err instanceof Error ? err.message : "Unable to reach ipinfo.io"
    };
  } finally {
    clearTimeout(timeout);
  }
}
async function probeLocalProxyProtocol(protocol, port) {
  const start = performance.now();
  if (protocol === "http") {
    return new Promise((resolve) => {
      const req = http3.request(
        { host: "127.0.0.1", port, path: "http://example.com/", method: "GET", timeout: 2500 },
        (res) => {
          res.resume();
          const code = res.statusCode || 0;
          resolve({
            protocol,
            port,
            reachable: true,
            authEnforced: code === 407 || code === 503,
            latencyMs: Math.round((performance.now() - start) * 100) / 100,
            detail: code === 407 ? "Listener reachable; unauthenticated request properly rejected (407)." : code === 503 ? "Listener reachable; proxy credentials not yet configured (503 closed)." : `Listener returned HTTP ${code}.`
          });
        }
      );
      req.on("timeout", () => {
        req.destroy();
        resolve({ protocol, port, reachable: false, authEnforced: false, latencyMs: 2500, detail: "Timed out" });
      });
      req.on("error", (err) => {
        resolve({
          protocol,
          port,
          reachable: false,
          authEnforced: false,
          latencyMs: Math.round((performance.now() - start) * 100) / 100,
          detail: err.message
        });
      });
      req.end();
    });
  }
  return new Promise((resolve) => {
    const socket = net9.connect({ host: "127.0.0.1", port });
    socket.setTimeout(2500);
    socket.once("connect", () => {
      if (protocol === "socks4") {
        socket.write(Buffer.from([4, 1, 0, 80, 127, 0, 0, 1, 120, 0]));
      } else {
        socket.write(Buffer.from([5, 1, 0]));
      }
    });
    socket.once("data", (chunk) => {
      socket.destroy();
      const reply = chunk[1] ?? -1;
      const enforced = protocol === "socks4" ? reply === 91 : reply === 255;
      resolve({
        protocol,
        port,
        reachable: true,
        authEnforced: enforced,
        latencyMs: Math.round((performance.now() - start) * 100) / 100,
        detail: enforced ? `${protocol.toUpperCase()} handshake verified; unauthorized access rejected (0x${reply.toString(16).toUpperCase()}).` : `Unexpected reply code 0x${reply.toString(16)}.`
      });
    });
    socket.once("timeout", () => {
      socket.destroy();
      resolve({ protocol, port, reachable: false, authEnforced: false, latencyMs: 2500, detail: "Timed out" });
    });
    socket.once("error", (err) => {
      resolve({
        protocol,
        port,
        reachable: false,
        authEnforced: false,
        latencyMs: Math.round((performance.now() - start) * 100) / 100,
        detail: err.message
      });
    });
  });
}
function validateBlocklistText(content) {
  const parsed = parseBlocklistContent(content, 5e3);
  return {
    validDomainsCount: parsed.domains.length,
    validLines: parsed.validLines,
    invalidLines: parsed.invalidLines,
    commentLines: parsed.commentLines,
    sample: parsed.domains.slice(0, 12),
    status: parsed.domains.length > 0 ? "valid" : "invalid"
  };
}

// server/api/routes.ts
var LoginSchema = z.object({
  password: z.string().min(1).max(200),
  rememberMe: z.boolean().optional(),
  durationHours: z.number().int().min(1).max(720).optional()
});
var ProxyCredsSchema = z.object({
  username: z.string().trim().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/, "Username may contain letters, numbers, ., _, -"),
  password: z.string().min(6).max(128)
});
var SettingsSchema = z.object({
  publicHost: z.string().trim().max(255).optional(),
  httpProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks4ProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks5ProxyPort: z.number().int().min(1024).max(65535).optional(),
  maxConnections: z.number().int().min(5).max(5e3).optional(),
  connectionTimeoutMs: z.number().int().min(1e3).max(12e4).optional(),
  idleTimeoutMs: z.number().int().min(5e3).max(6e5).optional(),
  allowedDestinationPorts: z.array(z.number().int().min(1).max(65535)).min(1).max(100).optional(),
  rateLimitMaxPerMinute: z.number().int().min(10).max(5e3).optional(),
  bruteForceMaxAttempts: z.number().int().min(3).max(50).optional(),
  bruteForceLockoutMs: z.number().int().min(1e4).max(36e5).optional(),
  dnsCacheMaxEntries: z.number().int().min(50).max(1e4).optional(),
  dnsCacheTtlMs: z.number().int().min(5e3).max(36e5).optional(),
  dnsFallbackServers: z.array(z.string().regex(/^[0-9a-fA-F.:]+$/)).max(6).optional(),
  monitoringIntervalMs: z.number().int().min(1e3).max(3e4).optional(),
  allowIpv6: z.boolean().optional(),
  httpKeepAlive: z.boolean().optional(),
  defaultSessionTtlHours: z.number().int().min(1).max(720).optional(),
  performanceMode: z.enum(["balanced", "performance", "max_stability", "low_resource"]).optional()
});
var AdBlockCategoryEnum = z.enum([
  "general_ads",
  "banner_ads",
  "popup_ads",
  "video_ads",
  "tracking",
  "analytics",
  "malicious",
  "phishing"
]);
var AdBlockFiltersSchema = z.object({
  enabled: z.boolean().optional(),
  autoUpdateEnabled: z.boolean().optional(),
  autoUpdateIntervalHours: z.number().int().min(1).max(168).optional(),
  failOpen: z.boolean().optional(),
  categories: z.object({
    general_ads: z.boolean().optional(),
    banner_ads: z.boolean().optional(),
    popup_ads: z.boolean().optional(),
    video_ads: z.boolean().optional(),
    tracking: z.boolean().optional(),
    analytics: z.boolean().optional(),
    malicious: z.boolean().optional(),
    phishing: z.boolean().optional()
  }).optional(),
  customBlocklist: z.array(z.string().max(255)).max(1e3).optional(),
  allowlist: z.array(z.string().max(255)).max(1e3).optional(),
  disabledSourceIds: z.array(z.string().max(80)).max(50).optional()
});
var RegexRuleSchema = z.object({
  pattern: z.string().trim().min(2).max(120),
  category: AdBlockCategoryEnum,
  enabled: z.boolean().optional(),
  note: z.string().trim().max(120).optional()
});
var RemoteSourceSchema = z.object({
  name: z.string().trim().min(2).max(80),
  url: z.string().trim().url().max(400),
  category: AdBlockCategoryEnum
});
var RecordClientSpeedTestSchema = z.object({
  downloadMbps: z.number().min(0).max(1e5),
  uploadMbps: z.number().min(0).max(1e5),
  pingMs: z.number().min(0).max(6e4),
  jitterMs: z.number().min(0).max(6e4),
  durationMs: z.number().min(0).max(12e4),
  bytesDownloaded: z.number().int().min(0).max(5e7),
  bytesUploaded: z.number().int().min(0).max(5e7)
});
var RedirectCheckSchema = z.object({
  url: z.string().trim().min(1).max(512),
  sourceDomain: z.string().trim().max(255).optional(),
  redirectCount: z.number().int().min(0).max(50).optional(),
  recordEvent: z.boolean().optional()
});
function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket.remoteAddress || "unknown";
}
function isSecureCookieRequest(req, env) {
  const proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  return req.secure || proto === "https" || env.isProduction || env.isRailway;
}
function createApiRouter(ctx) {
  const router = express.Router();
  let lastDiagnostics = [];
  const sseClients = /* @__PURE__ */ new Set();
  const streamTickets = /* @__PURE__ */ new Map();
  const speedPayloadBuffer = crypto7.randomBytes(SPEED_TEST_DEFAULT_BYTES);
  ctx.telemetry.setSampleListener((sample) => {
    if (sseClients.size === 0) return;
    const payload = JSON.stringify({
      sample,
      snapshot: ctx.telemetry.getLatestSnapshot(),
      activeConnections: ctx.proxyManager.connectionManager.getActiveCount(),
      adblockStats: ctx.adblock.getStatistics(),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
    for (const res of sseClients) {
      res.write(`event: telemetry
data: ${payload}

`);
    }
  });
  function resolveDisplayHost(req) {
    const state = ctx.store.getState();
    if (ctx.env.publicHost) return ctx.env.publicHost;
    if (state.settings.publicHost) return state.settings.publicHost;
    const hostHeader = req?.headers.host?.split(":")[0];
    return hostHeader || "localhost";
  }
  function isAdminPasswordValid(password) {
    if (!ctx.env.adminSecret) return false;
    return safeCompareStrings(password, ctx.env.adminSecret);
  }
  function extractAuthToken(req) {
    const bearer = extractBearerToken(req.headers.authorization);
    if (bearer) return { token: bearer, viaCookie: false };
    const cookies = parseCookieHeader(req.headers.cookie);
    const cookieToken = cookies[ACCESS_COOKIE_NAME];
    if (cookieToken) return { token: cookieToken, viaCookie: true };
    return { token: void 0, viaCookie: false };
  }
  function isCsrfValid(req) {
    const xReq = req.headers["x-requested-with"];
    if (typeof xReq === "string" && xReq.trim() === "AX-Dashboard") {
      return true;
    }
    const origin = req.headers.origin;
    if (!origin) return false;
    if (ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) return true;
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const fwdHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim().toLowerCase();
      const host = String(req.headers.host || "").trim().toLowerCase();
      return Boolean(fwdHost && originHost === fwdHost || host && originHost === host);
    } catch {
      return false;
    }
  }
  function requireAuth(req, res, next) {
    const { token, viaCookie } = extractAuthToken(req);
    if (!ctx.sessions.validateToken(token)) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }
    if (viaCookie && ["POST", "PUT", "PATCH", "DELETE"].includes(req.method) && !isCsrfValid(req)) {
      systemLogger.security("auth", `Blocked cross-site state mutation (${req.method} ${req.path})`);
      res.status(403).json({ error: "CSRF protection check failed" });
      return;
    }
    next();
  }
  router.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
      if (req.method === "OPTIONS") {
        res.status(204).end();
        return;
      }
    }
    next();
  });
  router.get("/health", (_req, res) => {
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      status: "ok",
      version: "2.0.0",
      service: "AX Proxy Gateway Ultimate",
      uptimeSeconds: Math.floor(process.uptime()),
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      adminAuthConfigured: Boolean(ctx.env.adminSecret),
      proxyAuthState: proxyAuth.state,
      adblockEnabled: ctx.adblock.isEnabled(),
      performanceMode: ctx.store.getState().settings.performanceMode || "balanced",
      timestamp: Date.now()
    });
  });
  router.get("/auth/status", (req, res) => {
    const { token } = extractAuthToken(req);
    const authenticated = ctx.sessions.validateToken(token);
    const cookies = parseCookieHeader(req.headers.cookie);
    const hasRefreshCookie = Boolean(cookies[REFRESH_COOKIE_NAME]);
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      setupRequired: false,
      adminSecretMissing: !ctx.env.adminSecret,
      authenticated,
      hasRefreshCookie,
      envSecretActive: Boolean(ctx.env.adminSecret),
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state,
      defaultSessionTtlHours: ctx.store.getState().settings.defaultSessionTtlHours ?? ctx.env.sessionDefaultTtlHours
    });
  });
  router.post("/auth/setup", (_req, res) => {
    res.status(403).json({
      error: "First-run admin claim is disabled. Configure ADMIN_SECRET via environment variables."
    });
  });
  router.post("/auth/login", (req, res) => {
    if (!ctx.env.adminSecret) {
      res.status(503).json({
        error: "ADMIN_SECRET is not configured on this server. Set ADMIN_SECRET in your environment variables and restart."
      });
      return;
    }
    const ip = getClientIp(req);
    const lock = ctx.rateLimiter.isLockedOut(`admin:${ip}`);
    if (lock.locked) {
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${Math.ceil(lock.retryAfterMs / 1e3)}s.`
      });
      return;
    }
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Password is required" });
      return;
    }
    if (!isAdminPasswordValid(parsed.data.password)) {
      ctx.rateLimiter.recordAuthFailure(`admin:${ip}`);
      systemLogger.security("auth", `Failed admin login attempt from ${ip}`);
      res.status(401).json({ error: "Invalid admin password" });
      return;
    }
    ctx.rateLimiter.recordAuthSuccess(`admin:${ip}`);
    const rememberMe = Boolean(parsed.data.rememberMe);
    const durationHours = parsed.data.durationHours ?? ctx.store.getState().settings.defaultSessionTtlHours ?? ctx.env.sessionDefaultTtlHours;
    const session = ctx.sessions.createSession({
      rememberMe,
      durationHours,
      userAgent: String(req.headers["user-agent"] || "Unknown"),
      ip
    });
    const secure = isSecureCookieRequest(req, ctx.env);
    res.setHeader(
      "Set-Cookie",
      buildAuthCookies({
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        expiresAt: session.expiresAt,
        refreshExpiresAt: session.refreshExpiresAt,
        rememberMe: session.rememberMe,
        secure
      })
    );
    systemLogger.info("auth", `Admin signed in from ${ip} (rememberMe=${rememberMe})`);
    res.json({
      token: session.accessToken,
      sessionId: session.sessionId,
      expiresAt: session.expiresAt,
      refreshExpiresAt: session.refreshExpiresAt,
      rememberMe: session.rememberMe
    });
  });
  router.post("/auth/refresh", (req, res) => {
    if (!isCsrfValid(req)) {
      res.status(403).json({ error: "CSRF protection check failed" });
      return;
    }
    const cookies = parseCookieHeader(req.headers.cookie);
    const refreshToken = cookies[REFRESH_COOKIE_NAME];
    if (!refreshToken) {
      res.status(401).json({ error: "No persistent session found" });
      return;
    }
    const rotated = ctx.sessions.rotateRefreshToken(refreshToken, {
      ip: getClientIp(req),
      userAgent: String(req.headers["user-agent"] || "Unknown")
    });
    if (!rotated) {
      res.setHeader("Set-Cookie", buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
      res.status(401).json({ error: "Session expired or revoked. Please sign in again." });
      return;
    }
    res.setHeader(
      "Set-Cookie",
      buildAuthCookies({
        accessToken: rotated.accessToken,
        refreshToken: rotated.refreshToken,
        expiresAt: rotated.expiresAt,
        refreshExpiresAt: rotated.refreshExpiresAt,
        rememberMe: rotated.rememberMe,
        secure: isSecureCookieRequest(req, ctx.env)
      })
    );
    res.json({
      token: rotated.accessToken,
      sessionId: rotated.sessionId,
      expiresAt: rotated.expiresAt,
      refreshExpiresAt: rotated.refreshExpiresAt,
      rememberMe: rotated.rememberMe
    });
  });
  router.post("/auth/logout", requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const cookies = parseCookieHeader(req.headers.cookie);
    ctx.sessions.revokeToken(token);
    ctx.sessions.revokeByRefreshToken(cookies[REFRESH_COOKIE_NAME]);
    res.setHeader("Set-Cookie", buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    systemLogger.info("auth", `Admin signed out from ${getClientIp(req)}`);
    res.json({ ok: true });
  });
  router.post("/auth/logout-all", requireAuth, (req, res) => {
    const count = ctx.sessions.revokeAll();
    res.setHeader("Set-Cookie", buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    systemLogger.security("auth", `Revoked all ${count} active admin sessions`);
    res.json({ ok: true, revoked: count });
  });
  router.get("/auth/sessions", requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const currentId = ctx.sessions.getSessionIdForAccessToken(token);
    res.json({
      sessions: ctx.sessions.listSessions(currentId),
      currentSessionId: currentId
    });
  });
  router.delete("/auth/sessions/:id", requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const currentId = ctx.sessions.getSessionIdForAccessToken(token);
    const deleted = ctx.sessions.revokeById(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: "Session not found" });
      return;
    }
    if (req.params.id === currentId) {
      res.setHeader("Set-Cookie", buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    }
    systemLogger.security("auth", `Revoked session ${req.params.id}`);
    res.json({ ok: true, revokedCurrent: req.params.id === currentId });
  });
  router.post("/events/ticket", requireAuth, (_req, res) => {
    const ticket = crypto7.randomBytes(24).toString("hex");
    streamTickets.set(ticket, Date.now() + 3e4);
    const now = Date.now();
    for (const [k, exp] of streamTickets.entries()) {
      if (now > exp) streamTickets.delete(k);
    }
    res.json({ ticket });
  });
  router.get("/events", (req, res) => {
    const ticket = typeof req.query.ticket === "string" ? req.query.ticket : "";
    const expires = streamTickets.get(ticket);
    if (!ticket || !expires || Date.now() > expires) {
      res.status(401).json({ error: "Invalid or expired stream ticket" });
      return;
    }
    streamTickets.delete(ticket);
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no"
    });
    res.write(`event: connected
data: ${JSON.stringify({ timestamp: Date.now() })}

`);
    sseClients.add(res);
    const keepAlive = setInterval(() => {
      res.write(": keepalive\n\n");
    }, 15e3);
    req.on("close", () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });
  router.get("/status", requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const snapshot = ctx.telemetry.getLatestSnapshot();
    const agg = ctx.proxyManager.connectionManager.getAggregateCounters();
    const displayHost = resolveDisplayHost(req);
    const protocols = ctx.proxyManager.getProtocolStatuses(displayHost);
    const proxyAuth = ctx.store.getProxyAuthStatus();
    const { token } = extractAuthToken(req);
    res.json({
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      publicHost: displayHost,
      usingPublicEnvHost: Boolean(ctx.env.publicHost),
      proxyUsername: proxyAuth.username,
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state,
      proxyAuthSource: proxyAuth.source,
      proxyPasswordRedacted: proxyAuth.passwordHash ? redactSecret(proxyAuth.passwordHash) : "Not configured",
      protocols,
      telemetry: snapshot,
      traffic: agg,
      performanceMode: state.settings.performanceMode || "balanced",
      activeSessionCount: ctx.sessions.listSessions(ctx.sessions.getSessionIdForAccessToken(token)).length,
      security: {
        rateLimiter: ctx.rateLimiter.getStats(),
        dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
        allowedDestinationPorts: state.settings.allowedDestinationPorts,
        envSecretActive: Boolean(ctx.env.adminSecret)
      },
      adblockEnabled: ctx.adblock.isEnabled(),
      adblockStats: ctx.adblock.getStatistics()
    });
  });
  router.get("/protocols", requireAuth, (req, res) => {
    res.json({
      publicHost: resolveDisplayHost(req),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost(req))
    });
  });
  router.get("/connections", requireAuth, (_req, res) => {
    res.json({
      connections: ctx.proxyManager.connectionManager.getActiveConnections(),
      maxConnections: ctx.store.getState().settings.maxConnections
    });
  });
  router.get("/connections/history", requireAuth, (req, res) => {
    const limit = Number.parseInt(String(req.query.limit || 100), 10);
    res.json({
      history: ctx.proxyManager.connectionManager.getHistory(Number.isFinite(limit) ? limit : 100)
    });
  });
  router.delete("/connections/:id", requireAuth, (req, res) => {
    const ok = ctx.proxyManager.connectionManager.terminate(req.params.id);
    if (!ok) {
      res.status(404).json({ error: "Connection not found" });
      return;
    }
    res.json({ ok: true });
  });
  router.get("/traffic", requireAuth, (_req, res) => {
    res.json({
      aggregate: ctx.proxyManager.connectionManager.getAggregateCounters(),
      byProtocol: {
        http: ctx.proxyManager.connectionManager.getBucketCounters("http"),
        socks4: ctx.proxyManager.connectionManager.getBucketCounters("socks4"),
        socks5: ctx.proxyManager.connectionManager.getBucketCounters("socks5")
      }
    });
  });
  router.get("/network/speed", requireAuth, (_req, res) => {
    res.json({
      snapshot: ctx.telemetry.getLatestSnapshot(),
      historyResults: ctx.store.getState().speedTests
    });
  });
  router.get("/network/history", requireAuth, (req, res) => {
    const raw = typeof req.query.range === "string" ? req.query.range : "5m";
    const range = raw === "1m" || raw === "5m" || raw === "1h" || raw === "24h" ? raw : "5m";
    res.json({
      range,
      samples: ctx.telemetry.getHistory(range)
    });
  });
  router.get("/network/speed-test/ping", requireAuth, (_req, res) => {
    res.json({ ts: Date.now() });
  });
  router.get("/network/speed-test/download", requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest:${ip}`, 15);
    if (!rl.allowed) {
      res.status(429).json({ error: "Speed test rate limit reached. Wait a moment before retrying." });
      return;
    }
    const requested = Number.parseInt(String(req.query.bytes || SPEED_TEST_DEFAULT_BYTES), 10);
    const byteLen = Math.max(65536, Math.min(SPEED_TEST_MAX_BYTES, Number.isFinite(requested) ? requested : SPEED_TEST_DEFAULT_BYTES));
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", String(byteLen));
    res.setHeader("Cache-Control", "no-store");
    if (byteLen <= speedPayloadBuffer.length) {
      res.end(speedPayloadBuffer.subarray(0, byteLen));
    } else {
      res.write(speedPayloadBuffer);
      res.end(speedPayloadBuffer.subarray(0, byteLen - speedPayloadBuffer.length));
    }
  });
  router.post(
    "/network/speed-test/upload",
    requireAuth,
    express.raw({ type: "*/*", limit: `${Math.ceil(SPEED_TEST_MAX_BYTES / 1024 / 1024)}mb` }),
    (req, res) => {
      const ip = getClientIp(req);
      const rl = ctx.rateLimiter.checkRateLimit(`speedtest-up:${ip}`, 15);
      if (!rl.allowed) {
        res.status(429).json({ error: "Speed test upload rate limit reached." });
        return;
      }
      const receivedBytes = Buffer.isBuffer(req.body) ? req.body.length : 0;
      res.json({ receivedBytes, timestamp: Date.now() });
    }
  );
  router.post("/network/speed-test", requireAuth, async (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest-run:${ip}`, 10);
    if (!rl.allowed) {
      res.status(429).json({ error: "Speed test cooldown active. Please wait before running again." });
      return;
    }
    if (req.body?.mode === "record_client") {
      const parsed = RecordClientSpeedTestSchema.safeParse(req.body.result);
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid speed test metrics payload" });
        return;
      }
      const entry = {
        id: crypto7.randomBytes(6).toString("hex"),
        timestamp: Date.now(),
        ...parsed.data,
        packetLossPercent: null,
        dnsTimeMs: ctx.proxyManager.dnsResolver.getAverageDnsTimeMs(),
        tcpConnectMs: ctx.proxyManager.connectionManager.getAverageTcpConnectMs(),
        testServer: `${resolveDisplayHost(req)} (client \u2194 server)`,
        scope: "client_to_server",
        note: "Measured directly between your browser and this gateway backend."
      };
      ctx.store.addSpeedTest(entry);
      res.json({ result: entry, history: ctx.store.getState().speedTests });
      return;
    }
    const result = await runServerOutboundProbe();
    ctx.store.addSpeedTest(result);
    res.json({ result, history: ctx.store.getState().speedTests });
  });
  router.post("/proxy/start", requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.startAll();
    systemLogger.info("proxy", result.ok ? "All proxy listeners started" : `Proxy start warnings: ${result.errors.join(", ")}`);
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.post("/proxy/stop", requireAuth, async (_req, res) => {
    await ctx.proxyManager.stopAll();
    systemLogger.info("proxy", "All proxy listeners stopped");
    res.json({
      ok: true,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.post("/proxy/restart", requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.restartAll();
    systemLogger.info("proxy", result.ok ? "Proxy listeners restarted" : `Restart warnings: ${result.errors.join(", ")}`);
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost())
    });
  });
  router.put("/proxy/credentials", requireAuth, (req, res) => {
    const parsed = ProxyCredsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid credentials" });
      return;
    }
    if (ctx.store.isProxyAuthEnvManaged()) {
      const problem = ctx.store.getProxyAuthReason();
      res.setHeader("Cache-Control", "no-store");
      res.status(409).json({
        error: `Proxy credentials are managed via PROXY_USERNAME and PROXY_PASSWORD_HASH environment variables, so nothing was saved. ${problem || "The current variables are valid and active."} To change them, set PROXY_USERNAME and the hash below in Railway Variables, then redeploy.`,
        generatedPasswordHash: hashPassword(parsed.data.password)
      });
      return;
    }
    ctx.store.setProxyCredentials(parsed.data.username, hashPassword(parsed.data.password));
    systemLogger.security("proxy", `Proxy credentials updated for user '${parsed.data.username}'`);
    res.json({
      ok: true,
      proxyUsername: parsed.data.username,
      proxyCredentialsConfigured: true
    });
  });
  router.get("/performance/profiles", requireAuth, (_req, res) => {
    const s = ctx.store.getState().settings;
    res.json({
      activeMode: s.performanceMode || "balanced",
      profiles: Object.values(PERFORMANCE_PROFILES),
      currentSettings: {
        maxConnections: s.maxConnections,
        connectionTimeoutMs: s.connectionTimeoutMs,
        idleTimeoutMs: s.idleTimeoutMs,
        dnsCacheMaxEntries: s.dnsCacheMaxEntries,
        dnsCacheTtlMs: s.dnsCacheTtlMs,
        monitoringIntervalMs: s.monitoringIntervalMs,
        rateLimitMaxPerMinute: s.rateLimitMaxPerMinute,
        httpKeepAlive: Boolean(s.httpKeepAlive)
      },
      dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
      telemetry: ctx.telemetry.getLatestSnapshot()
    });
  });
  router.post("/performance/mode", requireAuth, (req, res) => {
    const mode = String(req.body?.mode || "");
    const spec = PERFORMANCE_PROFILES[mode];
    if (!spec) {
      res.status(400).json({ error: "Invalid performance mode" });
      return;
    }
    const updated = ctx.store.updateSettings({
      performanceMode: mode,
      ...spec.settings
    });
    ctx.proxyManager.applySettings();
    ctx.telemetry.setIntervalMs(spec.settings.monitoringIntervalMs);
    systemLogger.info("performance", `Switched performance mode to ${spec.label}`);
    res.json({ activeMode: mode, settings: updated });
  });
  router.post("/dns/cache/clear", requireAuth, (_req, res) => {
    ctx.proxyManager.dnsResolver.clearCache();
    systemLogger.info("dns", "DNS cache cleared by administrator");
    res.json({ ok: true, dnsCache: ctx.proxyManager.dnsResolver.getCacheStats() });
  });
  router.get("/adblock/status", requireAuth, (_req, res) => {
    res.json({
      enabled: ctx.adblock.isEnabled(),
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
      dnsCache: ctx.proxyManager.dnsResolver.getCacheStats()
    });
  });
  router.post("/adblock/toggle", requireAuth, (req, res) => {
    const nextEnabled = typeof req.body?.enabled === "boolean" ? req.body.enabled : !ctx.adblock.isEnabled();
    ctx.adblock.setEnabled(nextEnabled);
    ctx.store.updateAdBlock({ enabled: nextEnabled });
    res.json({
      enabled: ctx.adblock.isEnabled(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.get("/adblock/statistics", requireAuth, (_req, res) => {
    res.json(ctx.adblock.getStatistics());
  });
  router.get("/adblock/filters", requireAuth, (_req, res) => {
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists()
    });
  });
  router.put("/adblock/filters", requireAuth, (req, res) => {
    const parsed = AdBlockFiltersSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid AdBlock configuration" });
      return;
    }
    const current = ctx.adblock.getConfig();
    const mergedCategories = {
      ...current.categories,
      ...parsed.data.categories ?? {}
    };
    const nextConfig = {
      ...current,
      enabled: parsed.data.enabled ?? current.enabled,
      autoUpdateEnabled: parsed.data.autoUpdateEnabled ?? current.autoUpdateEnabled,
      autoUpdateIntervalHours: parsed.data.autoUpdateIntervalHours ?? current.autoUpdateIntervalHours,
      failOpen: parsed.data.failOpen ?? current.failOpen,
      categories: mergedCategories,
      customBlocklist: parsed.data.customBlocklist ?? current.customBlocklist,
      allowlist: parsed.data.allowlist ?? current.allowlist,
      disabledSourceIds: parsed.data.disabledSourceIds ?? current.disabledSourceIds
    };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    if (nextConfig.autoUpdateEnabled) {
      ctx.adblock.startAutoUpdate(nextConfig.autoUpdateIntervalHours ?? 24);
    } else {
      ctx.adblock.stopAutoUpdate();
    }
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/regex", requireAuth, (req, res) => {
    const parsed = RegexRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid regex rule" });
      return;
    }
    const safety = isSafeRegexPattern(parsed.data.pattern);
    if (!safety.safe) {
      res.status(400).json({ error: `Unsafe regex rejected: ${safety.reason}` });
      return;
    }
    const current = ctx.adblock.getConfig();
    const nextRules = [
      ...current.regexRules ?? [],
      {
        id: crypto7.randomBytes(4).toString("hex"),
        pattern: parsed.data.pattern,
        category: parsed.data.category,
        enabled: parsed.data.enabled ?? true,
        note: parsed.data.note
      }
    ].slice(0, 50);
    const nextConfig = { ...current, regexRules: nextRules };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ config: ctx.adblock.getConfig(), statistics: ctx.adblock.getStatistics() });
  });
  router.delete("/adblock/regex/:id", requireAuth, (req, res) => {
    const current = ctx.adblock.getConfig();
    const nextRules = (current.regexRules ?? []).filter((r) => r.id !== req.params.id);
    const nextConfig = { ...current, regexRules: nextRules };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ config: ctx.adblock.getConfig(), statistics: ctx.adblock.getStatistics() });
  });
  router.post("/adblock/sources", requireAuth, (req, res) => {
    const parsed = RemoteSourceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid source payload" });
      return;
    }
    if (!parsed.data.url.startsWith("https://")) {
      res.status(400).json({ error: "Only HTTPS blocklist URLs are permitted." });
      return;
    }
    const current = ctx.adblock.getConfig();
    const nextSources = [
      ...current.remoteSources ?? [],
      {
        id: `custom-${crypto7.randomBytes(4).toString("hex")}`,
        name: parsed.data.name,
        url: parsed.data.url,
        category: parsed.data.category,
        enabled: true
      }
    ].slice(0, 20);
    const nextConfig = { ...current, remoteSources: nextSources };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ lists: ctx.adblock.getFilterLists(), config: ctx.adblock.getConfig() });
  });
  router.delete("/adblock/sources/:id", requireAuth, (req, res) => {
    const current = ctx.adblock.getConfig();
    const nextSources = (current.remoteSources ?? []).filter((s) => s.id !== req.params.id);
    const nextConfig = { ...current, remoteSources: nextSources };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ lists: ctx.adblock.getFilterLists(), config: ctx.adblock.getConfig() });
  });
  router.post("/adblock/sources/:id/update", requireAuth, async (req, res) => {
    const result = await ctx.adblock.updateSource(req.params.id);
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/sources/update-all", requireAuth, async (_req, res) => {
    const results = await ctx.adblock.updateAllEnabledSources();
    res.json({
      results,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/refresh", requireAuth, (_req, res) => {
    const result = ctx.adblock.refreshFilters();
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics()
    });
  });
  router.post("/adblock/cache/clear", requireAuth, (_req, res) => {
    ctx.adblock.clearDecisionCache();
    res.json({ ok: true, statistics: ctx.adblock.getStatistics() });
  });
  router.post("/adblock/report-fp", requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === "string" ? req.body.domain.trim() : "";
    const note = typeof req.body?.note === "string" ? req.body.note.trim() : "";
    if (!domain) {
      res.status(400).json({ error: "Domain is required" });
      return;
    }
    const entry = ctx.adblock.reportFalsePositive(domain, note);
    ctx.store.setFalsePositives(ctx.adblock.getStatistics().falsePositives);
    res.json({ entry, statistics: ctx.adblock.getStatistics() });
  });
  router.post("/adblock/check", requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === "string" ? req.body.domain.trim() : "";
    if (!domain) {
      res.status(400).json({ error: "Domain is required" });
      return;
    }
    const decision = ctx.adblock.evaluateDomain(domain, false);
    res.json({ decision, adblockEnabled: ctx.adblock.isEnabled() });
  });
  router.get("/redirect-guard/events", requireAuth, (_req, res) => {
    res.json({ events: ctx.store.getState().redirectEvents });
  });
  router.post("/redirect-guard/check", requireAuth, (req, res) => {
    const parsed = RedirectCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid URL or domain" });
      return;
    }
    const result = evaluateRedirectRisk({
      rawUrlOrDomain: parsed.data.url,
      sourceDomain: parsed.data.sourceDomain,
      redirectCount: parsed.data.redirectCount
    });
    if (parsed.data.recordEvent !== false) {
      ctx.store.addRedirectEvent(result.event);
    }
    res.json(result);
  });
  router.delete("/redirect-guard/events", requireAuth, (_req, res) => {
    ctx.store.clearRedirectEvents();
    res.json({ ok: true });
  });
  router.post("/tools/dns-lookup", requireAuth, async (req, res) => {
    const domain = typeof req.body?.domain === "string" ? req.body.domain.trim() : "";
    const resolver = typeof req.body?.resolver === "string" ? req.body.resolver.trim() : void 0;
    if (!domain) {
      res.status(400).json({ error: "Domain is required" });
      return;
    }
    const result = await runDnsLookupTool(domain, resolver);
    res.json(result);
  });
  router.post("/tools/dns-compare", requireAuth, async (req, res) => {
    const domain = typeof req.body?.domain === "string" ? req.body.domain.trim() : "example.com";
    const fallbacks = ctx.store.getState().settings.dnsFallbackServers ?? ["1.1.1.1", "8.8.8.8"];
    const result = await runDnsResolverComparison(domain, fallbacks);
    res.json(result);
  });
  router.get("/tools/public-ip", requireAuth, async (_req, res) => {
    const result = await checkServerPublicIp();
    res.json(result);
  });
  router.post("/tools/proxy-probe", requireAuth, async (_req, res) => {
    const s = ctx.store.getState().settings;
    const [httpRes, s4Res, s5Res] = await Promise.all([
      probeLocalProxyProtocol("http", s.httpProxyPort),
      probeLocalProxyProtocol("socks4", s.socks4ProxyPort),
      probeLocalProxyProtocol("socks5", s.socks5ProxyPort)
    ]);
    res.json({ results: [httpRes, s4Res, s5Res], checkedAt: Date.now() });
  });
  router.post("/tools/validate-blocklist", requireAuth, (req, res) => {
    const content = typeof req.body?.content === "string" ? req.body.content.slice(0, 2e5) : "";
    if (!content.trim()) {
      res.status(400).json({ error: "Paste blocklist or hosts rules to validate." });
      return;
    }
    res.json(validateBlocklistText(content));
  });
  router.get("/ecosystem/status", requireAuth, (req, res) => {
    const s = ctx.store.getState().settings;
    const displayHost = resolveDisplayHost(req);
    res.json({
      gatewayHost: displayHost,
      ports: {
        http: s.httpProxyPort,
        socks4: s.socks4ProxyPort,
        socks5: s.socks5ProxyPort
      },
      platforms: [
        {
          id: "browser-extension",
          name: "Browser Extension (Chrome / Edge / Chromium / Firefox)",
          status: "companion_starter",
          path: "extension/",
          capabilities: [
            "Manifest V3 declarativeNetRequest network blocking",
            "Cosmetic CSS element hiding for ad containers",
            "Per-domain allowlist & ON/OFF toggle",
            "AX Dashboard sync scaffold"
          ],
          note: "Required for cosmetic in-page HTTPS element hiding without TLS MITM."
        },
        {
          id: "android",
          name: "Android (HTTP Proxy + VpnService Companion)",
          status: "needs_device_test",
          path: "companion/android/",
          capabilities: [
            "Wi-Fi HTTP/HTTPS proxy setup guide",
            "Compatible SOCKS5 VpnService clients (SagerNet / NekoBox / Tun2Socks)",
            "Kotlin VpnService DNS-filtering starter module"
          ],
          note: "Apps using hardcoded DNS, DoH, or QUIC/UDP can bypass system HTTP proxy."
        },
        {
          id: "windows",
          name: "Windows 10 / 11",
          status: "helper_included",
          path: "companion/windows/",
          capabilities: [
            "PowerShell HTTP/HTTPS system proxy toggle script",
            "SOCKS5 client configuration guide (Firefox / sing-box / Clash)",
            "Verification CLI script"
          ],
          note: "System proxy applies only to WinHTTP/WinINET-aware apps; use TUN/SOCKS client for full routing."
        },
        {
          id: "linux",
          name: "Linux (CLI & Environment)",
          status: "helper_included",
          path: "companion/linux/",
          capabilities: [
            "Bash environment exporter (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY)",
            "curl verification script for HTTP, SOCKS4a, and SOCKS5",
            "Systemd/DNS filtering guidance"
          ],
          note: "CLI apps honor env vars; GUI/flatpak apps may require separate proxy settings."
        }
      ]
    });
  });
  router.get("/logs", requireAuth, (req, res) => {
    const level = typeof req.query.level === "string" && req.query.level ? req.query.level : void 0;
    const category = typeof req.query.category === "string" && req.query.category ? req.query.category : void 0;
    const limit = Number.parseInt(String(req.query.limit || 150), 10);
    res.json({ logs: systemLogger.getLogs({ level, category, limit: Number.isFinite(limit) ? limit : 150 }) });
  });
  router.delete("/logs", requireAuth, (_req, res) => {
    systemLogger.clear();
    systemLogger.info("system", "Log buffer cleared by administrator");
    res.json({ ok: true });
  });
  router.get("/diagnostics", requireAuth, async (req, res) => {
    const runNow = req.query.run === "true" || lastDiagnostics.length === 0;
    if (runNow) {
      lastDiagnostics = await runDiagnosticsSuite({
        proxyManager: ctx.proxyManager,
        adblock: ctx.adblock,
        store: ctx.store,
        apiPort: ctx.env.apiPort
      });
    }
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now()
    });
  });
  router.post("/diagnostics/run", requireAuth, async (_req, res) => {
    lastDiagnostics = await runDiagnosticsSuite({
      proxyManager: ctx.proxyManager,
      adblock: ctx.adblock,
      store: ctx.store,
      apiPort: ctx.env.apiPort
    });
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now()
    });
  });
  router.get("/settings", requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      settings: {
        ...state.settings,
        publicHost: resolveDisplayHost(req)
      },
      envOverrides: {
        publicHost: Boolean(ctx.env.publicHost),
        adminSecret: Boolean(ctx.env.adminSecret),
        proxyCredentials: ctx.store.isProxyAuthEnvManaged(),
        adblockEnabled: ctx.env.adblockEnabledEnv !== null
      },
      proxyUsername: proxyAuth.username,
      proxyCredentialsConfigured: proxyAuth.state === "configured",
      proxyAuthState: proxyAuth.state
    });
  });
  router.put("/settings", requireAuth, (req, res) => {
    const parsed = SettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid settings" });
      return;
    }
    const updated = ctx.store.updateSettings(parsed.data);
    ctx.proxyManager.applySettings();
    if (parsed.data.monitoringIntervalMs) {
      ctx.telemetry.setIntervalMs(parsed.data.monitoringIntervalMs);
    }
    systemLogger.info("system", "Gateway settings updated");
    res.json({ settings: updated });
  });
  router.put("/settings/admin-password", requireAuth, (_req, res) => {
    res.status(400).json({
      error: "Admin authentication is managed exclusively via the ADMIN_SECRET environment variable."
    });
  });
  return router;
}

// server.ts
var __filename = fileURLToPath(import.meta.url);
var __dirname = path2.dirname(__filename);
function resolveDistDir() {
  const candidates = [
    path2.resolve(__dirname, "dist"),
    path2.resolve(process.cwd(), "dist")
  ];
  for (const dir of candidates) {
    if (fs2.existsSync(path2.join(dir, "index.html"))) {
      return dir;
    }
  }
  return candidates[0];
}
async function bootstrap() {
  const env = loadEnvConfig();
  if (env.isProduction || env.isRailway) {
    if (!env.adminSecret) {
      console.error(
        "[AX Proxy Gateway] FATAL: ADMIN_SECRET environment variable is required in production/Railway deployments. Refusing to start to prevent unauthorized access."
      );
      process.exit(1);
    }
    if (env.adminSecret.length < 8) {
      console.error(
        "[AX Proxy Gateway] FATAL: ADMIN_SECRET must be at least 8 characters (16+ random characters recommended). Refusing to start."
      );
      process.exit(1);
    }
  } else if (!env.adminSecret) {
    console.warn(
      "[AX Proxy Gateway] ADMIN_SECRET is not set. Admin login and first-run setup remain locked until ADMIN_SECRET is configured."
    );
  }
  const store = new StateStore(env);
  const state = store.getState();
  for (const line of store.getProxyAuthDiagnostics()) {
    console.log(`[AX Proxy Gateway] ${line}`);
  }
  const proxyAuthProblem = store.getProxyAuthReason();
  if (proxyAuthProblem) {
    console.warn(
      `[AX Proxy Gateway] WARNING: ${proxyAuthProblem} Proxy auth remains closed (HTTP 503 / SOCKS5 0xFF).`
    );
  }
  const proxyPorts = [
    { name: "HTTP_PROXY_PORT", port: state.settings.httpProxyPort },
    { name: "SOCKS4_PROXY_PORT", port: state.settings.socks4ProxyPort },
    { name: "SOCKS5_PROXY_PORT", port: state.settings.socks5ProxyPort }
  ];
  const seenPorts = /* @__PURE__ */ new Map([[env.apiPort, "PORT"]]);
  for (const p of proxyPorts) {
    const existing = seenPorts.get(p.port);
    if (existing) {
      console.error(
        `[AX Proxy Gateway] FATAL: ${p.name} (${p.port}) conflicts with ${existing} (${p.port}). Use distinct ports.`
      );
      process.exit(1);
    }
    seenPorts.set(p.port, p.name);
  }
  const rateLimiter = new SecurityRateLimiter(
    6e4,
    state.settings.rateLimitMaxPerMinute,
    state.settings.bruteForceMaxAttempts,
    state.settings.bruteForceLockoutMs
  );
  const sessions = new SessionStore(state.sessions, {
    onPersist: (nextSessions) => store.setSessions(nextSessions)
  });
  const adblock = new AdBlockEngine(state.adblock, state.adblockFalsePositives);
  if (env.adblockAutoUpdateEnv || state.adblock.autoUpdateEnabled) {
    adblock.startAutoUpdate(state.adblock.autoUpdateIntervalHours ?? 24);
  }
  const proxyManager = new ProxyManager(store, rateLimiter, adblock, env.proxyBindHost);
  systemLogger.info("system", `AX Proxy Gateway Ultimate 2.0 booting (API :${env.apiPort}, HTTP :${state.settings.httpProxyPort}, SOCKS4 :${state.settings.socks4ProxyPort}, SOCKS5 :${state.settings.socks5ProxyPort})`);
  const telemetry = new TelemetryMonitor(
    proxyManager.connectionManager,
    proxyManager.dnsResolver,
    state.settings.monitoringIntervalMs
  );
  const proxyBoot = await proxyManager.startAll();
  if (!proxyBoot.ok) {
    console.warn("[AX Gateway] One or more proxy listeners reported errors:", proxyBoot.errors);
  }
  telemetry.start();
  const app = express2();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
  });
  app.use(express2.json({ limit: "512kb" }));
  app.use(
    "/api",
    createApiRouter({
      env,
      store,
      proxyManager,
      telemetry,
      adblock,
      rateLimiter,
      sessions
    })
  );
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });
  const isProd = process.env.NODE_ENV === "production";
  const distDir = resolveDistDir();
  const indexHtmlPath = path2.join(distDir, "index.html");
  if (!isProd && fs2.existsSync(path2.resolve(process.cwd(), "index.html"))) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else if (fs2.existsSync(indexHtmlPath)) {
    console.log(`[AX Proxy Gateway] Serving frontend SPA from ${distDir}`);
    app.use(
      express2.static(distDir, {
        index: "index.html",
        fallthrough: true,
        maxAge: "1h",
        setHeaders: (res, filePath) => {
          if (filePath.endsWith("index.html")) {
            res.setHeader("Cache-Control", "no-cache");
          }
        }
      })
    );
    const staticAssetExt = /\.(js|mjs|css|map|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|eot|json|txt)$/i;
    app.get("*", (req, res) => {
      if (req.path === "/api" || req.path.startsWith("/api/")) {
        res.status(404).json({ error: "API endpoint not found" });
        return;
      }
      if (req.path.startsWith("/assets/") || staticAssetExt.test(req.path)) {
        res.status(404).type("text/plain").send("Asset not found");
        return;
      }
      res.setHeader("Cache-Control", "no-cache");
      res.sendFile(indexHtmlPath, (err) => {
        if (err && !res.headersSent) {
          console.error("[AX Proxy Gateway] Failed to send index.html:", err.message);
          res.status(500).type("text/plain").send("Failed to load frontend");
        }
      });
    });
  } else {
    console.error(
      `[AX Proxy Gateway] ERROR: Built frontend not found at ${indexHtmlPath}. Run "bun run build" and verify dist/ is copied into the Docker image.`
    );
  }
  const httpServer = http4.createServer(app);
  httpServer.listen(env.apiPort, "0.0.0.0", () => {
    const s = store.getState().settings;
    console.log(
      `[AX Proxy Gateway] API+UI listening on :${env.apiPort} | HTTP/CONNECT :${s.httpProxyPort} | SOCKS4/4a :${s.socks4ProxyPort} | SOCKS5 :${s.socks5ProxyPort}`
    );
  });
  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AX Proxy Gateway] Received ${signal}, shutting down gracefully...`);
    adblock.stopAutoUpdate();
    telemetry.stop();
    await proxyManager.stopAll();
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 4e3);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}
bootstrap().catch((err) => {
  console.error("[AX Proxy Gateway] Fatal boot error:", err);
  process.exit(1);
});
