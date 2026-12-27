import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { PERFORMANCE_PROFILES, type EnvConfig } from '../config.ts';
import type { StateStore } from '../store.ts';
import type { ProxyManager } from '../proxy/proxyManager.ts';
import type { TelemetryMonitor } from '../monitoring/telemetry.ts';
import type { AdBlockEngine } from '../adblock/filterEngine.ts';
import { isSafeRegexPattern } from '../adblock/filterEngine.ts';
import type { SecurityRateLimiter } from '../security/rateLimiter.ts';
import {
  ACCESS_COOKIE_NAME,
  buildAuthCookies,
  buildClearAuthCookies,
  extractBearerToken,
  hashPassword,
  parseCookieHeader,
  redactSecret,
  REFRESH_COOKIE_NAME,
  safeCompareStrings,
  SessionStore,
} from '../security/auth.ts';
import { evaluateRedirectRisk } from '../adblock/redirectGuard.ts';
import {
  runServerOutboundProbe,
  SPEED_TEST_DEFAULT_BYTES,
  SPEED_TEST_MAX_BYTES,
} from '../monitoring/speedTest.ts';
import { runDiagnosticsSuite } from '../diagnostics/runner.ts';
import { systemLogger } from '../monitoring/logger.ts';
import {
  checkServerPublicIp,
  probeLocalProxyProtocol,
  runDnsLookupTool,
  runDnsResolverComparison,
  validateBlocklistText,
} from '../tools/networkTools.ts';
import type {
  AdBlockCategory,
  DiagnosticCheckResult,
  LogCategory,
  LogLevel,
  NetworkSample,
  PerformanceMode,
} from '../types.ts';

interface ApiContext {
  env: EnvConfig;
  store: StateStore;
  proxyManager: ProxyManager;
  telemetry: TelemetryMonitor;
  adblock: AdBlockEngine;
  rateLimiter: SecurityRateLimiter;
  sessions: SessionStore;
}

const LoginSchema = z.object({
  password: z.string().min(1).max(200),
  rememberMe: z.boolean().optional(),
  durationHours: z.number().int().min(1).max(720).optional(),
});

const ProxyCredsSchema = z.object({
  username: z.string().trim().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/, 'Username may contain letters, numbers, ., _, -'),
  password: z.string().min(6).max(128),
});

const SettingsSchema = z.object({
  publicHost: z.string().trim().max(255).optional(),
  httpProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks4ProxyPort: z.number().int().min(1024).max(65535).optional(),
  socks5ProxyPort: z.number().int().min(1024).max(65535).optional(),
  maxConnections: z.number().int().min(5).max(5000).optional(),
  connectionTimeoutMs: z.number().int().min(1000).max(120000).optional(),
  idleTimeoutMs: z.number().int().min(5000).max(600000).optional(),
  allowedDestinationPorts: z.array(z.number().int().min(1).max(65535)).min(1).max(100).optional(),
  rateLimitMaxPerMinute: z.number().int().min(10).max(5000).optional(),
  bruteForceMaxAttempts: z.number().int().min(3).max(50).optional(),
  bruteForceLockoutMs: z.number().int().min(10000).max(3600000).optional(),
  dnsCacheMaxEntries: z.number().int().min(50).max(10000).optional(),
  dnsCacheTtlMs: z.number().int().min(5000).max(3600000).optional(),
  dnsFallbackServers: z.array(z.string().regex(/^[0-9a-fA-F.:]+$/)).max(6).optional(),
  monitoringIntervalMs: z.number().int().min(1000).max(30000).optional(),
  allowIpv6: z.boolean().optional(),
  httpKeepAlive: z.boolean().optional(),
  defaultSessionTtlHours: z.number().int().min(1).max(720).optional(),
  performanceMode: z.enum(['balanced', 'performance', 'max_stability', 'low_resource']).optional(),
});

const AdBlockCategoryEnum = z.enum([
  'general_ads',
  'banner_ads',
  'popup_ads',
  'video_ads',
  'tracking',
  'analytics',
  'malicious',
  'phishing',
]);

const AdBlockFiltersSchema = z.object({
  enabled: z.boolean().optional(),
  autoUpdateEnabled: z.boolean().optional(),
  autoUpdateIntervalHours: z.number().int().min(1).max(168).optional(),
  failOpen: z.boolean().optional(),
  categories: z
    .object({
      general_ads: z.boolean().optional(),
      banner_ads: z.boolean().optional(),
      popup_ads: z.boolean().optional(),
      video_ads: z.boolean().optional(),
      tracking: z.boolean().optional(),
      analytics: z.boolean().optional(),
      malicious: z.boolean().optional(),
      phishing: z.boolean().optional(),
    })
    .optional(),
  customBlocklist: z.array(z.string().max(255)).max(1000).optional(),
  allowlist: z.array(z.string().max(255)).max(1000).optional(),
  disabledSourceIds: z.array(z.string().max(80)).max(50).optional(),
});

const RegexRuleSchema = z.object({
  pattern: z.string().trim().min(2).max(120),
  category: AdBlockCategoryEnum,
  enabled: z.boolean().optional(),
  note: z.string().trim().max(120).optional(),
});

const RemoteSourceSchema = z.object({
  name: z.string().trim().min(2).max(80),
  url: z.string().trim().url().max(400),
  category: AdBlockCategoryEnum,
});

const RecordClientSpeedTestSchema = z.object({
  downloadMbps: z.number().min(0).max(100000),
  uploadMbps: z.number().min(0).max(100000),
  pingMs: z.number().min(0).max(60000),
  jitterMs: z.number().min(0).max(60000),
  durationMs: z.number().min(0).max(120000),
  bytesDownloaded: z.number().int().min(0).max(50_000_000),
  bytesUploaded: z.number().int().min(0).max(50_000_000),
});

const RedirectCheckSchema = z.object({
  url: z.string().trim().min(1).max(512),
  sourceDomain: z.string().trim().max(255).optional(),
  redirectCount: z.number().int().min(0).max(50).optional(),
  recordEvent: z.boolean().optional(),
});

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function isSecureCookieRequest(req: Request, env: EnvConfig): boolean {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return req.secure || proto === 'https' || env.isProduction || env.isRailway;
}

export function createApiRouter(ctx: ApiContext): express.Router {
  const router = express.Router();
  let lastDiagnostics: DiagnosticCheckResult[] = [];
  const sseClients = new Set<Response>();
  const streamTickets = new Map<string, number>();

  const speedPayloadBuffer = crypto.randomBytes(SPEED_TEST_DEFAULT_BYTES);

  ctx.telemetry.setSampleListener((sample: NetworkSample) => {
    if (sseClients.size === 0) return;
    const payload = JSON.stringify({
      sample,
      snapshot: ctx.telemetry.getLatestSnapshot(),
      activeConnections: ctx.proxyManager.connectionManager.getActiveCount(),
      adblockStats: ctx.adblock.getStatistics(),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
    for (const res of sseClients) {
      res.write(`event: telemetry\ndata: ${payload}\n\n`);
    }
  });

  function resolveDisplayHost(req?: Request): string {
    const state = ctx.store.getState();
    if (ctx.env.publicHost) return ctx.env.publicHost;
    if (state.settings.publicHost) return state.settings.publicHost;
    const hostHeader = req?.headers.host?.split(':')[0];
    return hostHeader || 'localhost';
  }

  function isAdminPasswordValid(password: string): boolean {
    if (!ctx.env.adminSecret) return false;
    return safeCompareStrings(password, ctx.env.adminSecret);
  }

  function extractAuthToken(req: Request): { token?: string; viaCookie: boolean } {
    const bearer = extractBearerToken(req.headers.authorization);
    if (bearer) return { token: bearer, viaCookie: false };
    const cookies = parseCookieHeader(req.headers.cookie);
    const cookieToken = cookies[ACCESS_COOKIE_NAME];
    if (cookieToken) return { token: cookieToken, viaCookie: true };
    return { token: undefined, viaCookie: false };
  }

  function isCsrfValid(req: Request): boolean {
    const xReq = req.headers['x-requested-with'];
    if (typeof xReq === 'string' && xReq.trim() === 'AX-Dashboard') {
      return true;
    }
    const origin = req.headers.origin;
    if (!origin) return false;
    if (ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) return true;
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const fwdHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim().toLowerCase();
      const host = String(req.headers.host || '').trim().toLowerCase();
      return Boolean((fwdHost && originHost === fwdHost) || (host && originHost === host));
    } catch {
      return false;
    }
  }

  function requireAuth(req: Request, res: Response, next: NextFunction): void {
    const { token, viaCookie } = extractAuthToken(req);
    if (!ctx.sessions.validateToken(token)) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    if (viaCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !isCsrfValid(req)) {
      systemLogger.security('auth', `Blocked cross-site state mutation (${req.method} ${req.path})`);
      res.status(403).json({ error: 'CSRF protection check failed' });
      return;
    }
    next();
  }

  // CORS only when FRONTEND_ORIGIN is explicitly configured (e.g. Netlify -> Railway)
  router.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ctx.env.frontendOrigin && origin === ctx.env.frontendOrigin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  // Public health check (required by Railway / load balancers)
  router.get('/health', (_req, res) => {
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      status: 'ok',
      version: '2.0.0',
      service: 'AX Proxy Gateway Ultimate',
      uptimeSeconds: Math.floor(process.uptime()),
      proxyRunning: ctx.proxyManager.isAnyRunning(),
      adminAuthConfigured: Boolean(ctx.env.adminSecret),
      proxyAuthState: proxyAuth.state,
      adblockEnabled: ctx.adblock.isEnabled(),
      performanceMode: ctx.store.getState().settings.performanceMode || 'balanced',
      timestamp: Date.now(),
    });
  });

  // Auth status endpoint (checks Bearer OR HttpOnly cookie)
  router.get('/auth/status', (req, res) => {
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
      proxyCredentialsConfigured: proxyAuth.state === 'configured',
      proxyAuthState: proxyAuth.state,
      defaultSessionTtlHours: ctx.store.getState().settings.defaultSessionTtlHours ?? ctx.env.sessionDefaultTtlHours,
    });
  });

  router.post('/auth/setup', (_req, res) => {
    res.status(403).json({
      error: 'First-run admin claim is disabled. Configure ADMIN_SECRET via environment variables.',
    });
  });

  router.post('/auth/login', (req, res) => {
    if (!ctx.env.adminSecret) {
      res.status(503).json({
        error: 'ADMIN_SECRET is not configured on this server. Set ADMIN_SECRET in your environment variables and restart.',
      });
      return;
    }
    const ip = getClientIp(req);
    const lock = ctx.rateLimiter.isLockedOut(`admin:${ip}`);
    if (lock.locked) {
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${Math.ceil(lock.retryAfterMs / 1000)}s.`,
      });
      return;
    }
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Password is required' });
      return;
    }
    if (!isAdminPasswordValid(parsed.data.password)) {
      ctx.rateLimiter.recordAuthFailure(`admin:${ip}`);
      systemLogger.security('auth', `Failed admin login attempt from ${ip}`);
      res.status(401).json({ error: 'Invalid admin password' });
      return;
    }

    ctx.rateLimiter.recordAuthSuccess(`admin:${ip}`);
    const rememberMe = Boolean(parsed.data.rememberMe);
    const durationHours =
      parsed.data.durationHours ??
      ctx.store.getState().settings.defaultSessionTtlHours ??
      ctx.env.sessionDefaultTtlHours;
    const session = ctx.sessions.createSession({
      rememberMe,
      durationHours,
      userAgent: String(req.headers['user-agent'] || 'Unknown'),
      ip,
    });

    const secure = isSecureCookieRequest(req, ctx.env);
    res.setHeader(
      'Set-Cookie',
      buildAuthCookies({
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        expiresAt: session.expiresAt,
        refreshExpiresAt: session.refreshExpiresAt,
        rememberMe: session.rememberMe,
        secure,
      }),
    );

    systemLogger.info('auth', `Admin signed in from ${ip} (rememberMe=${rememberMe})`);
    res.json({
      token: session.accessToken,
      sessionId: session.sessionId,
      expiresAt: session.expiresAt,
      refreshExpiresAt: session.refreshExpiresAt,
      rememberMe: session.rememberMe,
    });
  });

  // Refresh token rotation (seamless session persistence across reloads)
  router.post('/auth/refresh', (req, res) => {
    if (!isCsrfValid(req)) {
      res.status(403).json({ error: 'CSRF protection check failed' });
      return;
    }
    const cookies = parseCookieHeader(req.headers.cookie);
    const refreshToken = cookies[REFRESH_COOKIE_NAME];
    if (!refreshToken) {
      res.status(401).json({ error: 'No persistent session found' });
      return;
    }
    const rotated = ctx.sessions.rotateRefreshToken(refreshToken, {
      ip: getClientIp(req),
      userAgent: String(req.headers['user-agent'] || 'Unknown'),
    });
    if (!rotated) {
      res.setHeader('Set-Cookie', buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
      res.status(401).json({ error: 'Session expired or revoked. Please sign in again.' });
      return;
    }
    res.setHeader(
      'Set-Cookie',
      buildAuthCookies({
        accessToken: rotated.accessToken,
        refreshToken: rotated.refreshToken,
        expiresAt: rotated.expiresAt,
        refreshExpiresAt: rotated.refreshExpiresAt,
        rememberMe: rotated.rememberMe,
        secure: isSecureCookieRequest(req, ctx.env),
      }),
    );
    res.json({
      token: rotated.accessToken,
      sessionId: rotated.sessionId,
      expiresAt: rotated.expiresAt,
      refreshExpiresAt: rotated.refreshExpiresAt,
      rememberMe: rotated.rememberMe,
    });
  });

  router.post('/auth/logout', requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const cookies = parseCookieHeader(req.headers.cookie);
    ctx.sessions.revokeToken(token);
    ctx.sessions.revokeByRefreshToken(cookies[REFRESH_COOKIE_NAME]);
    res.setHeader('Set-Cookie', buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    systemLogger.info('auth', `Admin signed out from ${getClientIp(req)}`);
    res.json({ ok: true });
  });

  router.post('/auth/logout-all', requireAuth, (req, res) => {
    const count = ctx.sessions.revokeAll();
    res.setHeader('Set-Cookie', buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    systemLogger.security('auth', `Revoked all ${count} active admin sessions`);
    res.json({ ok: true, revoked: count });
  });

  router.get('/auth/sessions', requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const currentId = ctx.sessions.getSessionIdForAccessToken(token);
    res.json({
      sessions: ctx.sessions.listSessions(currentId),
      currentSessionId: currentId,
    });
  });

  router.delete('/auth/sessions/:id', requireAuth, (req, res) => {
    const { token } = extractAuthToken(req);
    const currentId = ctx.sessions.getSessionIdForAccessToken(token);
    const deleted = ctx.sessions.revokeById(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Session not found' });
      return;
    }
    if (req.params.id === currentId) {
      res.setHeader('Set-Cookie', buildClearAuthCookies(isSecureCookieRequest(req, ctx.env)));
    }
    systemLogger.security('auth', `Revoked session ${req.params.id}`);
    res.json({ ok: true, revokedCurrent: req.params.id === currentId });
  });

  // Short-lived SSE ticket
  router.post('/events/ticket', requireAuth, (_req, res) => {
    const ticket = crypto.randomBytes(24).toString('hex');
    streamTickets.set(ticket, Date.now() + 30_000);
    const now = Date.now();
    for (const [k, exp] of streamTickets.entries()) {
      if (now > exp) streamTickets.delete(k);
    }
    res.json({ ticket });
  });

  router.get('/events', (req, res) => {
    const ticket = typeof req.query.ticket === 'string' ? req.query.ticket : '';
    const expires = streamTickets.get(ticket);
    if (!ticket || !expires || Date.now() > expires) {
      res.status(401).json({ error: 'Invalid or expired stream ticket' });
      return;
    }
    streamTickets.delete(ticket);

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ timestamp: Date.now() })}\n\n`);
    sseClients.add(res);

    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  // --- Protected Dashboard & Control Endpoints ---

  router.get('/status', requireAuth, (req, res) => {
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
      proxyCredentialsConfigured: proxyAuth.state === 'configured',
      proxyAuthState: proxyAuth.state,
      proxyAuthSource: proxyAuth.source,
      proxyPasswordRedacted: proxyAuth.passwordHash ? redactSecret(proxyAuth.passwordHash) : 'Not configured',
      protocols,
      telemetry: snapshot,
      traffic: agg,
      performanceMode: state.settings.performanceMode || 'balanced',
      activeSessionCount: ctx.sessions.listSessions(ctx.sessions.getSessionIdForAccessToken(token)).length,
      security: {
        rateLimiter: ctx.rateLimiter.getStats(),
        dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
        allowedDestinationPorts: state.settings.allowedDestinationPorts,
        envSecretActive: Boolean(ctx.env.adminSecret),
      },
      adblockEnabled: ctx.adblock.isEnabled(),
      adblockStats: ctx.adblock.getStatistics(),
    });
  });

  router.get('/protocols', requireAuth, (req, res) => {
    res.json({
      publicHost: resolveDisplayHost(req),
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost(req)),
    });
  });

  router.get('/connections', requireAuth, (_req, res) => {
    res.json({
      connections: ctx.proxyManager.connectionManager.getActiveConnections(),
      maxConnections: ctx.store.getState().settings.maxConnections,
    });
  });

  router.get('/connections/history', requireAuth, (req, res) => {
    const limit = Number.parseInt(String(req.query.limit || 100), 10);
    res.json({
      history: ctx.proxyManager.connectionManager.getHistory(Number.isFinite(limit) ? limit : 100),
    });
  });

  router.delete('/connections/:id', requireAuth, (req, res) => {
    const ok = ctx.proxyManager.connectionManager.terminate(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Connection not found' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/traffic', requireAuth, (_req, res) => {
    res.json({
      aggregate: ctx.proxyManager.connectionManager.getAggregateCounters(),
      byProtocol: {
        http: ctx.proxyManager.connectionManager.getBucketCounters('http'),
        socks4: ctx.proxyManager.connectionManager.getBucketCounters('socks4'),
        socks5: ctx.proxyManager.connectionManager.getBucketCounters('socks5'),
      },
    });
  });

  router.get('/network/speed', requireAuth, (_req, res) => {
    res.json({
      snapshot: ctx.telemetry.getLatestSnapshot(),
      historyResults: ctx.store.getState().speedTests,
    });
  });

  router.get('/network/history', requireAuth, (req, res) => {
    const raw = typeof req.query.range === 'string' ? req.query.range : '5m';
    const range: '1m' | '5m' | '1h' | '24h' =
      raw === '1m' || raw === '5m' || raw === '1h' || raw === '24h' ? raw : '5m';
    res.json({
      range,
      samples: ctx.telemetry.getHistory(range),
    });
  });

  router.get('/network/speed-test/ping', requireAuth, (_req, res) => {
    res.json({ ts: Date.now() });
  });

  router.get('/network/speed-test/download', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest:${ip}`, 15);
    if (!rl.allowed) {
      res.status(429).json({ error: 'Speed test rate limit reached. Wait a moment before retrying.' });
      return;
    }
    const requested = Number.parseInt(String(req.query.bytes || SPEED_TEST_DEFAULT_BYTES), 10);
    const byteLen = Math.max(65_536, Math.min(SPEED_TEST_MAX_BYTES, Number.isFinite(requested) ? requested : SPEED_TEST_DEFAULT_BYTES));
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', String(byteLen));
    res.setHeader('Cache-Control', 'no-store');
    if (byteLen <= speedPayloadBuffer.length) {
      res.end(speedPayloadBuffer.subarray(0, byteLen));
    } else {
      res.write(speedPayloadBuffer);
      res.end(speedPayloadBuffer.subarray(0, byteLen - speedPayloadBuffer.length));
    }
  });

  router.post(
    '/network/speed-test/upload',
    requireAuth,
    express.raw({ type: '*/*', limit: `${Math.ceil(SPEED_TEST_MAX_BYTES / 1024 / 1024)}mb` }),
    (req, res) => {
      const ip = getClientIp(req);
      const rl = ctx.rateLimiter.checkRateLimit(`speedtest-up:${ip}`, 15);
      if (!rl.allowed) {
        res.status(429).json({ error: 'Speed test upload rate limit reached.' });
        return;
      }
      const receivedBytes = Buffer.isBuffer(req.body) ? req.body.length : 0;
      res.json({ receivedBytes, timestamp: Date.now() });
    },
  );

  router.post('/network/speed-test', requireAuth, async (req, res) => {
    const ip = getClientIp(req);
    const rl = ctx.rateLimiter.checkRateLimit(`speedtest-run:${ip}`, 10);
    if (!rl.allowed) {
      res.status(429).json({ error: 'Speed test cooldown active. Please wait before running again.' });
      return;
    }

    if (req.body?.mode === 'record_client') {
      const parsed = RecordClientSpeedTestSchema.safeParse(req.body.result);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid speed test metrics payload' });
        return;
      }
      const entry = {
        id: crypto.randomBytes(6).toString('hex'),
        timestamp: Date.now(),
        ...parsed.data,
        packetLossPercent: null,
        dnsTimeMs: ctx.proxyManager.dnsResolver.getAverageDnsTimeMs(),
        tcpConnectMs: ctx.proxyManager.connectionManager.getAverageTcpConnectMs(),
        testServer: `${resolveDisplayHost(req)} (client ↔ server)`,
        scope: 'client_to_server' as const,
        note: 'Measured directly between your browser and this gateway backend.',
      };
      ctx.store.addSpeedTest(entry);
      res.json({ result: entry, history: ctx.store.getState().speedTests });
      return;
    }

    const result = await runServerOutboundProbe();
    ctx.store.addSpeedTest(result);
    res.json({ result, history: ctx.store.getState().speedTests });
  });

  // Proxy control
  router.post('/proxy/start', requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.startAll();
    systemLogger.info('proxy', result.ok ? 'All proxy listeners started' : `Proxy start warnings: ${result.errors.join(', ')}`);
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.post('/proxy/stop', requireAuth, async (_req, res) => {
    await ctx.proxyManager.stopAll();
    systemLogger.info('proxy', 'All proxy listeners stopped');
    res.json({
      ok: true,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.post('/proxy/restart', requireAuth, async (_req, res) => {
    const result = await ctx.proxyManager.restartAll();
    systemLogger.info('proxy', result.ok ? 'Proxy listeners restarted' : `Restart warnings: ${result.errors.join(', ')}`);
    res.json({
      ...result,
      protocols: ctx.proxyManager.getProtocolStatuses(resolveDisplayHost()),
    });
  });

  router.put('/proxy/credentials', requireAuth, (req, res) => {
    const parsed = ProxyCredsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials' });
      return;
    }
    if (ctx.store.isProxyAuthEnvManaged()) {
      // Nothing is saved: return a hash of the submitted password to paste into Railway Variables.
      const problem = ctx.store.getProxyAuthReason();
      res.setHeader('Cache-Control', 'no-store');
      res.status(409).json({
        error: `Proxy credentials are managed via PROXY_USERNAME and PROXY_PASSWORD_HASH environment variables, so nothing was saved. ${
          problem || 'The current variables are valid and active.'
        } To change them, set PROXY_USERNAME and the hash below in Railway Variables, then redeploy.`,
        generatedPasswordHash: hashPassword(parsed.data.password),
      });
      return;
    }
    ctx.store.setProxyCredentials(parsed.data.username, hashPassword(parsed.data.password));
    systemLogger.security('proxy', `Proxy credentials updated for user '${parsed.data.username}'`);
    res.json({
      ok: true,
      proxyUsername: parsed.data.username,
      proxyCredentialsConfigured: true,
    });
  });

  // Performance profiles
  router.get('/performance/profiles', requireAuth, (_req, res) => {
    const s = ctx.store.getState().settings;
    res.json({
      activeMode: s.performanceMode || 'balanced',
      profiles: Object.values(PERFORMANCE_PROFILES),
      currentSettings: {
        maxConnections: s.maxConnections,
        connectionTimeoutMs: s.connectionTimeoutMs,
        idleTimeoutMs: s.idleTimeoutMs,
        dnsCacheMaxEntries: s.dnsCacheMaxEntries,
        dnsCacheTtlMs: s.dnsCacheTtlMs,
        monitoringIntervalMs: s.monitoringIntervalMs,
        rateLimitMaxPerMinute: s.rateLimitMaxPerMinute,
        httpKeepAlive: Boolean(s.httpKeepAlive),
      },
      dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
      telemetry: ctx.telemetry.getLatestSnapshot(),
    });
  });

  router.post('/performance/mode', requireAuth, (req, res) => {
    const mode = String(req.body?.mode || '') as PerformanceMode;
    const spec = PERFORMANCE_PROFILES[mode];
    if (!spec) {
      res.status(400).json({ error: 'Invalid performance mode' });
      return;
    }
    const updated = ctx.store.updateSettings({
      performanceMode: mode,
      ...spec.settings,
    });
    ctx.proxyManager.applySettings();
    ctx.telemetry.setIntervalMs(spec.settings.monitoringIntervalMs);
    systemLogger.info('performance', `Switched performance mode to ${spec.label}`);
    res.json({ activeMode: mode, settings: updated });
  });

  router.post('/dns/cache/clear', requireAuth, (_req, res) => {
    ctx.proxyManager.dnsResolver.clearCache();
    systemLogger.info('dns', 'DNS cache cleared by administrator');
    res.json({ ok: true, dnsCache: ctx.proxyManager.dnsResolver.getCacheStats() });
  });

  // AX AdBlock Ultimate
  router.get('/adblock/status', requireAuth, (_req, res) => {
    res.json({
      enabled: ctx.adblock.isEnabled(),
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
      dnsCache: ctx.proxyManager.dnsResolver.getCacheStats(),
    });
  });

  router.post('/adblock/toggle', requireAuth, (req, res) => {
    const nextEnabled = typeof req.body?.enabled === 'boolean' ? req.body.enabled : !ctx.adblock.isEnabled();
    ctx.adblock.setEnabled(nextEnabled);
    ctx.store.updateAdBlock({ enabled: nextEnabled });
    res.json({
      enabled: ctx.adblock.isEnabled(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.get('/adblock/statistics', requireAuth, (_req, res) => {
    res.json(ctx.adblock.getStatistics());
  });

  router.get('/adblock/filters', requireAuth, (_req, res) => {
    res.json({
      config: ctx.adblock.getConfig(),
      lists: ctx.adblock.getFilterLists(),
    });
  });

  router.put('/adblock/filters', requireAuth, (req, res) => {
    const parsed = AdBlockFiltersSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid AdBlock configuration' });
      return;
    }
    const current = ctx.adblock.getConfig();
    const mergedCategories: Record<AdBlockCategory, boolean> = {
      ...current.categories,
      ...(parsed.data.categories ?? {}),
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
      disabledSourceIds: parsed.data.disabledSourceIds ?? current.disabledSourceIds,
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
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/regex', requireAuth, (req, res) => {
    const parsed = RegexRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid regex rule' });
      return;
    }
    const safety = isSafeRegexPattern(parsed.data.pattern);
    if (!safety.safe) {
      res.status(400).json({ error: `Unsafe regex rejected: ${safety.reason}` });
      return;
    }
    const current = ctx.adblock.getConfig();
    const nextRules = [
      ...(current.regexRules ?? []),
      {
        id: crypto.randomBytes(4).toString('hex'),
        pattern: parsed.data.pattern,
        category: parsed.data.category,
        enabled: parsed.data.enabled ?? true,
        note: parsed.data.note,
      },
    ].slice(0, 50);
    const nextConfig = { ...current, regexRules: nextRules };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ config: ctx.adblock.getConfig(), statistics: ctx.adblock.getStatistics() });
  });

  router.delete('/adblock/regex/:id', requireAuth, (req, res) => {
    const current = ctx.adblock.getConfig();
    const nextRules = (current.regexRules ?? []).filter((r) => r.id !== req.params.id);
    const nextConfig = { ...current, regexRules: nextRules };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ config: ctx.adblock.getConfig(), statistics: ctx.adblock.getStatistics() });
  });

  router.post('/adblock/sources', requireAuth, (req, res) => {
    const parsed = RemoteSourceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid source payload' });
      return;
    }
    if (!parsed.data.url.startsWith('https://')) {
      res.status(400).json({ error: 'Only HTTPS blocklist URLs are permitted.' });
      return;
    }
    const current = ctx.adblock.getConfig();
    const nextSources = [
      ...(current.remoteSources ?? []),
      {
        id: `custom-${crypto.randomBytes(4).toString('hex')}`,
        name: parsed.data.name,
        url: parsed.data.url,
        category: parsed.data.category,
        enabled: true,
      },
    ].slice(0, 20);
    const nextConfig = { ...current, remoteSources: nextSources };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ lists: ctx.adblock.getFilterLists(), config: ctx.adblock.getConfig() });
  });

  router.delete('/adblock/sources/:id', requireAuth, (req, res) => {
    const current = ctx.adblock.getConfig();
    const nextSources = (current.remoteSources ?? []).filter((s) => s.id !== req.params.id);
    const nextConfig = { ...current, remoteSources: nextSources };
    ctx.adblock.updateConfig(nextConfig);
    ctx.store.updateAdBlock(nextConfig);
    res.json({ lists: ctx.adblock.getFilterLists(), config: ctx.adblock.getConfig() });
  });

  router.post('/adblock/sources/:id/update', requireAuth, async (req, res) => {
    const result = await ctx.adblock.updateSource(req.params.id);
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/sources/update-all', requireAuth, async (_req, res) => {
    const results = await ctx.adblock.updateAllEnabledSources();
    res.json({
      results,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/refresh', requireAuth, (_req, res) => {
    const result = ctx.adblock.refreshFilters();
    res.json({
      ...result,
      lists: ctx.adblock.getFilterLists(),
      statistics: ctx.adblock.getStatistics(),
    });
  });

  router.post('/adblock/cache/clear', requireAuth, (_req, res) => {
    ctx.adblock.clearDecisionCache();
    res.json({ ok: true, statistics: ctx.adblock.getStatistics() });
  });

  router.post('/adblock/report-fp', requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const note = typeof req.body?.note === 'string' ? req.body.note.trim() : '';
    if (!domain) {
      res.status(400).json({ error: 'Domain is required' });
      return;
    }
    const entry = ctx.adblock.reportFalsePositive(domain, note);
    ctx.store.setFalsePositives(ctx.adblock.getStatistics().falsePositives);
    res.json({ entry, statistics: ctx.adblock.getStatistics() });
  });

  router.post('/adblock/check', requireAuth, (req, res) => {
    const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    if (!domain) {
      res.status(400).json({ error: 'Domain is required' });
      return;
    }
    const decision = ctx.adblock.evaluateDomain(domain, false);
    res.json({ decision, adblockEnabled: ctx.adblock.isEnabled() });
  });

  // Smart Redirect Guard
  router.get('/redirect-guard/events', requireAuth, (_req, res) => {
    res.json({ events: ctx.store.getState().redirectEvents });
  });

  router.post('/redirect-guard/check', requireAuth, (req, res) => {
    const parsed = RedirectCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid URL or domain' });
      return;
    }
    const result = evaluateRedirectRisk({
      rawUrlOrDomain: parsed.data.url,
      sourceDomain: parsed.data.sourceDomain,
      redirectCount: parsed.data.redirectCount,
    });
    if (parsed.data.recordEvent !== false) {
      ctx.store.addRedirectEvent(result.event);
    }
    res.json(result);
  });

  router.delete('/redirect-guard/events', requireAuth, (_req, res) => {
    ctx.store.clearRedirectEvents();
    res.json({ ok: true });
  });

  // Tools Center (real measurements only)
  router.post('/tools/dns-lookup', requireAuth, async (req, res) => {
    const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
    const resolver = typeof req.body?.resolver === 'string' ? req.body.resolver.trim() : undefined;
    if (!domain) {
      res.status(400).json({ error: 'Domain is required' });
      return;
    }
    const result = await runDnsLookupTool(domain, resolver);
    res.json(result);
  });

  router.post('/tools/dns-compare', requireAuth, async (req, res) => {
    const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : 'example.com';
    const fallbacks = ctx.store.getState().settings.dnsFallbackServers ?? ['1.1.1.1', '8.8.8.8'];
    const result = await runDnsResolverComparison(domain, fallbacks);
    res.json(result);
  });

  router.get('/tools/public-ip', requireAuth, async (_req, res) => {
    const result = await checkServerPublicIp();
    res.json(result);
  });

  router.post('/tools/proxy-probe', requireAuth, async (_req, res) => {
    const s = ctx.store.getState().settings;
    const [httpRes, s4Res, s5Res] = await Promise.all([
      probeLocalProxyProtocol('http', s.httpProxyPort),
      probeLocalProxyProtocol('socks4', s.socks4ProxyPort),
      probeLocalProxyProtocol('socks5', s.socks5ProxyPort),
    ]);
    res.json({ results: [httpRes, s4Res, s5Res], checkedAt: Date.now() });
  });

  router.post('/tools/validate-blocklist', requireAuth, (req, res) => {
    const content = typeof req.body?.content === 'string' ? req.body.content.slice(0, 200_000) : '';
    if (!content.trim()) {
      res.status(400).json({ error: 'Paste blocklist or hosts rules to validate.' });
      return;
    }
    res.json(validateBlocklistText(content));
  });

  // Ecosystem / Companion module status (honest matrix)
  router.get('/ecosystem/status', requireAuth, (req, res) => {
    const s = ctx.store.getState().settings;
    const displayHost = resolveDisplayHost(req);
    res.json({
      gatewayHost: displayHost,
      ports: {
        http: s.httpProxyPort,
        socks4: s.socks4ProxyPort,
        socks5: s.socks5ProxyPort,
      },
      platforms: [
        {
          id: 'browser-extension',
          name: 'Browser Extension (Chrome / Edge / Chromium / Firefox)',
          status: 'companion_starter',
          path: 'extension/',
          capabilities: [
            'Manifest V3 declarativeNetRequest network blocking',
            'Cosmetic CSS element hiding for ad containers',
            'Per-domain allowlist & ON/OFF toggle',
            'AX Dashboard sync scaffold',
          ],
          note: 'Required for cosmetic in-page HTTPS element hiding without TLS MITM.',
        },
        {
          id: 'android',
          name: 'Android (HTTP Proxy + VpnService Companion)',
          status: 'needs_device_test',
          path: 'companion/android/',
          capabilities: [
            'Wi-Fi HTTP/HTTPS proxy setup guide',
            'Compatible SOCKS5 VpnService clients (SagerNet / NekoBox / Tun2Socks)',
            'Kotlin VpnService DNS-filtering starter module',
          ],
          note: 'Apps using hardcoded DNS, DoH, or QUIC/UDP can bypass system HTTP proxy.',
        },
        {
          id: 'windows',
          name: 'Windows 10 / 11',
          status: 'helper_included',
          path: 'companion/windows/',
          capabilities: [
            'PowerShell HTTP/HTTPS system proxy toggle script',
            'SOCKS5 client configuration guide (Firefox / sing-box / Clash)',
            'Verification CLI script',
          ],
          note: 'System proxy applies only to WinHTTP/WinINET-aware apps; use TUN/SOCKS client for full routing.',
        },
        {
          id: 'linux',
          name: 'Linux (CLI & Environment)',
          status: 'helper_included',
          path: 'companion/linux/',
          capabilities: [
            'Bash environment exporter (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY)',
            'curl verification script for HTTP, SOCKS4a, and SOCKS5',
            'Systemd/DNS filtering guidance',
          ],
          note: 'CLI apps honor env vars; GUI/flatpak apps may require separate proxy settings.',
        },
      ],
    });
  });

  // System logs (redacted ring buffer)
  router.get('/logs', requireAuth, (req, res) => {
    const level = typeof req.query.level === 'string' && req.query.level ? (req.query.level as LogLevel) : undefined;
    const category =
      typeof req.query.category === 'string' && req.query.category
        ? (req.query.category as LogCategory)
        : undefined;
    const limit = Number.parseInt(String(req.query.limit || 150), 10);
    res.json({ logs: systemLogger.getLogs({ level, category, limit: Number.isFinite(limit) ? limit : 150 }) });
  });

  router.delete('/logs', requireAuth, (_req, res) => {
    systemLogger.clear();
    systemLogger.info('system', 'Log buffer cleared by administrator');
    res.json({ ok: true });
  });

  // Diagnostics
  router.get('/diagnostics', requireAuth, async (req, res) => {
    const runNow = req.query.run === 'true' || lastDiagnostics.length === 0;
    if (runNow) {
      lastDiagnostics = await runDiagnosticsSuite({
        proxyManager: ctx.proxyManager,
        adblock: ctx.adblock,
        store: ctx.store,
        apiPort: ctx.env.apiPort,
      });
    }
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now(),
    });
  });

  router.post('/diagnostics/run', requireAuth, async (_req, res) => {
    lastDiagnostics = await runDiagnosticsSuite({
      proxyManager: ctx.proxyManager,
      adblock: ctx.adblock,
      store: ctx.store,
      apiPort: ctx.env.apiPort,
    });
    res.json({
      results: lastDiagnostics,
      ranAt: lastDiagnostics[0]?.checkedAt ?? Date.now(),
    });
  });

  // Settings
  router.get('/settings', requireAuth, (req, res) => {
    const state = ctx.store.getState();
    const proxyAuth = ctx.store.getProxyAuthStatus();
    res.json({
      settings: {
        ...state.settings,
        publicHost: resolveDisplayHost(req),
      },
      envOverrides: {
        publicHost: Boolean(ctx.env.publicHost),
        adminSecret: Boolean(ctx.env.adminSecret),
        proxyCredentials: ctx.store.isProxyAuthEnvManaged(),
        adblockEnabled: ctx.env.adblockEnabledEnv !== null,
      },
      proxyUsername: proxyAuth.username,
      proxyCredentialsConfigured: proxyAuth.state === 'configured',
      proxyAuthState: proxyAuth.state,
    });
  });

  router.put('/settings', requireAuth, (req, res) => {
    const parsed = SettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid settings' });
      return;
    }
    const updated = ctx.store.updateSettings(parsed.data);
    ctx.proxyManager.applySettings();
    if (parsed.data.monitoringIntervalMs) {
      ctx.telemetry.setIntervalMs(parsed.data.monitoringIntervalMs);
    }
    systemLogger.info('system', 'Gateway settings updated');
    res.json({ settings: updated });
  });

  router.put('/settings/admin-password', requireAuth, (_req, res) => {
    res.status(400).json({
      error: 'Admin authentication is managed exclusively via the ADMIN_SECRET environment variable.',
    });
  });

  return router;
}
