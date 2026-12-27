import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import { loadEnvConfig } from './server/config.ts';
import { StateStore } from './server/store.ts';
import { SecurityRateLimiter } from './server/security/rateLimiter.ts';
import { SessionStore } from './server/security/auth.ts';
import { AdBlockEngine } from './server/adblock/filterEngine.ts';
import { ProxyManager } from './server/proxy/proxyManager.ts';
import { TelemetryMonitor } from './server/monitoring/telemetry.ts';
import { systemLogger } from './server/monitoring/logger.ts';
import { createApiRouter } from './server/api/routes.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveDistDir(): string {
  const candidates = [
    path.resolve(__dirname, 'dist'),
    path.resolve(process.cwd(), 'dist'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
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
        '[AX Proxy Gateway] FATAL: ADMIN_SECRET environment variable is required in production/Railway deployments. Refusing to start to prevent unauthorized access.',
      );
      process.exit(1);
    }
    if (env.adminSecret.length < 8) {
      console.error(
        '[AX Proxy Gateway] FATAL: ADMIN_SECRET must be at least 8 characters (16+ random characters recommended). Refusing to start.',
      );
      process.exit(1);
    }
  } else if (!env.adminSecret) {
    console.warn(
      '[AX Proxy Gateway] ADMIN_SECRET is not set. Admin login and first-run setup remain locked until ADMIN_SECRET is configured.',
    );
  }

  const store = new StateStore(env);
  const state = store.getState();
  // Resolved and reported before any proxy listener accepts connections.
  for (const line of store.getProxyAuthDiagnostics()) {
    console.log(`[AX Proxy Gateway] ${line}`);
  }
  const proxyAuthProblem = store.getProxyAuthReason();
  if (proxyAuthProblem) {
    console.warn(
      `[AX Proxy Gateway] WARNING: ${proxyAuthProblem} Proxy auth remains closed (HTTP 503 / SOCKS5 0xFF).`,
    );
  }

  const proxyPorts = [
    { name: 'HTTP_PROXY_PORT', port: state.settings.httpProxyPort },
    { name: 'SOCKS4_PROXY_PORT', port: state.settings.socks4ProxyPort },
    { name: 'SOCKS5_PROXY_PORT', port: state.settings.socks5ProxyPort },
  ];
  const seenPorts = new Map<number, string>([[env.apiPort, 'PORT']]);
  for (const p of proxyPorts) {
    const existing = seenPorts.get(p.port);
    if (existing) {
      console.error(
        `[AX Proxy Gateway] FATAL: ${p.name} (${p.port}) conflicts with ${existing} (${p.port}). Use distinct ports.`,
      );
      process.exit(1);
    }
    seenPorts.set(p.port, p.name);
  }

  const rateLimiter = new SecurityRateLimiter(
    60_000,
    state.settings.rateLimitMaxPerMinute,
    state.settings.bruteForceMaxAttempts,
    state.settings.bruteForceLockoutMs,
  );
  const sessions = new SessionStore(state.sessions, {
    onPersist: (nextSessions) => store.setSessions(nextSessions),
  });
  const adblock = new AdBlockEngine(state.adblock, state.adblockFalsePositives);
  if (env.adblockAutoUpdateEnv || state.adblock.autoUpdateEnabled) {
    adblock.startAutoUpdate(state.adblock.autoUpdateIntervalHours ?? 24);
  }
  const proxyManager = new ProxyManager(store, rateLimiter, adblock, env.proxyBindHost);
  systemLogger.info('system', `AX Proxy Gateway Ultimate 2.0 booting (API :${env.apiPort}, HTTP :${state.settings.httpProxyPort}, SOCKS4 :${state.settings.socks4ProxyPort}, SOCKS5 :${state.settings.socks5ProxyPort})`);
  const telemetry = new TelemetryMonitor(
    proxyManager.connectionManager,
    proxyManager.dnsResolver,
    state.settings.monitoringIntervalMs,
  );

  // Start real native TCP proxy listeners (HTTP/HTTPS CONNECT, SOCKS4/4a, SOCKS5)
  const proxyBoot = await proxyManager.startAll();
  if (!proxyBoot.ok) {
    console.warn('[AX Gateway] One or more proxy listeners reported errors:', proxyBoot.errors);
  }
  telemetry.start();

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(express.json({ limit: '512kb' }));

  app.use(
    '/api',
    createApiRouter({
      env,
      store,
      proxyManager,
      telemetry,
      adblock,
      rateLimiter,
      sessions,
    }),
  );

  // Explicit API 404 handler so unmatched /api and /api/* never fall back to index.html
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = resolveDistDir();
  const indexHtmlPath = path.join(distDir, 'index.html');

  if (!isProd && fs.existsSync(path.resolve(process.cwd(), 'index.html'))) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(indexHtmlPath)) {
    console.log(`[AX Proxy Gateway] Serving frontend SPA from ${distDir}`);
    app.use(
      express.static(distDir, {
        index: 'index.html',
        fallthrough: true,
        maxAge: '1h',
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('index.html')) {
            res.setHeader('Cache-Control', 'no-cache');
          }
        },
      }),
    );

    const staticAssetExt = /\.(js|mjs|css|map|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|eot|json|txt)$/i;
    app.get('*', (req, res) => {
      if (req.path === '/api' || req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API endpoint not found' });
        return;
      }
      if (req.path.startsWith('/assets/') || staticAssetExt.test(req.path)) {
        res.status(404).type('text/plain').send('Asset not found');
        return;
      }
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(indexHtmlPath, (err) => {
        if (err && !res.headersSent) {
          console.error('[AX Proxy Gateway] Failed to send index.html:', err.message);
          res.status(500).type('text/plain').send('Failed to load frontend');
        }
      });
    });
  } else {
    console.error(
      `[AX Proxy Gateway] ERROR: Built frontend not found at ${indexHtmlPath}. Run "bun run build" and verify dist/ is copied into the Docker image.`,
    );
  }

  const httpServer = http.createServer(app);
  httpServer.listen(env.apiPort, '0.0.0.0', () => {
    const s = store.getState().settings;
    console.log(
      `[AX Proxy Gateway] API+UI listening on :${env.apiPort} | HTTP/CONNECT :${s.httpProxyPort} | SOCKS4/4a :${s.socks4ProxyPort} | SOCKS5 :${s.socks5ProxyPort}`,
    );
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AX Proxy Gateway] Received ${signal}, shutting down gracefully...`);
    adblock.stopAutoUpdate();
    telemetry.stop();
    await proxyManager.stopAll();
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 4000);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

bootstrap().catch((err) => {
  console.error('[AX Proxy Gateway] Fatal boot error:', err);
  process.exit(1);
});
