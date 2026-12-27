import http from 'node:http';
import net from 'node:net';
import { URL } from 'node:url';
import type { ConnectionManager } from './connectionManager.ts';
import type { SafeDnsResolver } from './dnsCache.ts';
import type { SecurityRateLimiter } from '../security/rateLimiter.ts';
import { validateDestinationPort } from '../security/ipGuard.ts';
import type { AdBlockEngine } from '../adblock/filterEngine.ts';
import type { ServerState } from '../types.ts';

export interface ProxySharedDeps {
  connectionManager: ConnectionManager;
  dnsResolver: SafeDnsResolver;
  rateLimiter: SecurityRateLimiter;
  adblock: AdBlockEngine;
  verifyProxyCredentials: (username: string, password: string) => boolean;
  verifySocks4UserId: (userId: string) => boolean;
  hasProxyCredentials: () => boolean;
  getProxyAuthState?: () => {
    state: 'configured' | 'missing' | 'partial' | 'invalid_hash';
    source: 'env' | 'dashboard' | 'none';
  };
  getAllowedPorts: () => number[];
  getTimeouts: () => { connectionTimeoutMs: number; idleTimeoutMs: number };
  getHttpKeepAlive?: () => boolean;
}

function parseBasicProxyAuth(headerValue: string | string[] | undefined): { username: string; password: string } | null {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return null;
  const match = /^basic\s+(.+)$/i.exec(raw.trim());
  if (!match) return null;
  const encoded = match[1].trim();
  if (!encoded) return null;
  try {
    const decoded = Buffer.from(encoded, 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep === -1) return null;
    return { username: decoded.slice(0, sep), password: decoded.slice(sep + 1) };
  } catch {
    return null;
  }
}

export class HttpProxyServer {
  private server: http.Server | null = null;
  private status: ServerState = 'stopped';
  private lastError: string | null = null;
  private currentPort = 0;
  private currentHost = '0.0.0.0';
  private keepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 64, maxFreeSockets: 16, timeout: 30_000 });

  constructor(private deps: ProxySharedDeps) {}

  getStatus(): { status: ServerState; port: number; host: string; lastError: string | null } {
    return {
      status: this.status,
      port: this.currentPort,
      host: this.currentHost,
      lastError: this.lastError,
    };
  }

  private authenticate(
    clientIp: string,
    headerValue: string | string[] | undefined,
  ): { ok: boolean; statusCode: number; message: string; username?: string } {
    const lock = this.deps.rateLimiter.isLockedOut(`proxy:${clientIp}`);
    if (lock.locked) {
      return { ok: false, statusCode: 429, message: 'Too many failed auth attempts. Temporarily locked.' };
    }
    const rl = this.deps.rateLimiter.checkRateLimit(`proxy-req:${clientIp}`);
    if (!rl.allowed) {
      return { ok: false, statusCode: 429, message: 'Proxy rate limit exceeded.' };
    }
    if (!this.deps.hasProxyCredentials()) {
      const authState = this.deps.getProxyAuthState?.().state ?? 'missing';
      const message =
        authState === 'invalid_hash'
          ? 'Proxy credentials invalid: PROXY_PASSWORD_HASH must be in scrypt:<salt>:<128-hex> format.'
          : authState === 'partial'
            ? 'Proxy credentials incomplete. Set both PROXY_USERNAME and PROXY_PASSWORD_HASH.'
            : 'Proxy credentials not configured. Set PROXY_USERNAME and PROXY_PASSWORD_HASH or configure in dashboard.';
      return {
        ok: false,
        statusCode: 503,
        message,
      };
    }
    const creds = parseBasicProxyAuth(headerValue);
    if (!creds) {
      return { ok: false, statusCode: 407, message: 'Proxy authentication required.' };
    }
    if (!this.deps.verifyProxyCredentials(creds.username, creds.password)) {
      this.deps.rateLimiter.recordAuthFailure(`proxy:${clientIp}`);
      return { ok: false, statusCode: 407, message: 'Invalid proxy credentials.' };
    }
    this.deps.rateLimiter.recordAuthSuccess(`proxy:${clientIp}`);
    return { ok: true, statusCode: 200, message: 'OK', username: creds.username };
  }

  async start(port: number, bindHost = '0.0.0.0'): Promise<void> {
    if (this.server && this.status === 'running') return;
    this.status = 'starting';
    this.lastError = null;
    this.currentPort = port;
    this.currentHost = bindHost;

    const server = http.createServer((req, res) => {
      void this.handleHttpForward(req, res);
    });

    server.on('connect', (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket as net.Socket, head);
    });

    server.on('clientError', (_err, socket) => {
      if (socket.writable) {
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      } else {
        socket.destroy();
      }
    });

    server.on('error', (err) => {
      this.lastError = err.message;
      this.status = 'error';
    });

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        this.lastError = err.message;
        this.status = 'error';
        reject(err);
      };
      server.once('error', onError);
      server.listen(port, bindHost, () => {
        server.removeListener('error', onError);
        this.server = server;
        this.status = 'running';
        resolve();
      });
    });
  }

  async stop(): Promise<void> {
    if (!this.server) {
      this.status = 'stopped';
      return;
    }
    this.status = 'stopping';
    const srv = this.server;
    this.server = null;
    await new Promise<void>((resolve) => {
      srv.close(() => resolve());
      setTimeout(() => resolve(), 2500);
    });
    this.keepAliveAgent.destroy();
    this.status = 'stopped';
  }

  private async handleHttpForward(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const clientIp = req.socket.remoteAddress || 'unknown';
    const auth = this.authenticate(clientIp, req.headers['proxy-authorization']);
    if (!auth.ok) {
      if (auth.statusCode === 407) {
        this.deps.connectionManager.recordAuthFailure('http', clientIp);
      } else {
        this.deps.connectionManager.recordBlocked('http');
      }
      const headers: Record<string, string> = {
        'Content-Type': 'text/plain; charset=utf-8',
        'Connection': 'close',
      };
      if (auth.statusCode === 407) {
        headers['Proxy-Authenticate'] = 'Basic realm="AX Proxy Gateway"';
      }
      res.writeHead(auth.statusCode, headers);
      res.end(auth.message);
      return;
    }

    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked('http');
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      res.end('Connection limit reached');
      return;
    }

    let targetUrl: URL;
    try {
      const rawUrl = req.url || '';
      if (rawUrl.startsWith('http://') || rawUrl.startsWith('https://')) {
        targetUrl = new URL(rawUrl);
      } else if (req.headers.host) {
        targetUrl = new URL(`http://${req.headers.host}${rawUrl}`);
      } else {
        throw new Error('Missing target host');
      }
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Invalid proxy request URL');
      return;
    }

    if (targetUrl.protocol !== 'http:') {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Use CONNECT for HTTPS tunneling');
      return;
    }

    const targetHost = targetUrl.hostname;
    const targetPort = targetUrl.port ? Number.parseInt(targetUrl.port, 10) : 80;

    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked('http');
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end(portCheck.reason || 'Port blocked');
      return;
    }

    // Optional AX AdBlock check (fail-open; zero-overhead bypass when disabled)
    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, 'http');
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock('http', clientIp, targetHost, targetPort, adDecision.reason);
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end(`Blocked by AX AdBlock (${adDecision.category})`);
      return;
    }

    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes('ENOTFOUND') || resolved.reason?.includes('DNS lookup') || resolved.reason?.includes('EAI_AGAIN')) {
        this.deps.connectionManager.recordDnsError('http', clientIp, targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked('http');
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end(resolved.reason || 'Destination blocked');
      return;
    }

    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: 'http',
      clientSocket: req.socket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      dnsFiltered: adDecision.dnsFiltered,
      username: auth.username || 'unknown',
    });

    const sanitizedHeaders: http.OutgoingHttpHeaders = { ...req.headers };
    delete sanitizedHeaders['proxy-authorization'];
    delete sanitizedHeaders['proxy-connection'];

    const connectStart = performance.now();
    const proxyReq = http.request(
      {
        host: resolved.address,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: req.method,
        headers: {
          ...sanitizedHeaders,
          host: targetUrl.host,
        },
        timeout: timeouts.connectionTimeoutMs,
        agent: this.deps.getHttpKeepAlive?.() ? this.keepAliveAgent : false,
      },
      (proxyRes) => {
        const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
        if (proxyRes.socket) {
          this.deps.connectionManager.attachTarget(conn.id, proxyRes.socket, tcpConnectMs);
        }
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.on('data', (chunk: Buffer) => {
          this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
        });
        proxyRes.pipe(res);
        proxyRes.on('end', () => {
          this.deps.connectionManager.remove(conn.id);
        });
        proxyRes.on('error', () => {
          this.deps.connectionManager.recordFailure('http');
          this.deps.connectionManager.remove(conn.id);
        });
      },
    );

    proxyReq.on('timeout', () => {
      this.deps.connectionManager.recordTimeout('http');
      this.deps.connectionManager.remove(conn.id);
      proxyReq.destroy();
      if (!res.headersSent) {
        res.writeHead(504, { 'Content-Type': 'text/plain' });
        res.end('Upstream connection timed out');
      }
    });

    proxyReq.on('error', (err) => {
      this.deps.connectionManager.recordFailure('http');
      this.deps.connectionManager.remove(conn.id);
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end(`Upstream error: ${err.message}`);
      }
    });

    req.on('data', (chunk: Buffer) => {
      this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
    });
    // Watch the response, not the request: a bodiless GET closes `req` before upstream replies.
    res.on('close', () => {
      if (!res.writableEnded) {
        proxyReq.destroy();
        this.deps.connectionManager.remove(conn.id);
      }
    });
    req.pipe(proxyReq);
  }

  private async handleConnect(req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer): Promise<void> {
    const clientIp = clientSocket.remoteAddress || 'unknown';
    const auth = this.authenticate(clientIp, req.headers['proxy-authorization']);
    if (!auth.ok) {
      if (auth.statusCode === 407) {
        this.deps.connectionManager.recordAuthFailure('https-connect', clientIp);
      } else {
        this.deps.connectionManager.recordBlocked('https-connect');
      }
      const reason =
        auth.statusCode === 407
          ? 'Proxy Authentication Required'
          : auth.statusCode === 429
            ? 'Too Many Requests'
            : 'Service Unavailable';
      const body = `${auth.message}\n`;
      const challenge = auth.statusCode === 407 ? 'Proxy-Authenticate: Basic realm="AX Proxy Gateway"\r\n' : '';
      clientSocket.end(
        `HTTP/1.1 ${auth.statusCode} ${reason}\r\n${challenge}Content-Type: text/plain; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
      );
      return;
    }

    if (!this.deps.connectionManager.canAccept()) {
      this.deps.connectionManager.recordBlocked('https-connect');
      clientSocket.end('HTTP/1.1 503 Connection Limit Reached\r\nConnection: close\r\n\r\n');
      return;
    }

    const authority = req.url || '';
    let targetHost = '';
    let targetPort = 443;
    if (authority.startsWith('[')) {
      const closeBracket = authority.indexOf(']');
      if (closeBracket === -1) {
        clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        return;
      }
      targetHost = authority.slice(1, closeBracket);
      const portPart = authority.slice(closeBracket + 1);
      if (portPart.startsWith(':')) targetPort = Number.parseInt(portPart.slice(1), 10);
    } else {
      const colonIdx = authority.lastIndexOf(':');
      if (colonIdx !== -1) {
        targetHost = authority.slice(0, colonIdx);
        targetPort = Number.parseInt(authority.slice(colonIdx + 1), 10);
      } else {
        targetHost = authority;
      }
    }

    const portCheck = validateDestinationPort(targetPort, this.deps.getAllowedPorts());
    if (!portCheck.allowed) {
      this.deps.connectionManager.recordBlocked('https-connect');
      clientSocket.end(`HTTP/1.1 403 Forbidden\r\nX-AX-Reason: ${portCheck.reason}\r\n\r\n`);
      return;
    }

    const adDecision = this.deps.adblock.evaluateDomainSafe(targetHost, 'https-connect');
    if (adDecision.blocked) {
      this.deps.connectionManager.recordAdBlock('https-connect', clientIp, targetHost, targetPort, adDecision.reason);
      clientSocket.end(`HTTP/1.1 403 Forbidden\r\nX-AX-AdBlock: ${adDecision.category}\r\n\r\n`);
      return;
    }

    const resolved = await this.deps.dnsResolver.resolveAndValidate(targetHost);
    if (!resolved.allowed || !resolved.address) {
      if (resolved.reason?.includes('ENOTFOUND') || resolved.reason?.includes('DNS lookup') || resolved.reason?.includes('EAI_AGAIN')) {
        this.deps.connectionManager.recordDnsError('https-connect', clientIp, targetHost, targetPort, resolved.reason);
      } else {
        this.deps.connectionManager.recordBlocked('https-connect');
      }
      clientSocket.end(`HTTP/1.1 403 Forbidden\r\nX-AX-Reason: ${resolved.reason || 'Blocked'}\r\n\r\n`);
      return;
    }

    const timeouts = this.deps.getTimeouts();
    const conn = this.deps.connectionManager.register({
      protocol: 'https-connect',
      clientSocket,
      targetHost,
      targetPort,
      resolvedIp: resolved.address,
      dnsTimeMs: resolved.dnsTimeMs,
      username: auth.username || 'unknown',
    });

    const connectStart = performance.now();
    const targetSocket = net.connect({ host: resolved.address, port: targetPort });
    let established = false;

    const cleanup = () => {
      this.deps.connectionManager.remove(conn.id);
      if (!targetSocket.destroyed) targetSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };

    targetSocket.setTimeout(timeouts.connectionTimeoutMs);
    clientSocket.setTimeout(timeouts.idleTimeoutMs);

    targetSocket.once('connect', () => {
      established = true;
      const tcpConnectMs = Math.round((performance.now() - connectStart) * 100) / 100;
      targetSocket.setNoDelay(true);
      clientSocket.setNoDelay(true);
      targetSocket.setTimeout(timeouts.idleTimeoutMs);
      this.deps.connectionManager.attachTarget(conn.id, targetSocket, tcpConnectMs);

      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) {
        this.deps.connectionManager.addBytes(conn.id, 0, head.length);
        targetSocket.write(head);
      }

      targetSocket.on('data', (chunk: Buffer) => {
        this.deps.connectionManager.addBytes(conn.id, chunk.length, 0);
      });
      clientSocket.on('data', (chunk: Buffer) => {
        this.deps.connectionManager.addBytes(conn.id, 0, chunk.length);
      });

      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });

    targetSocket.on('timeout', () => {
      this.deps.connectionManager.recordTimeout('https-connect');
      if (!established && clientSocket.writable) {
        clientSocket.end('HTTP/1.1 504 Gateway Timeout\r\n\r\n');
      }
      cleanup();
    });

    clientSocket.on('timeout', () => {
      this.deps.connectionManager.recordTimeout('https-connect');
      cleanup();
    });

    targetSocket.on('error', () => {
      this.deps.connectionManager.recordFailure('https-connect');
      if (!established && clientSocket.writable) {
        clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      }
      cleanup();
    });

    clientSocket.on('error', cleanup);
    targetSocket.on('close', cleanup);
    clientSocket.on('close', cleanup);
  }
}
