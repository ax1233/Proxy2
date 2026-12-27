import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { HttpProxyServer, type ProxySharedDeps } from '../proxy/httpProxy.ts';
import { ConnectionManager } from '../proxy/connectionManager.ts';
import { SecurityRateLimiter } from '../security/rateLimiter.ts';

test('plain HTTP GET is forwarded when the upstream replies late', async () => {
  const upstream = http.createServer((_req, res) => setTimeout(() => res.end('late-ok'), 100));
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamPort = (upstream.address() as { port: number }).port;

  const deps = {
    connectionManager: new ConnectionManager(),
    rateLimiter: new SecurityRateLimiter(60_000, 100, 8, 1000),
    dnsResolver: { resolveAndValidate: async () => ({ allowed: true, address: '127.0.0.1', dnsTimeMs: 0 }) },
    adblock: { evaluateDomainSafe: () => ({ blocked: false }) },
    hasProxyCredentials: () => true,
    verifyProxyCredentials: () => true,
    getAllowedPorts: () => [upstreamPort],
    getTimeouts: () => ({ connectionTimeoutMs: 2000, idleTimeoutMs: 2000 }),
  } as unknown as ProxySharedDeps;
  const proxy = new HttpProxyServer(deps);
  const proxyPort = 20000 + Math.floor(Math.random() * 20000);
  await proxy.start(proxyPort, '127.0.0.1');

  try {
    const result = await new Promise<{ status?: number; body: string }>((resolve, reject) => {
      http
        .get(
          {
            host: '127.0.0.1',
            port: proxyPort,
            path: `http://upstream.test:${upstreamPort}/`,
            headers: { 'proxy-authorization': `Basic ${Buffer.from('u:p').toString('base64')}` },
            agent: false,
          },
          (res) => {
            let body = '';
            res.on('data', (c) => (body += c));
            res.on('end', () => resolve({ status: res.statusCode, body }));
          },
        )
        .on('error', reject);
    });
    assert.deepEqual(result, { status: 200, body: 'late-ok' });
  } finally {
    await proxy.stop();
    upstream.close();
  }
});
