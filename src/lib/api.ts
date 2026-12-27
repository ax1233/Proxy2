import type {
  ActiveConnection,
  AdBlockCategory,
  AdBlockConfig,
  AdBlockStatistics,
  ConnectionHistoryEntry,
  DiagnosticCheckResult,
  DnsCacheStats,
  DnsLookupToolResult,
  EcosystemStatusResponse,
  FilterListSource,
  GatewaySettings,
  GatewayStatusPayload,
  LocalProxyProbeResult,
  NetworkSample,
  PerformanceMode,
  PerformanceProfileSpec,
  ProtocolRuntimeStatus,
  PublicIpResult,
  PublicSessionInfo,
  RedirectCheckResponse,
  RedirectEvent,
  SpeedTestResult,
  SystemLogEntry,
} from '../types';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

// Access token lives strictly in JS memory — never localStorage or sessionStorage.
// Persistent login across refreshes uses HttpOnly; Secure; SameSite cookies rotated by /api/auth/refresh.
let memoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly generatedPasswordHash?: string,
  ) {
    super(message);
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('X-Requested-With', 'AX-Dashboard');
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  if (init.body && !(init.body instanceof Uint8Array) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers,
  });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    let generatedPasswordHash: string | undefined;
    try {
      const errBody = (await response.json()) as { error?: string; generatedPasswordHash?: string };
      if (errBody.error) message = errBody.error;
      generatedPasswordHash = errBody.generatedPasswordHash;
    } catch {
      // ignore parse failure
    }
    throw new ApiError(message, generatedPasswordHash);
  }
  return (await response.json()) as T;
}

export const api = {
  getAuthStatus: () =>
    apiFetch<{
      setupRequired: boolean;
      adminSecretMissing: boolean;
      authenticated: boolean;
      hasRefreshCookie: boolean;
      envSecretActive: boolean;
      proxyCredentialsConfigured: boolean;
      defaultSessionTtlHours?: number;
    }>('/api/auth/status'),

  login: (password: string, rememberMe = true, durationHours?: number) =>
    apiFetch<{
      token: string;
      sessionId: string;
      expiresAt: number;
      refreshExpiresAt: number;
      rememberMe: boolean;
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password, rememberMe, durationHours }),
    }),

  refreshSession: () =>
    apiFetch<{
      token: string;
      sessionId: string;
      expiresAt: number;
      refreshExpiresAt: number;
      rememberMe: boolean;
    }>('/api/auth/refresh', { method: 'POST' }),

  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  logoutAll: () => apiFetch<{ ok: boolean; revoked: number }>('/api/auth/logout-all', { method: 'POST' }),

  getSessions: () =>
    apiFetch<{ sessions: PublicSessionInfo[]; currentSessionId: string | null }>('/api/auth/sessions'),

  revokeSession: (id: string) =>
    apiFetch<{ ok: boolean; revokedCurrent: boolean }>(`/api/auth/sessions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  createEventTicket: () => apiFetch<{ ticket: string }>('/api/events/ticket', { method: 'POST' }),

  getEventStreamUrl: (ticket: string) => `${API_BASE}/api/events?ticket=${encodeURIComponent(ticket)}`,

  getStatus: () => apiFetch<GatewayStatusPayload>('/api/status'),

  getConnections: () =>
    apiFetch<{ connections: ActiveConnection[]; maxConnections: number }>('/api/connections'),

  getConnectionHistory: (limit = 100) =>
    apiFetch<{ history: ConnectionHistoryEntry[] }>(`/api/connections/history?limit=${limit}`),

  terminateConnection: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/connections/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  proxyAction: (action: 'start' | 'stop' | 'restart') =>
    apiFetch<{ ok: boolean; errors?: string[]; protocols: ProtocolRuntimeStatus[] }>(
      `/api/proxy/${action}`,
      { method: 'POST' },
    ),

  updateProxyCredentials: (username: string, password: string) =>
    apiFetch<{ ok: boolean; proxyUsername: string; proxyCredentialsConfigured: boolean }>(
      '/api/proxy/credentials',
      { method: 'PUT', body: JSON.stringify({ username, password }) },
    ),

  getNetworkHistory: (range: '1m' | '5m' | '1h' | '24h') =>
    apiFetch<{ range: string; samples: NetworkSample[] }>(`/api/network/history?range=${range}`),

  getSpeedTests: () =>
    apiFetch<{ snapshot: GatewayStatusPayload['telemetry']; historyResults: SpeedTestResult[] }>(
      '/api/network/speed',
    ),

  runServerSpeedProbe: () =>
    apiFetch<{ result: SpeedTestResult; history: SpeedTestResult[] }>('/api/network/speed-test', {
      method: 'POST',
      body: JSON.stringify({ mode: 'server_outbound' }),
    }),

  recordClientSpeedTest: (result: {
    downloadMbps: number;
    uploadMbps: number;
    pingMs: number;
    jitterMs: number;
    durationMs: number;
    bytesDownloaded: number;
    bytesUploaded: number;
  }) =>
    apiFetch<{ result: SpeedTestResult; history: SpeedTestResult[] }>('/api/network/speed-test', {
      method: 'POST',
      body: JSON.stringify({ mode: 'record_client', result }),
    }),

  async runClientToServerSpeedTest(onProgress?: (stage: string) => void): Promise<SpeedTestResult> {
    const startAll = performance.now();

    onProgress?.('Measuring latency and jitter...');
    const pings: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const t0 = performance.now();
      await apiFetch<{ ts: number }>('/api/network/speed-test/ping');
      pings.push(performance.now() - t0);
    }
    const pingMs = Math.round((pings.reduce((a, b) => a + b, 0) / pings.length) * 100) / 100;
    let jitterSum = 0;
    for (let i = 1; i < pings.length; i += 1) {
      jitterSum += Math.abs(pings[i] - pings[i - 1]);
    }
    const jitterMs = pings.length > 1 ? Math.round((jitterSum / (pings.length - 1)) * 100) / 100 : 0;

    onProgress?.('Measuring download throughput (1 MB)...');
    const bytesToDownload = 1024 * 1024;
    const dlStart = performance.now();
    const dlHeaders = new Headers({ 'X-Requested-With': 'AX-Dashboard' });
    if (memoryToken) dlHeaders.set('Authorization', `Bearer ${memoryToken}`);
    const dlRes = await fetch(`${API_BASE}/api/network/speed-test/download?bytes=${bytesToDownload}`, {
      headers: dlHeaders,
      credentials: 'include',
      cache: 'no-store',
    });
    if (!dlRes.ok) throw new Error(`Download test failed (${dlRes.status})`);
    const dlBlob = await dlRes.arrayBuffer();
    const dlElapsedSec = Math.max(0.005, (performance.now() - dlStart) / 1000);
    const bytesDownloaded = dlBlob.byteLength;
    const downloadMbps = Math.round(((bytesDownloaded * 8) / dlElapsedSec / 1_000_000) * 100) / 100;

    onProgress?.('Measuring upload throughput (512 KB)...');
    const uploadBytes = 512 * 1024;
    const payload = new Uint8Array(uploadBytes);
    for (let i = 0; i < payload.length; i += 64) {
      payload[i] = i & 0xff;
    }
    const upStart = performance.now();
    const upHeaders = new Headers({
      'Content-Type': 'application/octet-stream',
      'X-Requested-With': 'AX-Dashboard',
    });
    if (memoryToken) upHeaders.set('Authorization', `Bearer ${memoryToken}`);
    const upRes = await fetch(`${API_BASE}/api/network/speed-test/upload`, {
      method: 'POST',
      headers: upHeaders,
      credentials: 'include',
      body: payload,
    });
    if (!upRes.ok) throw new Error(`Upload test failed (${upRes.status})`);
    await upRes.json();
    const upElapsedSec = Math.max(0.005, (performance.now() - upStart) / 1000);
    const uploadMbps = Math.round(((uploadBytes * 8) / upElapsedSec / 1_000_000) * 100) / 100;

    const durationMs = Math.round(performance.now() - startAll);
    const saved = await api.recordClientSpeedTest({
      downloadMbps,
      uploadMbps,
      pingMs,
      jitterMs,
      durationMs,
      bytesDownloaded,
      bytesUploaded: uploadBytes,
    });
    return saved.result;
  },

  // Performance profiles & DNS cache
  getPerformanceProfiles: () =>
    apiFetch<{
      activeMode: PerformanceMode;
      profiles: PerformanceProfileSpec[];
      currentSettings: PerformanceProfileSpec['settings'];
      dnsCache: DnsCacheStats;
      telemetry: GatewayStatusPayload['telemetry'];
    }>('/api/performance/profiles'),

  setPerformanceMode: (mode: PerformanceMode) =>
    apiFetch<{ activeMode: PerformanceMode; settings: GatewaySettings }>('/api/performance/mode', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    }),

  clearDnsCache: () =>
    apiFetch<{ ok: boolean; dnsCache: DnsCacheStats }>('/api/dns/cache/clear', { method: 'POST' }),

  // AX AdBlock Ultimate
  getAdBlockStatus: () =>
    apiFetch<{
      enabled: boolean;
      config: AdBlockConfig;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
      dnsCache?: DnsCacheStats;
    }>('/api/adblock/status'),

  toggleAdBlock: (enabled: boolean) =>
    apiFetch<{ enabled: boolean; statistics: AdBlockStatistics }>('/api/adblock/toggle', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),

  updateAdBlockFilters: (payload: Partial<AdBlockConfig>) =>
    apiFetch<{
      config: AdBlockConfig;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/filters', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addAdBlockRegex: (pattern: string, category: AdBlockCategory, note?: string) =>
    apiFetch<{ config: AdBlockConfig; statistics: AdBlockStatistics }>('/api/adblock/regex', {
      method: 'POST',
      body: JSON.stringify({ pattern, category, note }),
    }),

  deleteAdBlockRegex: (id: string) =>
    apiFetch<{ config: AdBlockConfig; statistics: AdBlockStatistics }>(`/api/adblock/regex/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  addAdBlockSource: (name: string, url: string, category: AdBlockCategory) =>
    apiFetch<{ lists: FilterListSource[]; config: AdBlockConfig }>('/api/adblock/sources', {
      method: 'POST',
      body: JSON.stringify({ name, url, category }),
    }),

  deleteAdBlockSource: (id: string) =>
    apiFetch<{ lists: FilterListSource[]; config: AdBlockConfig }>(`/api/adblock/sources/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updateAdBlockSource: (id: string) =>
    apiFetch<{
      ok: boolean;
      domainCount: number;
      message: string;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>(`/api/adblock/sources/${encodeURIComponent(id)}/update`, { method: 'POST' }),

  updateAllAdBlockSources: () =>
    apiFetch<{
      results: Array<{ id: string; ok: boolean; domainCount: number; message: string }>;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/sources/update-all', { method: 'POST' }),

  refreshAdBlockFilters: () =>
    apiFetch<{
      updatedAt: number;
      totalDomains: number;
      status: string;
      lists: FilterListSource[];
      statistics: AdBlockStatistics;
    }>('/api/adblock/refresh', { method: 'POST' }),

  clearAdBlockCache: () =>
    apiFetch<{ ok: boolean; statistics: AdBlockStatistics }>('/api/adblock/cache/clear', { method: 'POST' }),

  reportFalsePositive: (domain: string, note: string) =>
    apiFetch<{ statistics: AdBlockStatistics }>('/api/adblock/report-fp', {
      method: 'POST',
      body: JSON.stringify({ domain, note }),
    }),

  checkAdBlockDomain: (domain: string) =>
    apiFetch<{
      adblockEnabled: boolean;
      decision: { blocked: boolean; domain: string; category?: string; reason?: string; cached?: boolean };
    }>('/api/adblock/check', { method: 'POST', body: JSON.stringify({ domain }) }),

  // Redirect Guard
  getRedirectEvents: () => apiFetch<{ events: RedirectEvent[] }>('/api/redirect-guard/events'),

  checkRedirectUrl: (url: string, sourceDomain?: string, redirectCount?: number) =>
    apiFetch<RedirectCheckResponse>('/api/redirect-guard/check', {
      method: 'POST',
      body: JSON.stringify({ url, sourceDomain, redirectCount, recordEvent: true }),
    }),

  clearRedirectEvents: () => apiFetch<{ ok: boolean }>('/api/redirect-guard/events', { method: 'DELETE' }),

  // Tools Center
  dnsLookup: (domain: string, resolver?: string) =>
    apiFetch<DnsLookupToolResult>('/api/tools/dns-lookup', {
      method: 'POST',
      body: JSON.stringify({ domain, resolver }),
    }),

  dnsCompare: (domain: string) =>
    apiFetch<{ domain: string; results: DnsLookupToolResult[] }>('/api/tools/dns-compare', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),

  checkPublicIp: () => apiFetch<PublicIpResult>('/api/tools/public-ip'),

  probeLocalProxies: () =>
    apiFetch<{ results: LocalProxyProbeResult[]; checkedAt: number }>('/api/tools/proxy-probe', {
      method: 'POST',
    }),

  validateBlocklist: (content: string) =>
    apiFetch<{
      validDomainsCount: number;
      validLines: number;
      invalidLines: number;
      commentLines: number;
      sample: string[];
      status: string;
    }>('/api/tools/validate-blocklist', { method: 'POST', body: JSON.stringify({ content }) }),

  // Ecosystem
  getEcosystemStatus: () => apiFetch<EcosystemStatusResponse>('/api/ecosystem/status'),

  // Logs
  getLogs: (params?: { level?: string; category?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.level) qs.set('level', params.level);
    if (params?.category) qs.set('category', params.category);
    if (params?.limit) qs.set('limit', String(params.limit));
    return apiFetch<{ logs: SystemLogEntry[] }>(`/api/logs${qs.toString() ? `?${qs}` : ''}`);
  },

  clearLogs: () => apiFetch<{ ok: boolean }>('/api/logs', { method: 'DELETE' }),

  // Diagnostics
  getDiagnostics: (run = false) =>
    apiFetch<{ results: DiagnosticCheckResult[]; ranAt: number }>(
      `/api/diagnostics${run ? '?run=true' : ''}`,
    ),

  runDiagnostics: () =>
    apiFetch<{ results: DiagnosticCheckResult[]; ranAt: number }>('/api/diagnostics/run', {
      method: 'POST',
    }),

  // Settings
  getSettings: () =>
    apiFetch<{
      settings: GatewaySettings;
      envOverrides: {
        publicHost: boolean;
        adminSecret: boolean;
        proxyCredentials: boolean;
        adblockEnabled: boolean;
      };
      proxyUsername: string;
      proxyCredentialsConfigured: boolean;
    }>('/api/settings'),

  updateSettings: (settings: Partial<GatewaySettings>) =>
    apiFetch<{ settings: GatewaySettings }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    }),
};
