import { useState, type FormEvent } from 'react';
import { Check, Copy, Play, RotateCw, Square } from 'lucide-react';
import type { GatewayStatusPayload } from '../types';
import { api, ApiError } from '../lib/api';

interface ProxyManagerPageProps {
  status: GatewayStatusPayload;
  busyAction: string | null;
  onProxyAction: (action: 'start' | 'stop' | 'restart') => void;
  onReloadStatus: () => void;
}

type GuideOs = 'android' | 'windows' | 'linux';

export function ProxyManagerPage({
  status,
  busyAction,
  onProxyAction,
  onReloadStatus,
}: ProxyManagerPageProps) {
  const [selectedProtoId, setSelectedProtoId] = useState<'http' | 'socks4' | 'socks5'>('socks5');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [guideOs, setGuideOs] = useState<GuideOs>('android');

  const [username, setUsername] = useState(status.proxyUsername || '');
  const [password, setPassword] = useState('');
  const [credStatus, setCredStatus] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [savingCreds, setSavingCreds] = useState(false);
  const [generatedHash, setGeneratedHash] = useState('');

  const selectedProto = status.protocols.find((p) => p.id === selectedProtoId) ?? status.protocols[0];

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  const fullConfigSnippet =
    selectedProto?.id === 'http'
      ? `Protocol: HTTP / HTTPS CONNECT\nHost: ${status.publicHost}\nPort: ${selectedProto.port}\nAuth: Basic Proxy-Authorization\nUsername: ${status.proxyUsername}\nURL: http://${status.proxyUsername}:<PASSWORD>@${status.publicHost}:${selectedProto.port}`
      : selectedProto?.id === 'socks4'
        ? `Protocol: SOCKS4 / SOCKS4a\nHost: ${status.publicHost}\nPort: ${selectedProto.port}\nAuth: User ID match\nUser ID: ${status.proxyUsername}`
        : `Protocol: SOCKS5\nHost: ${status.publicHost}\nPort: ${selectedProto.port}\nAuth: Username/Password (RFC 1929)\nUsername: ${status.proxyUsername}\nURL: socks5h://${status.proxyUsername}:<PASSWORD>@${status.publicHost}:${selectedProto.port}`;

  const handleSaveCreds = async (e: FormEvent) => {
    e.preventDefault();
    setCredStatus(null);
    setGeneratedHash('');
    if (username.trim().length < 3 || password.length < 6) {
      setCredStatus({ kind: 'err', text: 'Username must be >= 3 chars and password >= 6 chars.' });
      return;
    }
    setSavingCreds(true);
    try {
      await api.updateProxyCredentials(username.trim(), password);
      setPassword('');
      setCredStatus({ kind: 'ok', text: 'Proxy credentials updated and stored as scrypt hash.' });
      onReloadStatus();
    } catch (err) {
      if (err instanceof ApiError && err.generatedPasswordHash) {
        setGeneratedHash(err.generatedPasswordHash);
        setPassword('');
      }
      setCredStatus({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to update credentials.' });
    } finally {
      setSavingCreds(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Controls */}
      <section className="flex flex-col gap-4 rounded-lg border border-slate-800/80 bg-[#0D1526] p-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white">Proxy Engine Controls</h2>
          <p className="mt-1 text-xs text-slate-400">
            Separate native TCP listeners for HTTP/HTTPS CONNECT, SOCKS4/4a, and SOCKS5.
            {!status.usingPublicEnvHost && (
              <span className="text-amber-300">
                {' '}Using current host ({status.publicHost}). Set PUBLIC_PROXY_HOST / Railway TCP Proxy domain for internet access.
              </span>
            )}
          </p>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => onProxyAction('start')}
            className="inline-flex items-center gap-1.5 rounded-md bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" /> Start
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => onProxyAction('stop')}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#080E1A] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-rose-500/50 disabled:opacity-60"
          >
            <Square className="h-3.5 w-3.5" /> Stop
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => onProxyAction('restart')}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#080E1A] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-60"
          >
            <RotateCw className="h-3.5 w-3.5" /> Restart
          </button>
        </div>
      </section>

      {/* Protocol Configuration & Credentials Split */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section className="xl:col-span-2 rounded-lg border border-slate-800/80 bg-[#0D1526] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Client Connection Configuration</h3>
              <p className="text-xs text-slate-400">Select a protocol to inspect ports and copy ready-to-use parameters</p>
            </div>
            <div className="inline-flex rounded-md bg-[#080E1A] p-1 border border-slate-800">
              {status.protocols.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setSelectedProtoId(p.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                    selectedProtoId === p.id
                      ? 'bg-[#162744] text-cyan-300'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {p.id === 'http' ? 'HTTP / CONNECT' : p.id === 'socks4' ? 'SOCKS4 / 4a' : 'SOCKS5'}
                </button>
              ))}
            </div>
          </div>

          {selectedProto && (
            <>
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <dt className="text-slate-400">Server Hostname</dt>
                    <dd className="mt-1 font-numeric text-sm text-white truncate">{status.publicHost}</dd>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('host', status.publicHost)}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 shrink-0"
                  >
                    {copiedKey === 'host' ? <Check className="h-3 w-3 text-cyan-300" /> : <Copy className="h-3 w-3" />}
                    Copy Host
                  </button>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3 flex items-center justify-between gap-2">
                  <div>
                    <dt className="text-slate-400">Server Port</dt>
                    <dd className="mt-1 font-numeric text-sm text-cyan-300">{selectedProto.port}</dd>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('port', String(selectedProto.port))}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 shrink-0"
                  >
                    {copiedKey === 'port' ? <Check className="h-3 w-3 text-cyan-300" /> : <Copy className="h-3 w-3" />}
                    Copy Port
                  </button>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <dt className="text-slate-400">Username / User ID</dt>
                    <dd className="mt-1 font-numeric text-sm text-white truncate">{status.proxyUsername}</dd>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('user', status.proxyUsername)}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 shrink-0"
                  >
                    {copiedKey === 'user' ? <Check className="h-3 w-3 text-cyan-300" /> : <Copy className="h-3 w-3" />}
                    Copy Username
                  </button>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3">
                  <dt className="text-slate-400">Password & Status</dt>
                  <dd className="mt-1 font-numeric text-sm text-slate-200">
                    {status.proxyCredentialsConfigured ? 'Configured (hashed)' : 'Not configured'}
                  </dd>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3">
                  <dt className="text-slate-400">Authentication Method</dt>
                  <dd className="mt-1 text-sm text-slate-200">{selectedProto.authMethod}</dd>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#080E1A] px-4 py-3">
                  <dt className="text-slate-400">Connection Status</dt>
                  <dd className={`mt-1 text-sm font-medium ${selectedProto.status === 'running' ? 'text-cyan-300' : 'text-amber-300'}`}>
                    {selectedProto.status === 'running' ? 'Listening' : selectedProto.status}
                    {selectedProto.lastError ? ` — ${selectedProto.lastError}` : ''}
                  </dd>
                </div>
              </dl>

              <div className="flex items-center justify-between pt-2">
                <span className="text-xs text-slate-400">
                  Note: SOCKS5 UDP ASSOCIATE is disabled cleanly; TCP CONNECT is active for IPv4, IPv6, and domains.
                </span>
                <button
                  type="button"
                  onClick={() => copyText('full', fullConfigSnippet)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
                >
                  {copiedKey === 'full' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey === 'full' ? 'Copied' : 'Copy Configuration'}
                </button>
              </div>
            </>
          )}
        </section>

        {/* Proxy Credentials Form */}
        <section className="rounded-lg border border-slate-800/80 bg-[#0D1526] p-6">
          <h3 className="text-sm font-semibold text-white">Proxy Authentication</h3>
          <p className="mt-1 text-xs text-slate-400 leading-relaxed">
            Open proxy access is always blocked. Set the username and password required by HTTP/CONNECT, SOCKS4 User ID, and SOCKS5 clients.
          </p>

          <form onSubmit={handleSaveCreds} className="mt-5 space-y-4">
            <div>
              <label htmlFor="proxy-user" className="block text-xs font-medium text-slate-300 mb-1.5">
                Proxy Username
              </label>
              <input
                id="proxy-user"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#080E1A] px-3 py-2 text-sm font-numeric text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="proxy-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                New Proxy Password
              </label>
              <input
                id="proxy-pass"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 6 characters"
                className="w-full rounded-md border border-slate-700 bg-[#080E1A] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {credStatus && (
              <p className={`text-xs ${credStatus.kind === 'ok' ? 'text-cyan-300' : 'text-rose-300'}`}>
                {credStatus.text}
              </p>
            )}

            {generatedHash && (
              <div className="space-y-2 rounded-md border border-slate-700 bg-[#080E1A] p-3">
                <p className="text-xs text-slate-400">PROXY_PASSWORD_HASH for the password you just entered:</p>
                <code className="block break-all font-mono text-[11px] text-slate-200">{generatedHash}</code>
                <button
                  type="button"
                  onClick={() => copyText('generated-hash', generatedHash)}
                  className="rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                >
                  {copiedKey === 'generated-hash' ? 'Copied' : 'Copy hash'}
                </button>
              </div>
            )}

            <button
              type="submit"
              disabled={savingCreds}
              className="w-full rounded-md bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60 transition-colors"
            >
              {savingCreds ? 'Hashing & saving...' : 'Save Proxy Credentials'}
            </button>
          </form>
        </section>
      </div>

      {/* OS Setup Guides */}
      <section className="rounded-lg border border-slate-800/80 bg-[#0D1526] p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Client Setup Guides</h3>
            <p className="text-xs text-slate-400">
              Important: Android Wi-Fi HTTP proxy settings do not route all app traffic over SOCKS5 automatically.
            </p>
          </div>
          <div className="inline-flex rounded-md bg-[#080E1A] p-1 border border-slate-800">
            {([
              { id: 'android', label: 'Android' },
              { id: 'windows', label: 'Windows' },
              { id: 'linux', label: 'Linux' },
            ] as Array<{ id: GuideOs; label: string }>).map((osItem) => (
              <button
                key={osItem.id}
                type="button"
                onClick={() => setGuideOs(osItem.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  guideOs === osItem.id ? 'bg-[#162744] text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                {osItem.label}
              </button>
            ))}
          </div>
        </div>

        {guideOs === 'android' && (
          <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
            <p className="text-white font-medium">Android (System Wi-Fi vs. Full-Device SOCKS5)</p>
            <ol className="list-decimal list-inside space-y-1.5 text-slate-400">
              <li>For browser-only HTTP proxy: open Wi-Fi Settings → Network → Edit → Advanced → Proxy: Manual, enter <span className="font-numeric text-slate-200">{status.publicHost}</span> and HTTP port <span className="font-numeric text-cyan-300">{status.protocols.find((p) => p.id === 'http')?.port}</span>.</li>
              <li>Built-in Android Wi-Fi proxy only handles HTTP/HTTPS browsers that respect system proxy settings and lacks reliable SOCKS5 or global app routing.</li>
              <li>For SOCKS5 across all apps, install a compatible Android VpnService client (such as Tun2Socks, Postern, or SagerNet/NekoBox), choose SOCKS5, enter host <span className="font-numeric text-slate-200">{status.publicHost}</span>, port <span className="font-numeric text-cyan-300">{status.protocols.find((p) => p.id === 'socks5')?.port}</span>, and your proxy username/password.</li>
            </ol>
          </div>
        )}

        {guideOs === 'windows' && (
          <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
            <p className="text-white font-medium">Windows 10 / 11</p>
            <ol className="list-decimal list-inside space-y-1.5 text-slate-400">
              <li>HTTP/HTTPS CONNECT: Settings → Network & Internet → Proxy → Manual proxy setup → Use a proxy server → Address <span className="font-numeric text-slate-200">{status.publicHost}</span>, Port <span className="font-numeric text-cyan-300">{status.protocols.find((p) => p.id === 'http')?.port}</span>.</li>
              <li>For SOCKS5 with authentication, configure Firefox directly (Settings → Network Settings → SOCKS Host v5 + Proxy DNS when using SOCKS v5) or use a system SOCKS client (e.g. Proxifier, Clash, or sing-box).</li>
              <li>CLI verification: <code className="font-numeric text-cyan-200 bg-[#080E1A] px-2 py-0.5 rounded">curl -x socks5h://{status.proxyUsername}:YOUR_PASS@{status.publicHost}:{status.protocols.find((p) => p.id === 'socks5')?.port} https://example.com</code></li>
            </ol>
          </div>
        )}

        {guideOs === 'linux' && (
          <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
            <p className="text-white font-medium">Linux (Shell, curl, Environment)</p>
            <pre className="rounded-md border border-slate-800 bg-[#080E1A] p-4 font-numeric text-[11px] text-cyan-200 overflow-x-auto">{`# Test HTTP / HTTPS CONNECT proxy
curl -x http://${status.proxyUsername}:YOUR_PASS@${status.publicHost}:${status.protocols.find((p) => p.id === 'http')?.port} https://example.com

# Test SOCKS4a (remote DNS resolution)
curl --socks4a ${status.proxyUsername}@${status.publicHost}:${status.protocols.find((p) => p.id === 'socks4')?.port} https://example.com

# Test SOCKS5 (remote DNS + auth)
curl --socks5-hostname ${status.proxyUsername}:YOUR_PASS@${status.publicHost}:${status.protocols.find((p) => p.id === 'socks5')?.port} https://example.com`}</pre>
          </div>
        )}
      </section>
    </div>
  );
}
