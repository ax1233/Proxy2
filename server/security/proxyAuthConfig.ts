/**
 * Single source of truth for proxy credential resolution and validation.
 * Nothing here ever returns or logs a password or hash outside `passwordHash`,
 * which is consumed only by the verifier.
 */
import { isValidScryptHash } from './auth.ts';

export type ProxyAuthState = 'configured' | 'missing' | 'partial' | 'invalid_hash';
export type ProxyAuthSource = 'env' | 'dashboard' | 'none';

export interface ProxyAuthStatus {
  state: ProxyAuthState;
  source: ProxyAuthSource;
  username: string;
  passwordHash: string | null;
}

export interface CredentialPair {
  username: string;
  passwordHash: string | null;
}

/** Explains why a hash was rejected without echoing any part of the value. */
export function describeHashProblem(value: string): string {
  if (!value) return 'the value is empty';
  if (/^["'`]|["'`]$/.test(value)) return 'the value is wrapped in quotes; remove them';
  if (/^PROXY_PASSWORD_HASH\s*=/i.test(value)) return 'the value includes "PROXY_PASSWORD_HASH="; keep only the part after it';
  if (/^\$2[abxy]\$/.test(value)) return 'this is a bcrypt hash; only scrypt is supported';
  if (/^\$argon2/.test(value)) return 'this is an argon2 hash; only scrypt is supported';
  if (!value.startsWith('scrypt:')) return 'the value does not start with "scrypt:" (a plain password does not work here)';
  const parts = value.split(':');
  if (parts.length !== 3) return 'expected exactly three parts separated by ":"';
  if (parts[1].length < 8 || /\s/.test(parts[1])) return 'the salt is shorter than 8 characters or contains spaces';
  if (parts[2].length !== 128) return `the key has ${parts[2].length} characters instead of 128 (truncated or padded)`;
  return 'the key contains non-hexadecimal characters';
}

/**
 * Environment variables win as soon as either one is set; a partial or invalid
 * pair fails closed and never falls back to stored dashboard credentials.
 */
export function resolveProxyAuth(env: CredentialPair, stored: CredentialPair): ProxyAuthStatus {
  const fromEnv = Boolean(env.username || env.passwordHash);
  const source: ProxyAuthSource = fromEnv ? 'env' : 'dashboard';
  const { username, passwordHash } = fromEnv ? env : stored;
  const name = username.trim();
  const closed = (state: ProxyAuthState, from: ProxyAuthSource = source): ProxyAuthStatus => ({
    state,
    source: from,
    username: '',
    passwordHash: null,
  });

  if (!name && !passwordHash) return closed('missing', 'none');
  if (!name || !passwordHash) return closed('partial');
  if (!isValidScryptHash(passwordHash)) return closed('invalid_hash');
  return { state: 'configured', source, username: name, passwordHash };
}

/** Actionable reason for a non-ready state; empty when authentication is ready. */
export function proxyAuthReason(status: ProxyAuthStatus, env: CredentialPair): string {
  if (status.state === 'configured') return '';
  if (status.state === 'invalid_hash') {
    return status.source === 'env'
      ? `PROXY_PASSWORD_HASH is set but invalid: ${describeHashProblem(env.passwordHash || '')}.`
      : 'The stored dashboard password hash is invalid. Save the credentials again.';
  }
  if (status.state === 'partial') {
    if (status.source === 'env') {
      return `${env.username ? 'PROXY_PASSWORD_HASH' : 'PROXY_USERNAME'} is not set.`;
    }
    return 'Stored dashboard credentials are incomplete. Save them again.';
  }
  return 'PROXY_USERNAME and PROXY_PASSWORD_HASH are not set.';
}

/** Boot diagnostics: presence flags and state only, never values. */
export function proxyAuthDiagnostics(status: ProxyAuthStatus, env: CredentialPair): string[] {
  const ready = status.state === 'configured';
  return [
    `PROXY_USERNAME_PRESENT=${Boolean(env.username)}`,
    `PROXY_PASSWORD_HASH_PRESENT=${Boolean(env.passwordHash)}`,
    `PROXY_AUTH_INITIALIZED=${ready}`,
    `PROXY_AUTH_SOURCE=${status.source}`,
    'PROXY_AUTH_ALGORITHM=scrypt',
    `PROXY_AUTH_STATUS=${ready ? 'ready' : status.state}`,
  ];
}
