import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPasswordHash } from '../security/auth.ts';
import {
  describeHashProblem,
  proxyAuthDiagnostics,
  proxyAuthReason,
  resolveProxyAuth,
} from '../security/proxyAuthConfig.ts';

const none = { username: '', passwordHash: null };

test('resolveProxyAuth accepts a valid env pair and verifies the password', () => {
  const env = { username: 'u1', passwordHash: hashPassword('right-pass') };
  const status = resolveProxyAuth(env, none);
  assert.equal(status.state, 'configured');
  assert.equal(proxyAuthReason(status, env), '');
  assert.equal(verifyPasswordHash('right-pass', status.passwordHash!), true);
  assert.equal(verifyPasswordHash('wrong-pass', status.passwordHash!), false);
});

test('missing, partial and invalid env values fail closed with a specific reason', () => {
  const stored = { username: 'old', passwordHash: hashPassword('old-pass') };
  assert.equal(resolveProxyAuth(none, none).state, 'missing');
  for (const env of [
    { username: 'u1', passwordHash: null },
    { username: 'u1', passwordHash: 'plain-password' },
  ]) {
    const status = resolveProxyAuth(env, stored);
    assert.notEqual(status.state, 'configured');
    assert.equal(status.passwordHash, null);
    assert.ok(proxyAuthReason(status, env).includes('PROXY_PASSWORD_HASH'));
  }
});

test('hash problems are identified and never echo the value', () => {
  const good = hashPassword('x-password');
  const cases: Array<[string, RegExp]> = [
    [`"${good}"`, /quotes/],
    [`PROXY_PASSWORD_HASH=${good}`, /keep only/],
    ['$2b$10$abcdefghijklmnopqrstuv', /bcrypt/],
    ['hunter2-secret', /plain password/],
    [good.slice(0, -10), /118 characters/],
  ];
  for (const [value, expected] of cases) {
    const reason = describeHashProblem(value);
    assert.match(reason, expected);
    assert.ok(!reason.includes(value));
  }
});

test('diagnostics report real state without values', () => {
  const env = { username: 'secretuser', passwordHash: 'secretvalue' };
  const lines = proxyAuthDiagnostics(resolveProxyAuth(env, none), env).join('\n');
  assert.match(lines, /PROXY_PASSWORD_HASH_PRESENT=true/);
  assert.match(lines, /PROXY_AUTH_INITIALIZED=false/);
  assert.doesNotMatch(lines, /secretuser|secretvalue/);
});
