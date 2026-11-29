import { describe, expect, it } from 'vitest';

import { HEADER_REQUEST, deriveClientSecret, sealRequest } from '../core/index.js';
import { createEnvelopeGuard, normalizePath } from './index.js';

const MASTER = 'guard-master';

function makeGuard(extra: { limit?: number } = {}) {
  return createEnvelopeGuard({
    masterKey: MASTER,
    getMode: () => 'enforce',
    include: ['/api/**'],
    ignore: ['/api/open'],
    resolveClientSecret: (id) => (id === 'blocked' ? null : deriveClientSecret(MASTER, id)),
    ...(extra.limit === undefined ? {} : { rateLimit: { limit: extra.limit } }),
  });
}

const plain = (
  guard: ReturnType<typeof makeGuard>,
  method: string,
  path: string,
  headers: Record<string, string> = {},
) => guard.inspect({ method, path, header: (name) => headers[name], body: undefined });

function sealed(guard: ReturnType<typeof makeGuard>, clientId: string, path: string) {
  const { envelope } = sealRequest({
    clientId,
    secret: deriveClientSecret(MASTER, clientId),
    method: 'GET',
    url: path,
    now: Date.now(),
  });
  return guard.inspect({
    method: 'POST',
    path,
    header: (name) => (name === HEADER_REQUEST ? '1' : undefined),
    body: JSON.stringify(envelope),
  });
}

describe('enforce cannot be bypassed by the client', () => {
  it.each([
    ['trpc-accept', 'application/jsonl'],
    ['accept', 'text/event-stream'],
    ['upgrade', 'websocket'],
    ['range', 'bytes=0-'],
    ['content-type', 'multipart/form-data; boundary=x'],
    ['content-type', 'application/octet-stream'],
  ])('rejects plaintext with %s: %s', async (name, value) => {
    const result = await plain(makeGuard(), 'GET', '/api/users', { [name]: value });
    expect(result).toMatchObject({ action: 'reject', reason: 'plaintext', status: 400 });
  });

  it('rejects plaintext HEAD, accepts CORS preflight', async () => {
    expect(await plain(makeGuard(), 'HEAD', '/api/users')).toMatchObject({ action: 'reject' });
    expect(await plain(makeGuard(), 'OPTIONS', '/api/users')).toEqual({ action: 'pass' });
  });

  it('exempts only the explicitly ignored path', async () => {
    const guard = makeGuard();
    expect(await plain(guard, 'GET', '/api/open')).toEqual({ action: 'pass' });
    expect(await plain(guard, 'GET', '/api/open2')).toMatchObject({ action: 'reject' });
  });
});

describe('path tricks only make matching stricter', () => {
  it.each([
    '//api/users',
    '/api//users',
    '/other/../api/users',
    '/%61pi/users',
    '/api/users/',
    '/api/./users',
  ])('still protects %s', async (path) => {
    expect(await plain(makeGuard(), 'GET', path)).toMatchObject({ action: 'reject' });
  });

  it.each(['/api//open', '/api/open/', '/api/./open', '/api/%6Fpen'])(
    'does not treat %s as the ignored path',
    async (path) => {
      expect(await plain(makeGuard(), 'GET', path)).toMatchObject({ action: 'reject' });
    },
  );

  it('normalizes consistently', () => {
    expect(normalizePath('//a/./b/../c/')).toBe('/a/c');
    expect(normalizePath('/%61/b')).toBe('/a/b');
    expect(normalizePath('/')).toBe('/');
  });

  it('leaves unprotected paths alone', async () => {
    expect(await plain(makeGuard(), 'GET', '/health')).toEqual({ action: 'pass' });
  });
});

describe('sealed requests', () => {
  it('are opened even on paths outside include', async () => {
    expect(await sealed(makeGuard(), 'web', '/health')).toMatchObject({ action: 'open' });
  });

  it('are rejected for a blocked client', async () => {
    expect(await sealed(makeGuard(), 'blocked', '/api/users')).toMatchObject({
      action: 'reject',
      reason: 'client',
    });
  });

  it('are rate limited per client id with a 429', async () => {
    const guard = makeGuard({ limit: 2 });
    expect(await sealed(guard, 'web', '/api/a')).toMatchObject({ action: 'open' });
    expect(await sealed(guard, 'web', '/api/b')).toMatchObject({ action: 'open' });
    expect(await sealed(guard, 'web', '/api/c')).toMatchObject({
      action: 'reject',
      reason: 'rate',
      status: 429,
    });
    expect(await sealed(guard, 'other', '/api/a')).toMatchObject({ action: 'open' });
  });
});
