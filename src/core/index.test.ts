import { describe, expect, it } from 'vitest';

import {
  compilePathRules,
  deriveClientSecret,
  getUnsupportedReason,
  openRequest,
  openResponse,
  parseRequestEnvelope,
  sealRequest,
  sealResponse,
} from './index.js';

const secret = deriveClientSecret('master-key', 'web');
const base = { clientId: 'web', secret, method: 'get', url: '/trpc/a?x=1', now: 1_000_000 };

describe('request envelope', () => {
  it('round-trips method, url and body', () => {
    const { envelope } = sealRequest({ ...base, body: '{"a":1}' });
    const opened = openRequest({ envelope, secret, now: base.now + 1000 });
    expect(opened).toMatchObject({
      ok: true,
      value: { method: 'GET', url: '/trpc/a?x=1', body: '{"a":1}', clientId: 'web' },
    });
  });

  it('rejects expired, future, wrong-secret and tampered envelopes', () => {
    const { envelope } = sealRequest(base);
    expect(openRequest({ envelope, secret, now: base.now + 61_000 })).toEqual({
      ok: false,
      reason: 'expired',
    });
    expect(openRequest({ envelope, secret, now: base.now - 10_000 })).toEqual({
      ok: false,
      reason: 'future',
    });
    const other = deriveClientSecret('master-key', 'other');
    expect(openRequest({ envelope, secret: other, now: base.now })).toEqual({
      ok: false,
      reason: 'decrypt',
    });
    const tampered = { ...envelope, t: envelope.t + 1 };
    expect(openRequest({ envelope: tampered, secret, now: base.now })).toEqual({
      ok: false,
      reason: 'decrypt',
    });
  });

  it('parses only valid envelopes', () => {
    expect(parseRequestEnvelope('nope')).toBeNull();
    expect(parseRequestEnvelope({ v: 1, c: 'bad id', t: 1, e: 'x' })).toBeNull();
    expect(parseRequestEnvelope(JSON.stringify(sealRequest(base).envelope))).not.toBeNull();
  });
});

describe('response envelope', () => {
  it('opens only with the matching request nonce', () => {
    const { nonce } = sealRequest(base);
    const raw = JSON.stringify(
      sealResponse({
        secret,
        requestNonce: nonce,
        contentType: 'application/json',
        body: '{"ok":1}',
      }),
    );
    expect(openResponse({ secret, requestNonce: nonce, raw })).toEqual({
      contentType: 'application/json',
      body: '{"ok":1}',
    });
    expect(openResponse({ secret, requestNonce: 'other', raw })).toBeNull();
  });
});

describe('path rules', () => {
  it('matches exact, glob and regexp rules', () => {
    const match = compilePathRules(['/health', '/rest/**', '/a/*/b', /\/export$/]);
    expect(match('/health')).toBe(true);
    expect(match('/rest/x/y')).toBe(true);
    expect(match('/a/z/b')).toBe(true);
    expect(match('/a/z/y/b')).toBe(false);
    expect(match('/trpc/admins/export')).toBe(true);
    expect(match('/trpc/admins')).toBe(false);
  });
});

const traits = (method: string, headers: Record<string, string> = {}) => ({
  method,
  header: (name: string) => headers[name],
});

describe('unsupported requests', () => {
  it('flags requests the envelope cannot carry', () => {
    expect(getUnsupportedReason(traits('GET', { accept: 'text/event-stream' }))).toBe(
      'event-stream',
    );
    expect(getUnsupportedReason(traits('GET', { 'trpc-accept': 'application/jsonl' }))).toBe(
      'streaming-response',
    );
    expect(
      getUnsupportedReason(traits('POST', { 'content-type': 'multipart/form-data; b=1' })),
    ).toBe('binary-body');
    expect(getUnsupportedReason(traits('OPTIONS'))).toBe('method');
    expect(getUnsupportedReason(traits('GET', { range: 'bytes=0-1' }))).toBe('range');
    expect(getUnsupportedReason(traits('POST', { 'content-type': 'application/json' }))).toBeNull();
  });
});
