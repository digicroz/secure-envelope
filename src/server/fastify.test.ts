import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';

import { createSecureFetch } from '../client/index.js';
import type { FetchLike } from '../client/index.js';
import { deriveClientSecret } from '../core/index.js';
import type { EnvelopeMode } from '../core/index.js';
import { registerSecureEnvelope } from './index.js';

const MASTER = 'test-master';
const clientSecret = deriveClientSecret(MASTER, 'web');

async function setup(initialMode: EnvelopeMode) {
  let mode = initialMode;
  const app = Fastify();
  registerSecureEnvelope(app, {
    masterKey: MASTER,
    getMode: () => mode,
    ignore: ['/open/**'],
  });
  app.all('/api/:name', (req) => ({
    method: req.method,
    url: req.url,
    body: req.body ?? null,
  }));
  app.get('/open/ping', () => ({ pong: true }));
  await app.ready();

  // Bridges the client's fetch to fastify.inject, keeping the sent bytes for replay tests.
  const sent: { url: string; init: RequestInit }[] = [];
  const baseFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    sent.push({ url: String(input), init: init ?? {} });
    const res = await app.inject({
      method: (init?.method ?? 'GET') as 'GET' | 'POST',
      url: url.pathname + url.search,
      headers: init?.headers as Record<string, string>,
      payload: typeof init?.body === 'string' ? init.body : '',
    });
    const headers = new Headers();
    for (const [k, v] of Object.entries(res.headers)) {
      headers.set(k, String(v));
    }
    return new Response(res.body, { status: res.statusCode, headers });
  };
  const secureFetch = createSecureFetch({
    clientId: 'web',
    secret: clientSecret,
    baseFetch,
    ignore: ['/open/**'],
  });
  return { app, sent, baseFetch, secureFetch, setMode: (m: EnvelopeMode) => (mode = m) };
}

describe('fastify + client', () => {
  it('delivers original method, url and body, and opens the response', async () => {
    const { secureFetch, sent } = await setup('enforce');
    const res = await secureFetch('http://x.test/api/foo?a=1', {
      method: 'PUT',
      body: '{"n":1}',
    });
    expect(await res.json()).toEqual({ method: 'PUT', url: '/api/foo?a=1', body: '{"n":1}' });
    expect(sent[0]?.init.method).toBe('POST');
    expect(String(sent[0]?.init.body)).not.toContain('foo');
  });

  it('blocks a replayed envelope', async () => {
    const { baseFetch, sent, secureFetch } = await setup('enforce');
    await secureFetch('http://x.test/api/foo');
    const first = sent[0];
    const replay = await baseFetch(first!.url, first!.init);
    expect(replay.status).toBe(400);
  });

  it('rejects plaintext in enforce, allows in monitor/off, skips ignored paths', async () => {
    const { baseFetch, setMode } = await setup('enforce');
    expect((await baseFetch('http://x.test/api/foo')).status).toBe(400);
    expect((await baseFetch('http://x.test/open/ping')).status).toBe(200);
    setMode('monitor');
    expect((await baseFetch('http://x.test/api/foo')).status).toBe(200);
    setMode('off');
    expect((await baseFetch('http://x.test/api/foo')).status).toBe(200);
  });

  it('still opens sealed requests when mode is off', async () => {
    const { secureFetch } = await setup('off');
    const res = await secureFetch('http://x.test/api/foo');
    expect(res.status).toBe(200);
  });

  it('exempts streaming requests automatically', async () => {
    const { baseFetch } = await setup('enforce');
    const stream = await baseFetch('http://x.test/api/foo', {
      headers: { 'trpc-accept': 'application/jsonl' },
    });
    expect(stream.status).toBe(200);
  });

  it('rejects a sealed request sent to a different path', async () => {
    const { baseFetch, sent, secureFetch } = await setup('enforce');
    await secureFetch('http://x.test/api/foo');
    const first = sent[0];
    const res = await baseFetch('http://x.test/api/other', {
      ...first!.init,
    });
    expect(res.status).toBe(400);
  });
});
