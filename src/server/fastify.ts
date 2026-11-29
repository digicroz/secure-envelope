/* oxlint-disable typescript/consistent-return -- async Fastify hooks return the reply only when they answer the request */
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { HEADER_RESPONSE, HEADER_SERVER_TIME } from '../core/index.js';
import { createEnvelopeGuard, parseQuery, restoreBody } from './guard.js';
import type { EnvelopeSession, SecureEnvelopeOptions } from './guard.js';

export interface SecureEnvelopeFastifyOptions extends SecureEnvelopeOptions {
  /**
   * Project-specific escape hatch: return true to never require sealing for a request.
   * Requests the envelope cannot carry (streaming, SSE, multipart, ...) are exempt automatically.
   */
  readonly exempt?: (request: FastifyRequest) => boolean;
}

const NO_BODY_STATUS = new Set([101, 204, 205, 304]);

function isAsyncIterable(value: unknown): value is AsyncIterable<string | Uint8Array> {
  return typeof value === 'object' && value !== null && Symbol.asyncIterator in value;
}

async function collectPayload(payload: unknown): Promise<string> {
  if (payload === null || payload === undefined) {
    return '';
  }
  if (typeof payload === 'string') {
    return payload;
  }
  if (payload instanceof Uint8Array) {
    return new TextDecoder().decode(payload);
  }
  if (payload instanceof Response) {
    return payload.text();
  }
  if (isAsyncIterable(payload)) {
    const decoder = new TextDecoder();
    let text = '';
    for await (const chunk of payload) {
      text += typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
    }
    return text + decoder.decode();
  }
  return JSON.stringify(payload);
}

/**
 * Adds envelope hooks to a Fastify instance (and child plugins registered afterwards).
 * Works with plain REST routes and with tRPC's Fastify adapter.
 */
export function registerSecureEnvelope(
  app: FastifyInstance,
  options: SecureEnvelopeFastifyOptions,
): void {
  const guard = createEnvelopeGuard(options);
  const sessions = new WeakMap<FastifyRequest, EnvelopeSession>();

  app.addHook('preHandler', async (request, reply) => {
    const result = await guard.inspect({
      method: request.method,
      path: request.url.split('?')[0] ?? '',
      header: (name) => {
        const value = request.headers[name];
        return Array.isArray(value) ? value.join(',') : value;
      },
      body: request.body,
      exempt: options.exempt?.(request) ?? false,
    });

    if (result.action === 'pass') {
      return;
    }
    if (result.action === 'reject') {
      // Same generic answer for every failure; server time lets clients fix clock skew.
      return reply
        .header(HEADER_SERVER_TIME, String(result.serverTime))
        .code(result.status)
        .send({ status: 'error', message: 'bad_request' });
    }

    sessions.set(request, result.session);
    request.raw.method = result.request.method;
    request.raw.url = result.request.url;
    // Fastify parsed the query from the transport URL before this hook ran.
    request.query = parseQuery(result.request.url);
    request.body = restoreBody(request.body, result.request.body);
  });

  app.addHook('onSend', async (request, reply, payload) => {
    const session = sessions.get(request);
    if (session === undefined || NO_BODY_STATUS.has(reply.statusCode)) {
      return payload;
    }
    const contentType = String(reply.getHeader('content-type') ?? 'application/json');
    if (contentType.includes('text/event-stream')) {
      return payload;
    }
    const body = await collectPayload(payload);
    reply
      .header(HEADER_RESPONSE, '1')
      .header(HEADER_SERVER_TIME, String(Date.now()))
      .header('content-type', 'application/json; charset=utf-8')
      .removeHeader('content-length');
    return guard.seal(session, contentType, body);
  });
}
