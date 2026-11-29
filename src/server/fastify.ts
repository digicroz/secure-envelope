/* oxlint-disable typescript/consistent-return -- async Fastify hooks return the reply only when they answer the request */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import {
  DEFAULT_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_AGE_SECONDS,
  HEADER_REQUEST,
  HEADER_RESPONSE,
  HEADER_SERVER_TIME,
  compilePathRules,
  deriveClientSecret,
  getUnsupportedReason,
  openRequest,
  parseRequestEnvelope,
  sealResponse,
} from '../core/index.js';
import type { EnvelopeMode, OpenFailure, PathRule } from '../core/index.js';
import { createMemoryReplayStore } from './replay-store.js';
import type { ReplayStore } from './replay-store.js';

export interface SecureEnvelopeEvent {
  readonly type: 'rejected' | 'plaintext';
  readonly reason: OpenFailure | 'plaintext';
  readonly method: string;
  readonly path: string;
  readonly clientId?: string;
}

export interface SecureEnvelopeFastifyOptions {
  /** Server master key. Never ship it to clients. */
  readonly masterKey: string;
  /** Current mode. Called per request, so cache it yourself. */
  readonly getMode: () => EnvelopeMode | Promise<EnvelopeMode>;
  /** Defaults to an in-memory store. */
  readonly replayStore?: ReplayStore;
  /** Only these pathnames are protected. Default: all. */
  readonly include?: readonly PathRule[];
  /** These pathnames are never required to be sealed (sealed requests are still opened). */
  readonly ignore?: readonly PathRule[];
  /**
   * Project-specific escape hatch: return true to never require sealing for a request.
   * Requests the envelope cannot carry (streaming, SSE, multipart, ...) are exempt automatically.
   */
  readonly exempt?: (request: FastifyRequest) => boolean;
  /** Return null to disable a client id. Default: derive from the master key. */
  readonly resolveClientSecret?: (clientId: string) => string | null | Promise<string | null>;
  readonly maxAgeSeconds?: number;
  readonly clockSkewSeconds?: number;
  /** Called on rejected requests and, in monitor mode, on plaintext requests. */
  readonly onEvent?: (event: SecureEnvelopeEvent) => void;
}

interface Session {
  readonly secret: string;
  readonly nonce: string;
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
 * Adds envelope hooks to a Fastify instance (and its child plugins registered afterwards).
 * Request pathname and method are verified against the sealed copy, then the sealed
 * method/url/body replace the transport ones so downstream handlers (e.g. tRPC) see the original.
 */
export function registerSecureEnvelope(
  app: FastifyInstance,
  options: SecureEnvelopeFastifyOptions,
): void {
  const store = options.replayStore ?? createMemoryReplayStore();
  const isIncluded = options.include ? compilePathRules(options.include) : () => true;
  const isIgnored = options.ignore ? compilePathRules(options.ignore) : () => false;
  const maxAge = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  const ttlSeconds = maxAge + skew + 5;
  const sessions = new WeakMap<FastifyRequest, Session>();

  const reject = (
    request: FastifyRequest,
    reply: FastifyReply,
    pathname: string,
    reason: OpenFailure | 'plaintext',
    clientId?: string,
  ): FastifyReply => {
    options.onEvent?.({
      type: 'rejected',
      reason,
      method: request.method,
      path: pathname,
      ...(clientId === undefined ? {} : { clientId }),
    });
    // Same generic answer for every failure; server time lets clients fix clock skew.
    return reply
      .header(HEADER_SERVER_TIME, String(Date.now()))
      .code(400)
      .send({ status: 'error', message: 'bad_request' });
  };

  app.addHook('preHandler', async (request, reply) => {
    const pathname = request.url.split('?')[0] ?? '';
    if (!isIncluded(pathname)) {
      return;
    }

    if (request.headers[HEADER_REQUEST] === undefined) {
      const exempt =
        getUnsupportedReason({
          method: request.method,
          header: (name) => {
            const value = request.headers[name];
            return Array.isArray(value) ? value.join(',') : value;
          },
        }) !== null ||
        isIgnored(pathname) ||
        options.exempt?.(request) === true;
      if (exempt) {
        return;
      }
      const mode = await options.getMode();
      if (mode === 'enforce') {
        return reject(request, reply, pathname, 'plaintext');
      }
      if (mode === 'monitor') {
        options.onEvent?.({
          type: 'plaintext',
          reason: 'plaintext',
          method: request.method,
          path: pathname,
        });
      }
      return;
    }

    // Sealed requests are always opened, whatever the mode, so debugging with `off` never breaks clients.
    const envelope = parseRequestEnvelope(request.body);
    if (envelope === null) {
      return reject(request, reply, pathname, 'malformed');
    }
    const secret =
      (await options.resolveClientSecret?.(envelope.c)) ??
      (options.resolveClientSecret ? null : deriveClientSecret(options.masterKey, envelope.c));
    if (secret === null) {
      return reject(request, reply, pathname, 'client', envelope.c);
    }
    const opened = openRequest({
      envelope,
      secret,
      now: Date.now(),
      maxAgeSeconds: maxAge,
      clockSkewSeconds: skew,
    });
    if (!opened.ok) {
      return reject(request, reply, pathname, opened.reason, envelope.c);
    }
    const { value } = opened;
    if ((value.url.split('?')[0] ?? '') !== pathname) {
      return reject(request, reply, pathname, 'mismatch', envelope.c);
    }
    if (!(await store.claim(`${value.clientId}:${value.nonce}`, ttlSeconds))) {
      return reject(request, reply, pathname, 'replay', envelope.c);
    }

    sessions.set(request, { secret, nonce: value.nonce });
    request.raw.method = value.method;
    request.raw.url = value.url;
    request.body = value.body;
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
    return JSON.stringify(
      sealResponse({ secret: session.secret, requestNonce: session.nonce, contentType, body }),
    );
  });
}
