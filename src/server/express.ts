/* oxlint-disable typescript/no-unsafe-type-assertion -- patching res.write/res.end needs loose overload types */
import type { IncomingMessage, ServerResponse } from 'node:http';

import { HEADER_RESPONSE, HEADER_SERVER_TIME } from '../core/index.js';
import { createEnvelopeGuard, restoreBody } from './guard.js';
import type { SecureEnvelopeOptions } from './guard.js';

type ExpressRequest = IncomingMessage & { body?: unknown; originalUrl?: string };
type Next = (error?: unknown) => void;

export interface SecureEnvelopeExpressOptions extends SecureEnvelopeOptions {
  /**
   * Project-specific escape hatch: return true to never require sealing for a request.
   * Requests the envelope cannot carry (streaming, SSE, multipart, ...) are exempt automatically.
   */
  readonly exempt?: (request: IncomingMessage) => boolean;
}

const NO_BODY_STATUS = new Set([101, 204, 205, 304]);

type Chunk = string | Uint8Array;
type WriteLike = (chunk: Chunk, encoding?: unknown, callback?: unknown) => boolean;
type EndLike = (chunk?: unknown, encoding?: unknown, callback?: unknown) => ServerResponse;

function toBuffer(chunk: unknown, encoding: unknown): Buffer {
  return typeof chunk === 'string'
    ? Buffer.from(chunk, typeof encoding === 'string' ? (encoding as BufferEncoding) : 'utf8')
    : Buffer.from(chunk as Uint8Array);
}

/**
 * Express/Connect middleware. Mount it at the app root, AFTER `express.json()` and BEFORE the
 * routes (REST routers and/or `createExpressMiddleware` from tRPC).
 */
export function secureEnvelopeExpress(
  options: SecureEnvelopeExpressOptions,
): (req: ExpressRequest, res: ServerResponse, next: Next) => void {
  const guard = createEnvelopeGuard(options);

  const run = async (req: ExpressRequest, res: ServerResponse, next: Next): Promise<void> => {
    const result = await guard.inspect({
      method: req.method ?? 'GET',
      path: (req.url ?? '/').split('?')[0] ?? '',
      header: (name) => {
        const value = req.headers[name];
        return Array.isArray(value) ? value.join(',') : value;
      },
      body: req.body,
      exempt: options.exempt?.(req) ?? false,
    });

    if (result.action === 'pass') {
      next();
      return;
    }
    if (result.action === 'reject') {
      res.statusCode = result.status;
      res.setHeader(HEADER_SERVER_TIME, String(result.serverTime));
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ status: 'error', message: 'bad_request' }));
      return;
    }

    const { request, session } = result;
    req.method = request.method;
    req.url = request.url;
    req.originalUrl = request.url;
    req.body = restoreBody(req.body, request.body);

    // Buffer the response, then seal it (SSE and bodiless statuses pass through untouched).
    const chunks: Buffer[] = [];
    let passthrough: boolean | undefined;
    const originalWrite = res.write.bind(res) as WriteLike;
    const originalEnd = res.end.bind(res) as EndLike;
    const decide = (): boolean => {
      passthrough ??=
        NO_BODY_STATUS.has(res.statusCode) ||
        String(res.getHeader('content-type') ?? '').includes('text/event-stream');
      return passthrough;
    };

    res.write = ((chunk: Chunk, encoding?: unknown, callback?: unknown) => {
      if (decide()) {
        return originalWrite(chunk, encoding, callback);
      }
      chunks.push(toBuffer(chunk, encoding));
      const done = typeof encoding === 'function' ? encoding : callback;
      if (typeof done === 'function') {
        (done as () => void)();
      }
      return true;
    }) as typeof res.write;

    res.end = ((chunk?: unknown, encoding?: unknown, callback?: unknown) => {
      if (decide()) {
        return originalEnd(chunk, encoding, callback);
      }
      if (typeof chunk === 'string' || chunk instanceof Uint8Array) {
        chunks.push(toBuffer(chunk, encoding));
      }
      const contentType = String(res.getHeader('content-type') ?? 'application/json');
      const sealed = guard.seal(session, contentType, Buffer.concat(chunks).toString('utf8'));
      res.setHeader(HEADER_RESPONSE, '1');
      res.setHeader(HEADER_SERVER_TIME, String(Date.now()));
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.removeHeader('content-length');
      res.removeHeader('etag');
      const done =
        typeof chunk === 'function' ? chunk : typeof encoding === 'function' ? encoding : callback;
      return originalEnd(sealed, 'utf8', done);
    }) as typeof res.end;

    next();
  };

  return (req, res, next) => {
    run(req, res, next).catch(next);
  };
}
