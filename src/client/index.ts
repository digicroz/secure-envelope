import {
  HEADER_ENVELOPE,
  HEADER_REQUEST,
  HEADER_RESPONSE,
  HEADER_SERVER_TIME,
  MAX_HEADER_ENVELOPE_LENGTH,
  compilePathRules,
  getUnsupportedReason,
  openResponse,
  sealRequest,
  toBase64Url,
} from '../core/index.js';
import type { PathRule } from '../core/index.js';

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface SecureFetchOptions {
  readonly clientId: string;
  /** Client secret: `deriveClientSecret(masterKey, clientId)`. */
  readonly secret: string;
  /** Underlying fetch. Defaults to global fetch. */
  readonly baseFetch?: FetchLike;
  /** Return false to send everything in plaintext (debugging). */
  readonly enabled?: () => boolean;
  /** Only these pathnames are sealed. Default: all. */
  readonly include?: readonly PathRule[];
  /** These pathnames are never sealed. */
  readonly ignore?: readonly PathRule[];
  /**
   * Project-specific escape hatch: return true to send a request in plaintext.
   * Requests the envelope cannot carry (streaming, SSE, FormData, ...) are skipped automatically.
   */
  readonly skip?: (request: {
    readonly url: URL;
    readonly method: string;
    readonly headers: Headers;
  }) => boolean;
  /**
   * Reject (throw on) a successful response to a sealed request that is not sealed, which stops
   * a network attacker from feeding the client fake data. Default true.
   */
  readonly requireSealedResponse?: boolean;
  /** Clock override for tests. */
  readonly now?: () => number;
}

const MAX_SKEW_RETRY_MS = 2000;
const textEncoder = new TextEncoder();

function headersToRecord(headers: HeadersInit | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  new Headers(headers).forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

function resolveUrl(input: RequestInfo | URL): URL | null {
  if (typeof input === 'string' || input instanceof URL) {
    try {
      return new URL(input, globalThis.location?.href);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Wraps fetch so JSON requests travel as sealed envelopes and sealed responses are opened.
 * Requests that cannot be sealed (FormData, streams, SSE, ignored paths, Request objects)
 * pass through untouched, as do responses without the envelope marker.
 */
export function createSecureFetch(options: SecureFetchOptions): FetchLike {
  const baseFetch: FetchLike =
    options.baseFetch ?? ((input, init) => globalThis.fetch(input, init));
  const now = options.now ?? Date.now;
  const isIncluded = options.include ? compilePathRules(options.include) : () => true;
  const isIgnored = options.ignore ? compilePathRules(options.ignore) : () => false;
  const requireSealedResponse = options.requireSealedResponse ?? true;
  let clockOffsetMs = 0;

  const send = async (url: URL, init: RequestInit, method: string): Promise<Response> => {
    const body = typeof init.body === 'string' ? init.body : undefined;
    const { envelope, nonce } = sealRequest({
      clientId: options.clientId,
      secret: options.secret,
      method,
      url: url.pathname + url.search,
      body,
      now: now() + clockOffsetMs,
    });
    // The transport keeps the original method so ordinary REST routes still match.
    // GET has no body, so its envelope goes in a header (POST fallback if it would be too long).
    const envelopeJson = JSON.stringify(envelope);
    const headerValue = method === 'GET' ? toBase64Url(textEncoder.encode(envelopeJson)) : null;
    const viaHeader = headerValue !== null && headerValue.length <= MAX_HEADER_ENVELOPE_LENGTH;
    const baseHeaders = { ...headersToRecord(init.headers), [HEADER_REQUEST]: '1' };
    const response = await baseFetch(`${url.origin}${url.pathname}`, {
      ...init,
      method: viaHeader ? 'GET' : method === 'GET' ? 'POST' : method,
      ...(viaHeader
        ? { body: null, headers: { ...baseHeaders, [HEADER_ENVELOPE]: headerValue } }
        : {
            body: envelopeJson,
            headers: { ...baseHeaders, 'content-type': 'application/json' },
          }),
    });

    const isSealed = response.headers.get(HEADER_RESPONSE) !== null;
    // Server time is trusted only from sealed responses and from the server's 400 rejection,
    // so an arbitrary spoofed response cannot move the clock.
    const serverTime = Number(response.headers.get(HEADER_SERVER_TIME));
    if (Number.isFinite(serverTime) && serverTime > 0 && (isSealed || response.status === 400)) {
      clockOffsetMs = serverTime - now();
    }
    if (!isSealed) {
      // Errors (rejections, gateway failures) are never sealed and carry no data. A successful
      // answer to a sealed request that is not sealed was not produced by our server.
      if (requireSealedResponse && response.status < 400) {
        throw new Error('secure-envelope: expected a sealed response');
      }
      return response;
    }
    const opened = openResponse({
      secret: options.secret,
      requestNonce: nonce,
      raw: await response.text(),
    });
    if (opened === null) {
      throw new Error('secure-envelope: invalid response');
    }
    const headers = new Headers(response.headers);
    headers.delete('content-length');
    headers.set('content-type', opened.contentType);
    return new Response(opened.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  };

  return async (input, init) => {
    const url = resolveUrl(input);
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers);
    const hasNonTextBody = !(
      init?.body === undefined ||
      init.body === null ||
      typeof init.body === 'string'
    );
    if (
      url === null ||
      options.enabled?.() === false ||
      getUnsupportedReason({
        method,
        header: (name) => headers.get(name) ?? undefined,
        hasNonTextBody,
      }) !== null ||
      !isIncluded(url.pathname) ||
      isIgnored(url.pathname) ||
      options.skip?.({ url, method, headers }) === true
    ) {
      return baseFetch(input, init);
    }

    const requestInit = init ?? {};
    const offsetBefore = clockOffsetMs;
    const first = await send(url, requestInit, method);
    // A badly skewed clock is corrected from the server time header; retry once.
    if (first.status === 400 && Math.abs(clockOffsetMs - offsetBefore) > MAX_SKEW_RETRY_MS) {
      return send(url, requestInit, method);
    }
    return first;
  };
}
