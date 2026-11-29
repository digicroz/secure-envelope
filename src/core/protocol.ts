export const PROTOCOL_VERSION = 1 as const;

/** Request header that marks a request as sealed. */
export const HEADER_REQUEST = 'x-se-v';
/**
 * GET requests cannot carry a body, so their envelope travels in this header
 * (base64url of the envelope JSON). All other methods carry it in the body.
 */
export const HEADER_ENVELOPE = 'x-se-e';
/** Largest header value the client sends; bigger GETs fall back to a POST transport. */
export const MAX_HEADER_ENVELOPE_LENGTH = 6000;
/** Response header that marks a response body as an envelope. */
export const HEADER_RESPONSE = 'x-se-r';
/** Response header carrying server time (ms) so clients can correct clock skew. */
export const HEADER_SERVER_TIME = 'x-se-t';

export const DEFAULT_MAX_AGE_SECONDS = 60;
export const DEFAULT_CLOCK_SKEW_SECONDS = 5;

export type EnvelopeMode = 'off' | 'monitor' | 'enforce';

export interface RequestEnvelope {
  readonly v: typeof PROTOCOL_VERSION;
  /** Client id. */
  readonly c: string;
  /** Client timestamp (ms since epoch). */
  readonly t: number;
  /** base64url(nonce12 | ciphertext | tag16). */
  readonly e: string;
}

export interface ResponseEnvelope {
  readonly v: typeof PROTOCOL_VERSION;
  readonly e: string;
}

export type OpenFailure =
  | 'malformed'
  | 'version'
  | 'client'
  | 'expired'
  | 'future'
  | 'decrypt'
  | 'mismatch'
  | 'replay'
  | 'rate';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export const ENVELOPE_METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

export const CLIENT_ID_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
