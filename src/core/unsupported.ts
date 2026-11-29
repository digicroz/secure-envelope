/**
 * Standard list of requests the envelope cannot carry. Client and server both use it, so such
 * requests are sent and accepted in plaintext without any per-project configuration.
 *
 * To add a rule, extend `getUnsupportedReason` here (applies everywhere), or pass a custom
 * `skip` (client) / `exempt` (server) function for project-specific cases.
 */
export type UnsupportedReason =
  | 'method'
  | 'event-stream'
  | 'streaming-response'
  | 'upgrade'
  | 'binary-body'
  | 'range';

export interface RequestTraits {
  readonly method: string;
  /** Case-insensitive header lookup. */
  readonly header: (name: string) => string | undefined;
  /** True when the body is FormData, Blob, ArrayBuffer, a stream, etc. */
  readonly hasNonTextBody?: boolean;
}

export function getUnsupportedReason(request: RequestTraits): UnsupportedReason | null {
  const method = request.method.toUpperCase();
  if (method === 'HEAD' || method === 'OPTIONS') {
    return 'method';
  }
  if ((request.header('accept') ?? '').includes('text/event-stream')) {
    return 'event-stream';
  }
  // tRPC httpBatchStreamLink: needs an incrementally streamed (jsonl) response.
  if ((request.header('trpc-accept') ?? '').includes('jsonl')) {
    return 'streaming-response';
  }
  if (request.header('upgrade') !== undefined) {
    return 'upgrade';
  }
  const contentType = request.header('content-type') ?? '';
  if (
    request.hasNonTextBody === true ||
    contentType.includes('multipart/form-data') ||
    contentType.includes('application/octet-stream')
  ) {
    return 'binary-body';
  }
  if (request.header('range') !== undefined) {
    return 'range';
  }
  return null;
}
