export interface ReplayStore {
  /** Returns true if `key` is new (and records it for `ttlSeconds`), false if already seen. */
  claim(key: string, ttlSeconds: number): Promise<boolean>;
}

const SWEEP_INTERVAL_MS = 30_000;

/** Single-process store. Use a shared store (e.g. Redis SET NX EX) when running several workers. */
export function createMemoryReplayStore(): ReplayStore {
  const seen = new Map<string, number>();
  let lastSweep = Date.now();

  return {
    claim(key, ttlSeconds) {
      const now = Date.now();
      if (now - lastSweep > SWEEP_INTERVAL_MS) {
        lastSweep = now;
        for (const [k, expiresAt] of seen) {
          if (expiresAt <= now) {
            seen.delete(k);
          }
        }
      }
      const existing = seen.get(key);
      if (existing !== undefined && existing > now) {
        return Promise.resolve(false);
      }
      seen.set(key, now + ttlSeconds * 1000);
      return Promise.resolve(true);
    },
  };
}
