export interface RateLimiter {
  /** Records one hit for `key` in a fixed window and returns the hits so far in that window. */
  hit(key: string, windowSeconds: number): Promise<number>;
}

const SWEEP_INTERVAL_MS = 30_000;

/** Single-process limiter. Use a shared one (e.g. Redis) with several workers or instances. */
export function createMemoryRateLimiter(): RateLimiter {
  const windows = new Map<string, { count: number; resetAt: number }>();
  let lastSweep = Date.now();

  return {
    hit(key, windowSeconds) {
      const now = Date.now();
      if (now - lastSweep > SWEEP_INTERVAL_MS) {
        lastSweep = now;
        for (const [k, w] of windows) {
          if (w.resetAt <= now) {
            windows.delete(k);
          }
        }
      }
      const current = windows.get(key);
      if (current === undefined || current.resetAt <= now) {
        windows.set(key, { count: 1, resetAt: now + windowSeconds * 1000 });
        return Promise.resolve(1);
      }
      current.count += 1;
      return Promise.resolve(current.count);
    },
  };
}

/** The slice of a node-redis (v4+) client the Redis limiter needs. */
export interface RedisCounterLike {
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<unknown>;
}

export function createRedisRateLimiter(redis: RedisCounterLike, prefix = 'se:rl:'): RateLimiter {
  return {
    hit: async (key, windowSeconds) => {
      const redisKey = `${prefix}${key}`;
      const count = await redis.incr(redisKey);
      if (count === 1) {
        await redis.expire(redisKey, windowSeconds);
      }
      return count;
    },
  };
}
