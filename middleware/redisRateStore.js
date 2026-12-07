const cache = require('../utils/redisClient');

class RedisRateStore {
    constructor(prefix) {
        this.prefix = prefix;
        this.localKeys = false;
    }

    init(options) {
        this.windowMs = options.windowMs;
    }

    async increment(key) {
        if (!cache.isAvailable()) throw new Error('Shared rate limiter unavailable');
        const redis = cache.getRawClient();
        const fullKey = `rate:${this.prefix}:${key}`;
        const result = await redis.eval(
            `local n = redis.call('INCR', KEYS[1])
             if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
             return {n, redis.call('PTTL', KEYS[1])}`,
            1, fullKey, this.windowMs
        );
        return { totalHits: Number(result[0]), resetTime: new Date(Date.now() + Number(result[1])) };
    }
}

module.exports = RedisRateStore;
