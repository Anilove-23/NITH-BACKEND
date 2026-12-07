/**
 * hostel-backend/utils/redisClient.js
 *
 * High-performance Redis caching client with resilient fallback.
 * If Redis is available, enables sub-millisecond caching for:
 *   - User sessions (middleware/middleware.js)
 *   - Guard terminal device tokens (middleware/guardDeviceAuth.js)
 * If Redis is offline or unavailable, automatically falls back to database
 * without throwing errors or interrupting service.
 */

const Redis = require("ioredis");
const logger = require("./logger");

let redisClient = null;
let isConnected = false;

const REDIS_URL = process.env.REDIS_URL || process.env.REDIS_TLS_URL || null;

if (REDIS_URL) {
    try {
        redisClient = new Redis(REDIS_URL, {
            maxRetriesPerRequest: 1,
            enableReadyCheck: true,
            connectTimeout: 5000,
            retryStrategy(times) {
                if (times > 3) {
                    // Stop aggressive retries to prevent log spam if Redis is down
                    return 10000;
                }
                return Math.min(times * 500, 3000);
            }
        });

        redisClient.on("connect", () => {
            isConnected = true;
            logger.info("⚡ Redis client connected successfully");
        });

        redisClient.on("ready", () => {
            isConnected = true;
        });

        redisClient.on("error", (err) => {
            isConnected = false;
            // Log as warning rather than crashing process
            console.warn("[Redis Cache Warning] Redis offline or unreachable:", err.message);
        });

        redisClient.on("close", () => {
            isConnected = false;
        });
    } catch (err) {
        console.warn("[Redis Cache] Failed to initialize Redis client:", err.message);
        redisClient = null;
        isConnected = false;
    }
} else {
    logger.info("ℹ️ REDIS_URL not configured. Operating in direct database mode with in-memory caching.");
}

// Wrapper for safe key-value operations
const cache = {
    isAvailable() {
        return Boolean(redisClient && isConnected);
    },

    getRawClient() {
        return redisClient;
    },

    async get(key) {
        if (!this.isAvailable()) return null;
        try {
            const data = await redisClient.get(key);
            if (!data) return null;
            return JSON.parse(data);
        } catch (_) {
            return null;
        }
    },

    async set(key, value, ttlSeconds = 300) {
        if (!this.isAvailable()) return false;
        try {
            const payload = JSON.stringify(value);
            if (ttlSeconds && ttlSeconds > 0) {
                await redisClient.set(key, payload, "EX", ttlSeconds);
            } else {
                await redisClient.set(key, payload);
            }
            return true;
        } catch (_) {
            return false;
        }
    },

    async del(key) {
        if (!this.isAvailable()) return false;
        try {
            await redisClient.del(key);
            return true;
        } catch (_) {
            return false;
        }
    }
};

module.exports = cache;
