const rateLimit = require("express-rate-limit");
const { ipKeyGenerator } = require('express-rate-limit');
const RedisRateStore = require('./redisRateStore');
const HAS_REDIS = Boolean(process.env.REDIS_URL || process.env.REDIS_TLS_URL);
const storeFor = name => (process.env.NODE_ENV === 'production' && HAS_REDIS) ? new RedisRateStore(name) : undefined;

// Key generator helper that isolates rate limits by user identifier rather than shared campus NAT IP
function getIdentityKey(req, prefix, fallbackFields = []) {
    for (const field of fallbackFields) {
        const val = req.body?.[field] || req.query?.[field];
        if (val && typeof val === "string" && val.trim()) {
            return `${prefix}:${val.toLowerCase().trim()}`;
        }
    }
    // Fallback to client IP if no user identifier provided
    return `${prefix}:ip:${ipKeyGenerator(req.ip || "unknown")}`;
}

// Limiter for OTP send requests (prevents email spamming per account while not blocking shared Wi-Fi)
const otpLimiter = rateLimit({
    store: storeFor('otp'),
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10, // Max 10 OTP requests per window per account
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => getIdentityKey(req, "otp", ["email"]),
    message: {
        success: false,
        statusCode: 429,
        message: "Too many OTP requests for this account. Please try again after 15 minutes."
    }
});

// Limiter for OTP verification attempts (prevents 6-digit brute force per account)
const otpVerifyLimiter = rateLimit({
    store: storeFor('verify'),
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 15, // Max 15 verification attempts per window per account
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => getIdentityKey(req, "verify", ["email"]),
    message: {
        success: false,
        statusCode: 429,
        message: "Too many OTP verification attempts for this account. Please try again after 15 minutes."
    }
});

// Limiter for Login endpoints (prevents brute force / credential stuffing per account)
const authLimiter = rateLimit({
    store: storeFor('auth'),
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 30, // Max 30 login attempts per window per account
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => {
        if (req.path.includes('activate')) return getIdentityKey(req, 'device-activate', ['phone']);
        if (req.path.includes('verify')) return getIdentityKey(req, 'device-verify', ['device_id']);
        if (req.path.includes('refresh')) {
            const sessionId = req.body?.sessionId || req.headers['x-session-id'];
            return sessionId ? `refresh:${String(sessionId)}` : getIdentityKey(req, 'refresh', []);
        }
        return getIdentityKey(req, 'auth', ['email']);
    },
    message: {
        success: false,
        statusCode: 429,
        message: "Too many login attempts for this account. Please try again after 15 minutes."
    }
});

const authIpLimiter = rateLimit({
    store: storeFor('auth-ip'),
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: req => `ip:${ipKeyGenerator(req.ip || 'unknown')}`,
    message: { success: false, message: 'Too many authentication requests from this network' }
});

const deviceLimiter = rateLimit({
    store: storeFor('device'),
    windowMs: 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: req => `device:${req.guardDevice.id}`,
    message: { success: false, message: 'Too many terminal requests' }
});

const outpassCreateLimiter = rateLimit({
    store: storeFor('outpass-create'),
    windowMs: 60 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: req => `student:${req.user.id}`,
    message: { success: false, message: 'Too many outpass requests' }
});

module.exports = {
    otpLimiter,
    otpVerifyLimiter,
    authLimiter,
    authIpLimiter,
    deviceLimiter,
    outpassCreateLimiter
};
