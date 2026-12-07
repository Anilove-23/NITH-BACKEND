const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    throw new Error('FATAL: JWT_SECRET environment variable is not defined.');
}

const ACCESS_TOKEN_EXPIRY = process.env.ACCESS_TOKEN_EXPIRY || '15m';

const DEFAULT_REFRESH_TOKEN_TTL_MS = Number(process.env.DEFAULT_REFRESH_TOKEN_TTL_MS) || (7 * 24 * 60 * 60 * 1000); // 7 days
const GUARD_REFRESH_TOKEN_TTL_MS = Number(process.env.GUARD_REFRESH_TOKEN_TTL_MS) || (30 * 24 * 60 * 60 * 1000); // 30 days

function getRefreshTokenExpiry(role) {
    const normalizedRole = String(role || '').trim().toLowerCase();
    if (normalizedRole === 'guard') {
        return GUARD_REFRESH_TOKEN_TTL_MS;
    }
    return DEFAULT_REFRESH_TOKEN_TTL_MS;
}

function getClientIp(req) {
    if (!req) return null;
    return req.ip || req.connection?.remoteAddress || null;
}

async function hashRefreshToken(token) {
    return bcrypt.hash(token, 10);
}

async function compareRefreshTokens(token, hash) {
    if (!token || !hash) return false;
    return bcrypt.compare(token, hash);
}

function generateRefreshToken() {
    return crypto.randomBytes(32).toString('hex');
}

function hashDeviceToken(token) {
    return 'sha256:' + crypto.createHash('sha256').update(String(token)).digest('hex');
}

function verifyDeviceToken(suppliedToken, storedToken) {
    if (!suppliedToken || !storedToken) return false;
    const stored = String(storedToken);
    const candidate = stored.startsWith('sha256:')
        ? hashDeviceToken(suppliedToken)
        : String(suppliedToken);
    const bufA = Buffer.from(candidate);
    const bufB = Buffer.from(stored);
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function generateAccessToken(payload) {
    return jwt.sign(payload, JWT_SECRET, { expiresIn: ACCESS_TOKEN_EXPIRY });
}

function getCookieOptions(req, maxAgeMs = DEFAULT_REFRESH_TOKEN_TTL_MS) {
    const isProduction = process.env.NODE_ENV === "production" || Boolean(process.env.RENDER) || Boolean(process.env.RENDER_EXTERNAL_URL);
    const options = {
        httpOnly: true,
        secure: isProduction,
        sameSite: isProduction ? "none" : "lax",
        path: "/"
    };
    if (maxAgeMs !== undefined && maxAgeMs !== null) {
        options.maxAge = maxAgeMs;
    }
    return options;
}

module.exports = {
    JWT_SECRET,
    ACCESS_TOKEN_EXPIRY,
    getRefreshTokenExpiry,
    getClientIp,
    hashRefreshToken,
    compareRefreshTokens,
    generateRefreshToken,
    hashDeviceToken,
    verifyDeviceToken,
    generateAccessToken,
    getCookieOptions,
};
