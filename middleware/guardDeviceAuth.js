const crypto = require("crypto");
const pool = require("../db/db");
const ApiError = require("../utils/apiError");
const asyncHandler = require("../utils/asyncHandler");
const { getClientIp, verifyDeviceToken } = require("../utils/authHelpers");

/**
 * Middleware to verify Guard Terminal Device Fingerprint & Token
 * Expects headers:
 *   - 'x-device-id': UUID/TEXT ID of the registered guard device
 *   - 'x-device-fingerprint': Browser hardware fingerprint hash
 *   - 'x-device-token': Cryptographic device secret token issued upon activation
 */
const verifyGuardDevice = asyncHandler(async (req, res, next) => {
    // Check headers, or fallback to body/query
    const deviceId = req.headers["x-device-id"] || req.body?.device_id || req.query?.device_id;
    const fingerprintHash = req.headers["x-device-fingerprint"] || req.body?.fingerprint_hash || req.query?.fingerprint_hash;
    const deviceToken = req.headers["x-device-token"] || req.body?.device_token || req.query?.device_token;

    const clientIp = getClientIp(req) || "127.0.0.1";

    if (!deviceId) {
        throw new ApiError(401, "Device credentials missing. Please activate this device with Chief Warden.", [], "", "NO_CREDENTIALS");
    }

    const result = await pool.query("SELECT * FROM guard_devices WHERE id = $1", [deviceId]);
    if (result.rows.length === 0) {
        throw new ApiError(401, "Unrecognized device. Please register this terminal with the Chief Warden.", [], "", "DEVICE_NOT_FOUND");
    }
    const device = result.rows[0];

    // Check device status
    if (device.status === "REVOKED" || device.status === "BLOCKED") {
        await pool.query(
            "INSERT INTO guard_device_logs (id, device_id, event_type, ip_address, details) VALUES ($1, $2, 'REVOKED_ACCESS_ATTEMPT', $3, $4)",
            [crypto.randomUUID(), deviceId, clientIp, "Attempted access on revoked/blocked device"]
        );
        throw new ApiError(403, "This device has been deactivated/revoked by the Chief Warden.", [], "", "DEVICE_REVOKED");
    }

    if (device.status === "PENDING_ACTIVATION") {
        throw new ApiError(403, "Device is not yet activated. Please complete activation using your pairing code.", [], "", "PENDING_ACTIVATION");
    }

    // Verify token using constant-time comparison (supports hashed & legacy tokens)
    const tokenMatches = verifyDeviceToken(deviceToken, device.device_token);

    if (!tokenMatches) {
        throw new ApiError(401, "Invalid device session. Please re-activate this terminal.", [], "", "TOKEN_MISMATCH");
    }

    // Verify Hardware Fingerprint Hash
    if (!fingerprintHash || !device.fingerprint_hash || device.fingerprint_hash !== fingerprintHash) {
        throw new ApiError(401, "Device fingerprint does not match. Ask the Chief Warden to reset this terminal.", [], "", "FINGERPRINT_MISMATCH");
    }

    // Update last active timestamp & IP asynchronously
    pool.query(
        "UPDATE guard_devices SET last_active_at = CURRENT_TIMESTAMP, last_ip = $1 WHERE id = $2",
        [clientIp, deviceId]
    ).catch(err => console.error("Failed to update guard device activity:", err.message));

    // Attach verified device to req
    req.guardDevice = device;
    next();
});

module.exports = { verifyGuardDevice };
