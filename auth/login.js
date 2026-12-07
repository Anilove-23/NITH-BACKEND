const express = require('express');
const router = express.Router();
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const pool = require("../db/db");
// [OTP DISABLED]
// const { generateOtp } = require("./otp");
// const { queueOtp, dispatchOne } = require('../queues/durableOtp');
// const { authLimiter, otpVerifyLimiter } = require("../middleware/rateLimiter");
const { authLimiter } = require("../middleware/rateLimiter");
const {
    getClientIp,
    getRefreshTokenExpiry,
    hashRefreshToken,
    generateRefreshToken,
    generateAccessToken,
    getCookieOptions
} = require("../utils/authHelpers");
const { createSession, checkSessionConflict, getActiveSessionFromRequest, deactivateUserSessions } = require("../utils/sessionService");

router.post("/login", authLimiter, async (req, res) => {
    try {
        const { email, password, forceLogout } = req.body;
        if (!email || !password) {
            return res.status(400).json({ success: false, message: "Email and password are required" });
        }
        const normalizedEmail = String(email || "").trim().toLowerCase();

        const userCheck = await pool.query(
            `SELECT s.*, r.room_number AS room_number
             FROM students s
             LEFT JOIN room r ON r.id = s.physical_room_id
             WHERE s.email = $1`,
            [normalizedEmail]
        );
        if (userCheck.rows.length === 0) {
            return res.status(401).json({ success: false, message: "Invalid email or password" });
        }

        const user = userCheck.rows[0];

        // Verify password before checking/terminating any active session
        const isValidPassword = await bcrypt.compare(password, user.password);
        if (!isValidPassword) {
            return res.status(401).json({ success: false, message: "Invalid email or password" });
        }

        // Check for conflicting active sessions (e.g., authority or another student active)
        const conflict = await checkSessionConflict(req, "student", user.id, { forceLogout: Boolean(forceLogout) });
        if (conflict.hasConflict) {
            return res.status(409).json({
                success: false,
                conflict: true,
                currentRole: conflict.currentRole,
                message: conflict.message
            });
        }

        /* [OTP DISABLED] Direct login without OTP
        // Persist the OTP and delivery job together before attempting delivery.
        const otp = generateOtp();

        const expiresAt = new Date(Date.now() + 5 * 60000);
        const otpId = crypto.randomUUID();
        const hashedOtp = crypto.createHash("sha256").update(String(otp).trim()).digest("hex");
        
        const client = await pool.connect();
        let jobId;
        try {
            await client.query('BEGIN');
            await client.query(
                "DELETE FROM otp_verification WHERE person_id = $1 AND is_verified = false",
                [normalizedEmail]
            );
            await client.query(
                "INSERT INTO otp_verification (id, person_id, otp, expires_at) VALUES ($1, $2, $3, $4)",
                [otpId, normalizedEmail, hashedOtp, expiresAt]
            );
            jobId = await queueOtp(client, normalizedEmail, otp, expiresAt);
            await client.query('COMMIT');
        } catch (error) {
            await client.query('ROLLBACK');
            throw error;
        } finally {
            client.release();
        }
        if (!await dispatchOne(jobId)) {
            return res.status(503).json({ success: false, message: 'OTP delivery is delayed. Please try again shortly.' });
        }

        return res.status(200).json({ success: true, message: "OTP generated" });
        */

        // Deactivate older active sessions for this student on fresh login
        await deactivateUserSessions(user.id, "STUDENT");

        // Prepare session details
        const refreshTtl = getRefreshTokenExpiry("student");
        const refreshToken = generateRefreshToken();
        const refreshTokenHash = await hashRefreshToken(refreshToken);
        const refreshExpiresAt = new Date(Date.now() + refreshTtl);
        const ipAddress = getClientIp(req);
        const userAgent = req.headers["user-agent"] || null;

        // Create user_session in DB
        const session = await createSession({
            actorId: user.id,
            actorType: "STUDENT",
            ipAddress,
            userAgent,
            role: "student",
            refreshTokenHash,
            refreshExpiresAt,
            machineId: req.body.machineId || null
        });

        // Generate short-lived Access Token containing sessionId
        const accessToken = generateAccessToken({
            id: user.id,
            email: user.email,
            role: "student",
            hostel: user.hostel,
            sessionId: session.id
        });

        // Remove sensitive fields
        delete user.password;
        user.physical_room_id = user.room_number || user.physical_room_id;
        delete user.room_number;
        user.role = "student";

        // Set persistent HttpOnly cookies
        const cookieOpts = getCookieOptions(req, refreshTtl);
        res.cookie("token", accessToken, cookieOpts);
        res.cookie("accessToken", accessToken, cookieOpts);
        res.cookie("refreshToken", refreshToken, cookieOpts);

        return res.status(200).json({
            success: true,
            sessionId: session.id,
            token: accessToken,
            accessToken: accessToken,
            refreshToken: refreshToken,
            user
        });
    } catch (err) {
        console.error("Login error:", err);
        return res.status(500).json({ success: false, message: "Internal server error" });
    }
});

/* [OTP DISABLED]
router.post("/verify-login-otp", otpVerifyLimiter, async (req, res) => {
    try {
        const { email, otp, role, forceLogout } = req.body;
        const normalizedEmail = String(email || "").trim().toLowerCase();

        const isBypassOtp = process.env.NODE_ENV !== "production" &&
                            process.env.TESTING_MODE === "true" &&
                            String(otp).trim() === "123456";

        let otpRecord = null;

        if (!isBypassOtp) {
            const hashedOtp = crypto.createHash("sha256").update(String(otp || "").trim()).digest("hex");

            const otpConsumed = await pool.query(
                `DELETE FROM otp_verification
                 WHERE id = (
                     SELECT id FROM otp_verification
                     WHERE person_id = $1 AND otp = $2 AND is_verified = false AND expires_at > NOW()
                     ORDER BY created_at DESC
                     LIMIT 1
                 )
                 RETURNING id, expires_at`,
                [normalizedEmail, hashedOtp]
            );

            if (otpConsumed.rows.length === 0) {
                return res.status(400).json({ success: false, message: "Invalid or expired OTP" });
            }

            otpRecord = otpConsumed.rows[0];
        } else {
            console.log(`[TESTING MODE] Bypass OTP used for: ${normalizedEmail}`);
        }

        const userCheck = await pool.query(
            `SELECT s.*, r.room_number AS room_number
             FROM students s
             LEFT JOIN room r ON r.id = s.physical_room_id
             WHERE s.email = $1`,
            [normalizedEmail]
        );

        if (userCheck.rows.length === 0) {
            return res.status(401).json({ success: false, message: "Student account not found" });
        }

        const user = userCheck.rows[0];

        const conflict = await checkSessionConflict(req, "student", user.id, { forceLogout: Boolean(forceLogout) });
        if (conflict.hasConflict) {
            return res.status(409).json({
                success: false,
                conflict: true,
                currentRole: conflict.currentRole,
                message: conflict.message
            });
        }

        await deactivateUserSessions(user.id, "STUDENT");

        const refreshTtl = getRefreshTokenExpiry("student");
        const refreshToken = generateRefreshToken();
        const refreshTokenHash = await hashRefreshToken(refreshToken);
        const refreshExpiresAt = new Date(Date.now() + refreshTtl);
        const ipAddress = getClientIp(req);
        const userAgent = req.headers["user-agent"] || null;

        const session = await createSession({
            actorId: user.id,
            actorType: "STUDENT",
            ipAddress,
            userAgent,
            role: "student",
            refreshTokenHash,
            refreshExpiresAt,
            machineId: req.body.machineId || null
        });

        const accessToken = generateAccessToken({
            id: user.id,
            email: user.email,
            role: "student",
            hostel: user.hostel,
            sessionId: session.id
        });

        delete user.password;
        user.physical_room_id = user.room_number || user.physical_room_id;
        delete user.room_number;
        user.role = "student";

        if (otpRecord) {
            await pool.query("DELETE FROM otp_verification WHERE id = $1", [otpRecord.id]);
        }

        const cookieOpts = getCookieOptions(req, refreshTtl);
        res.cookie("token", accessToken, cookieOpts);
        res.cookie("accessToken", accessToken, cookieOpts);
        res.cookie("refreshToken", refreshToken, cookieOpts);

        return res.status(200).json({
            success: true,
            sessionId: session.id,
            token: accessToken,
            accessToken: accessToken,
            refreshToken: refreshToken,
            user
        });
    } catch (err) {
        console.error("OTP verify error:", err);
        return res.status(500).json({ success: false, message: "Internal server error" });
    }
});
*/

/**
 * GET /api/auth/me - Validates existing student session and auto-refreshes token if needed
 */
router.get("/me", async (req, res) => {
    try {
        const active = await getActiveSessionFromRequest(req);
        if (!active || !active.session) {
            return res.status(401).json({
                success: false,
                message: "No active session. Please log in."
            });
        }

        const isStudent = active.session.actor_type === "STUDENT" || active.session.role === "student";
        if (!isStudent) {
            return res.status(403).json({
                success: false,
                conflict: true,
                currentRole: active.session.role || "authority",
                message: `Active session belongs to '${active.session.role || "authority"}'. Please log in through the appropriate portal.`
            });
        }

        const userResult = await pool.query(
            `SELECT s.*, r.room_number AS room_number
             FROM students s
             LEFT JOIN room r ON r.id = s.physical_room_id
             WHERE s.id = $1`,
            [active.session.actor_id]
        );

        if (userResult.rows.length === 0) {
            return res.status(401).json({ success: false, message: "Student record not found" });
        }

        const user = userResult.rows[0];
        delete user.password;
        user.physical_room_id = user.room_number || user.physical_room_id;
        delete user.room_number;
        user.role = "student";

        // If access token was expired, silently reissue fresh access token
        if (active.needsRefresh) {
            const refreshTtl = getRefreshTokenExpiry("student");
            const newAccessToken = generateAccessToken({
                id: user.id,
                email: user.email,
                role: "student",
                hostel: user.hostel,
                sessionId: active.session.id
            });
            const cookieOpts = getCookieOptions(req, refreshTtl);
            res.cookie("token", newAccessToken, cookieOpts);
            res.cookie("accessToken", newAccessToken, cookieOpts);
        }

        return res.status(200).json({
            success: true,
            user,
            role: "student",
            sessionId: active.session.id
        });
    } catch (err) {
        console.error("Auth me error:", err);
        return res.status(500).json({ success: false, message: "Internal server error" });
    }
});

module.exports = router;
