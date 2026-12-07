const express = require('express');
const router = express.Router();
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const pool = require("../db/db");
// [OTP DISABLED]
// const { generateOtp } = require("./otp");
// const { queueOtp, dispatchOne } = require('../queues/durableOtp');
// const { otpLimiter, otpVerifyLimiter, authLimiter } = require("../middleware/rateLimiter");
const { authLimiter } = require("../middleware/rateLimiter");
const {
    getClientIp,
    getRefreshTokenExpiry,
    hashRefreshToken,
    generateRefreshToken,
    generateAccessToken,
    getCookieOptions
} = require("../utils/authHelpers");
const { createSession, checkSessionConflict, deactivateUserSessions } = require("../utils/sessionService");

const COLLEGE_EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@nith\.ac\.in$/;

/* [OTP DISABLED]
function hashOtp(otp) {
    return crypto.createHash("sha256").update(String(otp).trim()).digest("hex");
}

// 1. /send-otp
router.post("/send-otp", otpLimiter, async (req, res) => {
    try {
        const { email, forceLogout } = req.body;
        const normalizedEmail = String(email || "").trim().toLowerCase();
        
        // Strict email domain validation
        if (!normalizedEmail || !COLLEGE_EMAIL_REGEX.test(normalizedEmail)) {
            return res.status(400).json({ success: false, message: "Invalid college email. Must be a valid @nith.ac.in address." });
        }

        // Check for conflicting active sessions (e.g. authority active)
        const conflict = await checkSessionConflict(req, "student", null, { forceLogout: Boolean(forceLogout) });
        if (conflict.hasConflict) {
            return res.status(409).json({
                success: false,
                conflict: true,
                currentRole: conflict.currentRole,
                message: conflict.message
            });
        }

        // Check if user already exists
        const userCheck = await pool.query("SELECT id FROM students WHERE email = $1", [normalizedEmail]);
        if (userCheck.rows.length > 0) {
            return res.status(409).json({ success: false, message: "Account already exists. Please login." });
        }

        // Persist the challenge before delivery so a received code is verifiable.
        const otp = generateOtp();

        // Store hashed OTP in database
        const expiresAt = new Date(Date.now() + 5 * 60000); // 5 mins from now
        const otpId = crypto.randomUUID();
        const hashedOtp = hashOtp(otp);
        
        const client = await pool.connect();
        let jobId;
        try {
            await client.query('BEGIN');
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

        return res.status(200).json({ success: true, message: "OTP sent successfully" });
    } catch (err) {
        console.error("OTP generation error:", err);
        return res.status(500).json({ success: false, message: "Internal Server Error while sending OTP" });
    }
});

// 2. /verify-signup-otp
router.post("/verify-signup-otp", otpVerifyLimiter, async (req, res) => {
    try {
        const { email, otp } = req.body;
        const normalizedEmail = String(email || "").trim().toLowerCase();

        const isBypassOtp = process.env.NODE_ENV !== "production" &&
                            process.env.TESTING_MODE === "true" &&
                            String(otp).trim() === "123456";

        const registrationGrant = crypto.randomBytes(32).toString('hex');
        const grantHash = hashOtp(registrationGrant);
        if (!isBypassOtp) {
            const hashedOtp = hashOtp(otp);

            const otpCheck = await pool.query(
                "SELECT id, expires_at FROM otp_verification WHERE person_id = $1 AND otp = $2 AND is_verified = false ORDER BY created_at DESC LIMIT 1",
                [normalizedEmail, hashedOtp]
            );

            if (otpCheck.rows.length === 0) {
                return res.status(400).json({ success: false, message: "Invalid OTP" });
            }

            const otpRecord = otpCheck.rows[0];
            if (new Date() > new Date(otpRecord.expires_at)) {
                return res.status(400).json({ success: false, message: "OTP has expired" });
            }

            const consumed = await pool.query(
                "UPDATE otp_verification SET is_verified = true, otp = $2, expires_at = NOW() + INTERVAL '15 minutes' WHERE id = $1 AND otp = $3 AND is_verified = false AND expires_at > NOW() RETURNING id",
                [otpRecord.id, grantHash, hashedOtp]
            );
            if (consumed.rowCount !== 1) return res.status(400).json({ success: false, message: "OTP has expired or was already used" });
        } else {
            await pool.query("INSERT INTO otp_verification (id, person_id, otp, expires_at, is_verified) VALUES ($1, $2, $3, NOW() + INTERVAL '15 minutes', true)", [crypto.randomUUID(), normalizedEmail, grantHash]);
        }

        return res.status(200).json({ success: true, message: "OTP verified", registrationGrant });
    } catch (err) {
        console.error("OTP verification error:", err);
        return res.status(500).json({ success: false, message: "Internal Server Error during OTP verification" });
    }
});
*/

// 3. /signup (works directly without OTP while OTP logic is disabled)
router.post("/signup", authLimiter, async (req, res) => {
    try {
        const { name, email, password, phone, hostel, room, department, rollno, degree_type, academic_year, forceLogout } = req.body;
        const normalizedEmail = String(email || "").trim().toLowerCase();

        if (!normalizedEmail || !COLLEGE_EMAIL_REGEX.test(normalizedEmail)) {
            return res.status(400).json({ success: false, message: "Invalid college email. Must be a valid @nith.ac.in address." });
        }

        if (!name || typeof name !== "string" || !name.trim()) {
            return res.status(400).json({ success: false, message: "Full name is required" });
        }

        if (!password || typeof password !== "string" || password.length < 6) {
            return res.status(400).json({ success: false, message: "Password must be at least 6 characters" });
        }

        if (!phone || typeof phone !== "string" || !phone.trim()) {
            return res.status(400).json({ success: false, message: "Phone number is required" });
        }

        if (!hostel || typeof hostel !== "string" || !hostel.trim()) {
            return res.status(400).json({ success: false, message: "Hostel is required" });
        }

        if (!room || typeof room !== "string" || !room.trim()) {
            return res.status(400).json({ success: false, message: "Room number is required" });
        }

        if (!rollno || typeof rollno !== "string" || !rollno.trim()) {
            return res.status(400).json({ success: false, message: "Roll number is required" });
        }

        if (!department || typeof department !== "string" || !department.trim()) {
            return res.status(400).json({ success: false, message: "Department is required" });
        }
        if (!degree_type || typeof degree_type !== "string" || !degree_type.trim()) {
            return res.status(400).json({ success: false, message: "Degree type is required" });
        }
        const currentYear = Number(academic_year);
        if (!Number.isInteger(currentYear) || currentYear < 1 || currentYear > 5) {
            return res.status(400).json({ success: false, message: "Valid academic year is required" });
        }

        /* [OTP DISABLED] Skip email OTP registration grant check
        const { registrationGrant } = req.body;
        if (!registrationGrant || !/^[a-f0-9]{64}$/i.test(registrationGrant)) {
            return res.status(403).json({ success: false, message: "Email verification grant required" });
        }
        */

        const existingUser = await pool.query("SELECT id FROM students WHERE email = $1 OR roll_no = $2 LIMIT 1", [normalizedEmail, rollno.trim()]);
        if (existingUser.rows.length > 0) {
            return res.status(409).json({ success: false, message: "Account with this email or roll number already exists. Please login." });
        }

        // Check for session conflicts after basic validation & duplicate check
        const conflict = await checkSessionConflict(req, "student", null, { forceLogout: Boolean(forceLogout) });
        if (conflict.hasConflict) {
            return res.status(409).json({
                success: false,
                conflict: true,
                currentRole: conflict.currentRole,
                message: conflict.message
            });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);
        const studentId = crypto.randomUUID();

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            /* [OTP DISABLED]
            const consumed = await client.query(
                "DELETE FROM otp_verification WHERE person_id = $1 AND otp = $2 AND is_verified = true AND expires_at > NOW() RETURNING id",
                [normalizedEmail, hashOtp(registrationGrant)]
            );
            if (consumed.rowCount !== 1) {
                await client.query('ROLLBACK');
                return res.status(403).json({ success: false, message: "Email verification grant expired or used" });
            }
            */

            const hostelResult = await client.query('SELECT id, name FROM hostel WHERE name = $1', [hostel.trim()]);
            const hostelRecord = hostelResult.rows[0];
            if (!hostelRecord) {
                await client.query("ROLLBACK");
                return res.status(400).json({ success: false, message: "A valid hostel is required" });
            }

            const roomResult = await client.query(
                `UPDATE room SET current_occupancy = current_occupancy + 1
                 WHERE id = (SELECT id FROM room WHERE hostel_id = $1 AND room_number = $2 ORDER BY block NULLS FIRST LIMIT 1)
                   AND hostel_id = $1 AND current_occupancy < max_capacity
                 RETURNING id, room_number`,
                [hostelRecord.id, room.trim()]
            );
            const roomRecord = roomResult.rows[0];
            if (!roomRecord) {
                await client.query("ROLLBACK");
                return res.status(409).json({ success: false, message: "Room is unavailable or full" });
            }

            await client.query(
                `INSERT INTO students
                (id, name, email, password, phone, hostel, hostel_id, physical_room_id, department, roll_no, degree_type, academic_year, current_year)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
                [studentId, name.trim(), normalizedEmail, hashedPassword, phone.trim(), hostelRecord.name, hostelRecord.id, roomRecord.id, department.trim(), rollno.trim(), degree_type.trim(), academic_year, currentYear]
            );

            await client.query("COMMIT");
            
            // Deactivate any existing active sessions
            await deactivateUserSessions(studentId, "STUDENT");

            // Generate Session & Tokens for Auto-Login
            const refreshTtl = getRefreshTokenExpiry("student");
            const refreshToken = generateRefreshToken();
            const refreshTokenHash = await hashRefreshToken(refreshToken);
            const refreshExpiresAt = new Date(Date.now() + refreshTtl);
            const ipAddress = getClientIp(req);
            const userAgent = req.headers["user-agent"] || null;

            const session = await createSession({
                actorId: studentId,
                actorType: "STUDENT",
                ipAddress,
                userAgent,
                role: "student",
                refreshTokenHash,
                refreshExpiresAt,
                machineId: req.body.machineId || null
            });

            const accessToken = generateAccessToken({
                id: studentId,
                email: normalizedEmail,
                role: "student",
                hostel: hostelRecord.name,
                sessionId: session.id
            });
            
            // Build the complete user object to return to the frontend
            const fullUser = {
                id: studentId,
                name: name.trim(),
                email: normalizedEmail,
                phone: phone.trim(),
                hostel: hostelRecord.name,
                physical_room_id: roomRecord.room_number,
                department: department.trim(),
                roll_no: rollno.trim(),
                degree_type,
                academic_year,
                role: "student",
                father_name: null,
                category: null,
                blood_group: null,
                state: null
            };

            // Set persistent HttpOnly cookies
            const cookieOpts = getCookieOptions(req, refreshTtl);
            res.cookie("token", accessToken, cookieOpts);
            res.cookie("accessToken", accessToken, cookieOpts);
            res.cookie("refreshToken", refreshToken, cookieOpts);

            return res.status(201).json({ 
                success: true, 
                message: "Signup successful. Logged in.",
                sessionId: session.id,
                token: accessToken,
                accessToken: accessToken,
                refreshToken: refreshToken,
                user: fullUser
            });
        } catch (error) {
            await client.query("ROLLBACK");
            throw error;
        } finally {
            client.release();
        }
    } catch (err) {
        console.error("Signup error:", err);
        if (err.code === '23505') {
             return res.status(409).json({ success: false, message: "Roll number or email already in use." });
        }
        return res.status(500).json({ success: false, message: "Internal Server Error during signup" });
    }
});

module.exports = router;
