const jwt = require("jsonwebtoken");
require("dotenv").config();
const { findSessionById } = require("../utils/sessionService");
const pool = require("../db/db");

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    throw new Error('FATAL: JWT_SECRET environment variable is not defined.');
}

module.exports = async function auth(req, res, next) {
    let token = req.cookies?.accessToken || req.cookies?.token;
    const authHeader = req.headers.authorization || "";

    if (!token && authHeader.startsWith("Bearer ")) {
        token = authHeader.slice(7).trim();
    } else if (!token && req.headers.token) {
        token = req.headers.token;
    }

    if (!token) {
        return res.status(401).json({
            statusCode: 401,
            success: false,
            message: "Authentication token is required"
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        if (!decoded.sessionId) {
            return res.status(401).json({ success: false, message: "Session required" });
        }
        {
            const session = await findSessionById(decoded.sessionId);
            if (!session || !session.is_active || String(session.actor_id) !== String(decoded.id)) {
                return res.status(401).json({
                    statusCode: 401,
                    success: false,
                    message: "Your session has expired or been revoked. Please log in again."
                });
            }
            if (session.actor_type === 'AUTHORITY' || session.actor_type === 'GUARD') {
                const current = await pool.query('SELECT status, approved_by, hostel, hostel_id FROM authority WHERE id = $1', [decoded.id]);
                const actor = current.rows[0];
                let normalizedRole = String(actor?.status || '').toLowerCase().replace(/[\s_]+/g, '-');
                if (normalizedRole === 'attendent') normalizedRole = 'attendant';
                if (!actor || (normalizedRole !== 'chief-warden' && !actor.approved_by)) {
                    return res.status(401).json({ success: false, message: 'Authority access revoked' });
                }
                decoded.role = normalizedRole;
                decoded.status = normalizedRole;
                decoded.hostel = actor.hostel;
                decoded.hostel_id = actor.hostel_id;
            }
            req.session = session;
        }

        req.user = decoded;
        return next();
    } catch (err) {
        return res.status(401).json({
            statusCode: 401,
            success: false,
            message: "Invalid or expired token"
        });
    }
};
