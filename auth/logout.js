const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { closeSession, deactivateUserSessions, findSessionById } = require('../utils/sessionService');
const { JWT_SECRET, getCookieOptions } = require('../utils/authHelpers');

router.post('/logout', async (req, res) => {
    try {
        let token = req.cookies?.accessToken || req.cookies?.token;
        const authHeader = req.headers.authorization || '';

        if (!token && authHeader.startsWith('Bearer ')) {
            token = authHeader.slice(7).trim();
        } else if (!token && req.headers.token) {
            token = req.headers.token;
        }

        if (!token) {
            return res.status(401).json({ success: false, message: 'Authentication required' });
        }
        let decoded;
        try {
            decoded = jwt.verify(token, JWT_SECRET, { ignoreExpiration: true });
        } catch (_) {
            return res.status(401).json({ success: false, message: 'Invalid token' });
        }
        if (!decoded.id || !decoded.sessionId) {
            return res.status(401).json({ success: false, message: 'Invalid session' });
        }
        const session = await findSessionById(decoded.sessionId);
        if (!session || !session.is_active || String(session.actor_id) !== String(decoded.id)) {
            return res.status(401).json({ success: false, message: 'Invalid session' });
        }
        if (req.body?.allDevices) {
            await deactivateUserSessions(session.actor_id, session.actor_type);
        } else {
            await closeSession(session.id);
        }

        // Clear cookies with matching options
        const cookieOpts = getCookieOptions(req, null);
        res.clearCookie('token', cookieOpts);
        res.clearCookie('accessToken', cookieOpts);
        res.clearCookie('refreshToken', cookieOpts);

        return res.status(200).json({
            success: true,
            message: 'Logged out successfully',
        });
    } catch (err) {
        console.error('Logout error:', err);
        return res.status(500).json({
            success: false,
            message: 'Internal server error during logout',
        });
    }
});

module.exports = router;
