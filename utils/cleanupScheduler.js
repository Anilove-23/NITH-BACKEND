const pool = require('../db/db');
const logger = require('./logger');

async function cleanupExpiredData() {
    await pool.query(`
        WITH due AS (
            SELECT id FROM outpass
            WHERE is_active = true AND outp_status IN ('Pending', 'Approved')
              AND std_status = 'In' AND hostel_std_status = 'In'
              AND arrival_datetime < NOW()
            ORDER BY arrival_datetime LIMIT 200 FOR UPDATE SKIP LOCKED
        )
        UPDATE outpass o SET is_active = false, updated_at = CURRENT_TIMESTAMP
        FROM due WHERE o.id = due.id
    `);
    await pool.query("DELETE FROM otp_verification WHERE expires_at < NOW() - INTERVAL '1 hour'");
    await pool.query("DELETE FROM email_outbox WHERE status IN ('SENT', 'FAILED', 'EXPIRED') AND created_at < NOW() - INTERVAL '30 days'");
    await pool.query(`
        WITH due AS (
            SELECT id FROM user_session
            WHERE is_active = true AND refresh_expires_at < NOW()
            ORDER BY refresh_expires_at LIMIT 200 FOR UPDATE SKIP LOCKED
        )
        UPDATE user_session s SET is_active = false, refresh_token_hash = NULL, logout_time = NOW()
        FROM due WHERE s.id = due.id
    `);
}

let interval;
function startCleanupScheduler() {
    if (interval) return;
    interval = setInterval(() => {
        cleanupExpiredData().catch(error => logger.warn(`Cleanup failed: ${error.message}`));
    }, 5 * 60 * 1000);
    interval.unref();
}

module.exports = { cleanupExpiredData, startCleanupScheduler };
