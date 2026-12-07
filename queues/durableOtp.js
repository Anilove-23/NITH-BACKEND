const crypto = require('crypto');
require('dotenv').config();
const pool = require('../db/db');
const { sendOtpEmail } = require('../auth/otp');
const logger = require('../utils/logger');

if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is required for OTP outbox encryption');
const key = crypto.createHash('sha256').update(process.env.JWT_SECRET).digest();

async function queueOtp(client, email, otp, expiresAt) {
    const id = crypto.randomUUID();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(otp, 'utf8'), cipher.final()]);
    await client.query(
        `INSERT INTO email_outbox(id, recipient, ciphertext, iv, tag, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [id, email, ciphertext.toString('base64'), iv.toString('base64'), cipher.getAuthTag().toString('base64'), expiresAt]
    );
    return id;
}

async function dispatchOne(id = null) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        await client.query(`
            WITH expired AS (
                SELECT id FROM email_outbox WHERE status = 'PENDING' AND expires_at <= NOW()
                ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED
            )
            UPDATE email_outbox e SET status = 'EXPIRED', ciphertext = NULL, iv = NULL, tag = NULL
            FROM expired WHERE e.id = expired.id
        `);
        const result = await client.query(
            `SELECT * FROM email_outbox
             WHERE status = 'PENDING' AND next_attempt_at <= NOW() AND expires_at > NOW()
               AND ($1::uuid IS NULL OR id = $1::uuid)
             ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED`, [id]
        );
        const job = result.rows[0];
        if (!job) {
            await client.query('COMMIT');
            return false;
        }
        try {
            const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(job.iv, 'base64'));
            decipher.setAuthTag(Buffer.from(job.tag, 'base64'));
            const otp = Buffer.concat([decipher.update(Buffer.from(job.ciphertext, 'base64')), decipher.final()]).toString('utf8');
            let timeout;
            try {
                await Promise.race([
                    sendOtpEmail(job.recipient, otp),
                    new Promise((_, reject) => {
                        timeout = setTimeout(() => reject(new Error('Email delivery timed out')), 10000);
                    })
                ]);
            } finally {
                clearTimeout(timeout);
            }
            await client.query(
                `UPDATE email_outbox SET status = 'SENT', ciphertext = NULL, iv = NULL, tag = NULL WHERE id = $1`,
                [job.id]
            );
            await client.query('COMMIT');
            return true;
        } catch (error) {
            const attempts = job.attempts + 1;
            await client.query(
                `UPDATE email_outbox SET attempts = $2,
                 status = CASE WHEN $2 >= 3 THEN 'FAILED' ELSE 'PENDING' END,
                 ciphertext = CASE WHEN $2 >= 3 THEN NULL ELSE ciphertext END,
                 iv = CASE WHEN $2 >= 3 THEN NULL ELSE iv END,
                 tag = CASE WHEN $2 >= 3 THEN NULL ELSE tag END,
                 next_attempt_at = NOW() + ($3::integer * INTERVAL '1 second')
                 WHERE id = $1`,
                [job.id, attempts, Math.min(60, 2 ** attempts)]
            );
            await client.query('COMMIT');
            logger.warn(`OTP delivery failed for outbox job ${job.id}: ${error.message}`);
            return false;
        }
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

let timer;
function startOtpDispatcher() {
    if (timer) return;
    timer = setInterval(() => {
        dispatchOne().catch(error => logger.warn(`OTP dispatcher failed: ${error.message}`));
    }, 5000);
    timer.unref();
}

module.exports = { queueOtp, dispatchOne, startOtpDispatcher };
