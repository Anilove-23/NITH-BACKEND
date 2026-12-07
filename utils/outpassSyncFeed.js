const pool = require('../db/db');

async function publishPending() {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const lock = await client.query('SELECT pg_try_advisory_xact_lock(62017, 1) AS acquired');
        if (!lock.rows[0].acquired) {
            await client.query('COMMIT');
            return;
        }
        await client.query(`
            WITH pending AS (
                SELECT id FROM outpass_sync_event
                WHERE published_seq IS NULL ORDER BY id LIMIT 500 FOR UPDATE
            )
            UPDATE outpass_sync_event e
            SET published_seq = nextval('outpass_sync_publish_seq')
            FROM pending p WHERE e.id = p.id
        `);
        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

async function currentCursor() {
    const result = await pool.query('SELECT COALESCE(MAX(published_seq), 0)::text AS cursor FROM outpass_sync_event');
    return result.rows[0].cursor;
}

async function changesSince(cursor, hostelId = null) {
    if (!/^\d+$/.test(String(cursor))) throw new Error('Invalid sync cursor');
    const result = await pool.query(`
        SELECT outpass_id, published_seq::text AS seq
        FROM outpass_sync_event
        WHERE published_seq > $1::bigint AND ($2::uuid IS NULL OR hostel_id = $2::uuid)
        ORDER BY published_seq LIMIT 251
    `, [cursor, hostelId]);
    return { events: result.rows.slice(0, 250), hasMore: result.rows.length > 250 };
}

module.exports = { publishPending, currentCursor, changesSince };
