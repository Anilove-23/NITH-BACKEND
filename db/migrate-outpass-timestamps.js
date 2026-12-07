const pool = require('./db');

const zone = process.env.LEGACY_TIMESTAMP_TIMEZONE;
if (!['UTC', 'Asia/Kolkata'].includes(zone)) {
    if (require.main === module) {
        console.error('Set LEGACY_TIMESTAMP_TIMEZONE to UTC or Asia/Kolkata after verifying existing records. Mixed data requires manual reconciliation.');
        process.exitCode = 1;
    }
} else if (require.main === module) {
    (async () => {
        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            for (const [table, columns] of [
                ['outpass', ['departure_datetime', 'arrival_datetime']]
            ]) {
                for (const column of columns) {
                    const info = await client.query(
                        `SELECT data_type FROM information_schema.columns
                         WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
                        [table, column]
                    );
                    if (info.rows[0]?.data_type === 'timestamp with time zone') continue;
                    if (info.rows[0]?.data_type !== 'timestamp without time zone') {
                        throw new Error(`Unexpected type for ${table}.${column}`);
                    }
                    await client.query(`ALTER TABLE ${table} ALTER COLUMN ${column} TYPE TIMESTAMPTZ USING ${column} AT TIME ZONE '${zone}'`);
                }
            }
            await client.query('COMMIT');
        } catch (error) {
            await client.query('ROLLBACK');
            throw error;
        } finally {
            client.release();
        }
    })().then(() => pool.end()).catch(error => {
        console.error('Timestamp migration failed:', error.message);
        pool.end().finally(() => { process.exitCode = 1; });
    });
}
