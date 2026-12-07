const pool = require('./db');

async function migrate() {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        await client.query(`ALTER TABLE students ADD COLUMN IF NOT EXISTS residency_type VARCHAR(20) NOT NULL DEFAULT 'HOSTELLER'`);
        await client.query(`DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'students_residency_type_check') THEN
                ALTER TABLE students ADD CONSTRAINT students_residency_type_check
                    CHECK (residency_type IN ('HOSTELLER', 'DAY_SCHOLAR'));
            END IF;
        END $$`);
        await client.query(`ALTER TABLE day_scholar ADD COLUMN IF NOT EXISTS student_id TEXT REFERENCES students(id) ON DELETE RESTRICT`);
        await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS day_scholar_student_id_unique ON day_scholar(student_id) WHERE student_id IS NOT NULL`);
        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

if (require.main === module) {
    migrate().then(() => pool.end()).catch(error => {
        console.error('Day-scholar eligibility migration failed:', error.message);
        pool.end().finally(() => { process.exitCode = 1; });
    });
}

module.exports = migrate;
