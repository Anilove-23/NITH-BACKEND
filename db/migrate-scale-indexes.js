/**
 * hostel-backend/db/migrate-scale-indexes.js
 *
 * Adds high-performance composite indexes to support 10,000+ users on peak days.
 * Eliminates sequential table scans during:
 *  - Guard 30s delta syncs
 *  - Authority pending outpass monitoring
 *  - Student outpass duplicate checking
 *  - Guard scanning gate verifications
 */

const pool = require("./db");
const logger = require("../utils/logger");

async function migrateScaleIndexes() {
    const client = await pool.connect();
    try {
        console.log("Applying high-concurrency database indexes...");

        const queries = [
            // 1. Authority pending dashboard & monitor queries
            `CREATE INDEX IF NOT EXISTS idx_outpass_status_active 
             ON outpass (outp_status, is_active, created_at DESC);`,

            // 2. Guard Terminal delta syncs (polled every 30s)
            `CREATE INDEX IF NOT EXISTS idx_outpass_sync_timestamps 
             ON outpass (updated_at ASC, created_at ASC);`,

            // 3. Duplicate outpass check on application
            `CREATE INDEX IF NOT EXISTS idx_outpass_student_active_check 
             ON outpass (student_id, is_active, outp_status);`,

            // 4. Student lookups by hostel (Authority filtering)
            `CREATE INDEX IF NOT EXISTS idx_students_hostel 
             ON students (hostel);`,

            // 5. Active visits awaiting campus return
            `CREATE INDEX IF NOT EXISTS idx_visit_log_arrival_null 
             ON visit_log (outpass_id) WHERE actual_arrival IS NULL;`,

            // 6. Fast guard terminal authorization checks
            `CREATE INDEX IF NOT EXISTS idx_guard_devices_status 
             ON guard_devices (status, id);`
        ];

        for (const query of queries) {
            await client.query(query);
        }

        console.log("✅ All scale indexes applied successfully!");
    } catch (err) {
        console.error("❌ Error applying scale indexes:", err.message);
        throw err;
    } finally {
        client.release();
    }
}

if (require.main === module) {
    migrateScaleIndexes()
        .then(() => process.exit(0))
        .catch(() => process.exit(1));
}

module.exports = { migrateScaleIndexes };
