const fs = require('fs');
const path = require('path');
const pool = require('./db');

async function migrate() {
    const sql = fs.readFileSync(path.join(__dirname, 'sync-feed.sql'), 'utf8');
    await pool.query(sql);
}

if (require.main === module) {
    migrate().then(() => pool.end()).catch(error => {
        console.error('Sync-feed migration failed:', error.message);
        pool.end().finally(() => { process.exitCode = 1; });
    });
}

module.exports = migrate;
