const fs = require('fs');
const path = require('path');
const pool = require('./db');

async function migrate() {
    await pool.query(fs.readFileSync(path.join(__dirname, 'email-outbox.sql'), 'utf8'));
}

if (require.main === module) {
    migrate().then(() => pool.end()).catch(error => {
        console.error('Email outbox migration failed:', error.message);
        pool.end().finally(() => { process.exitCode = 1; });
    });
}

module.exports = migrate;
