const express = require("express");
const router = express.Router();
const crypto = require("crypto");
const pool = require("../db/db");
const asyncHandler = require("../utils/asyncHandler");
const ApiError = require("../utils/apiError");
const ApiResponse = require("../utils/apiResponse");
const deviceAuthRoutes = require("./deviceAuth");
const { verifyGuardDevice } = require("../middleware/guardDeviceAuth");
const { deviceLimiter } = require('../middleware/rateLimiter');
const { publishPending, currentCursor, changesSince } = require('../utils/outpassSyncFeed');

// Mount device activation and verification endpoints (public to allow device pairing)
router.use("/device", deviceAuthRoutes);

// Protect all subsequent guard endpoints with device hardware verification
router.use(verifyGuardDevice);
router.use((req, res, next) => {
    if (req.path.startsWith('/hostel-')) return next();
    if (req.guardDevice?.guard_type && req.guardDevice.guard_type !== 'MAIN_GATE') {
        return next(new ApiError(403, 'Access denied: Main Gate terminal required for this endpoint.'));
    }
    return deviceLimiter(req, res, next);
});

/*
=================================================
GUARD MONITOR
GET /api/guard/monitor
=================================================
*/
router.get(
    "/monitor",
    asyncHandler(async (req, res) => {
        const { cursor } = req.query;

        let query = `
            SELECT 
                o.*, 
                o.outp_status AS status,
                s.name AS name, 
                s.roll_no AS roll_no, 
                s.department AS department,
                s.phone AS phone, 
                s.hostel AS hostel,
                r.room_number AS room,
                r.room_number AS room_no,
                s.parent_number AS parent_contact,
                s.degree_type AS degree_type
            FROM outpass o 
            JOIN students s ON o.student_id = s.id
            LEFT JOIN room r ON r.id = s.physical_room_id
            WHERE 1=1
        `;

        const params = [];

        await publishPending();
        if (cursor !== undefined) {
            if (!/^\d+$/.test(String(cursor))) throw new ApiError(400, 'Invalid sync cursor');
            const { events, hasMore } = await changesSince(cursor);
            const ids = [...new Set(events.map(event => event.outpass_id))];
            const rows = ids.length
                ? (await pool.query(`${query} AND o.id = ANY($1::text[])`, [ids])).rows
                : [];
            const byId = new Map(rows.map(row => [row.id, row]));
            const changes = events.map(event => byId.get(event.outpass_id) || {
                id: event.outpass_id, outp_status: 'Deleted', is_active: false
            });
            return res.status(200).json(new ApiResponse(200, {
                data: changes, delta: true, has_more: hasMore,
                sync_cursor: events.at(-1)?.seq || cursor
            }, 'Outpass changes fetched successfully'));
        }

        const syncCursor = /^\d+$/.test(String(req.query.snapshot_cursor || ''))
            ? req.query.snapshot_cursor : await currentCursor();

        // Full initial sync mode
        query += ` AND o.outp_status = 'Approved' AND o.is_active = true
                   AND o.id > $1::text ORDER BY o.id ASC LIMIT 251`;

        const result = await pool.query(query, [String(req.query.page_after || '')]);
        const page = result.rows.slice(0, 250);

        return res.status(200).json(
            new ApiResponse(
                200,
                {
                    data: page,
                    sync_cursor: syncCursor,
                    has_more: result.rows.length > 250,
                    next_page: page.at(-1)?.id || null,
                    server_time: new Date().toISOString()
                },
                "Guard monitor data fetched successfully"
            )
        );
    })
);

/*
=================================================
REAL-TIME RECORD ENTRY / EXIT
POST /api/guard/record-entry
=================================================
*/
router.post(
    "/record-entry",
    asyncHandler(async (req, res) => {
        const { outpass_id, action, gate } = req.body;
        const guardId = req.guardDevice?.id || req.user?.id || null;

        if (!outpass_id || !action) {
            throw new ApiError(400, "outpass_id and action ('exit' or 'enter') are required");
        }

        if (action !== "exit" && action !== "enter") {
            throw new ApiError(400, "Invalid action: must be 'exit' or 'enter'");
        }

        const client = await pool.connect();

        try {
            await client.query("BEGIN");

            const outpassRes = await client.query(
                `SELECT o.*, s.name, s.roll_no
                 FROM outpass o
                 JOIN students s ON o.student_id = s.id
                 WHERE o.id = $1
                 FOR UPDATE OF o;`,
                [outpass_id]
            );

            if (outpassRes.rows.length === 0) {
                throw new ApiError(404, "Outpass not found");
            }

            const outpass = outpassRes.rows[0];

            if (action === "exit") {
                if (outpass.outp_status !== "Approved" || !outpass.is_active ||
                    /* [HOSTEL GUARD DISABLED] outpass.hostel_std_status !== "Out" || */
                    new Date(outpass.departure_datetime) > new Date() ||
                    new Date(outpass.arrival_datetime) < new Date()) {
                    throw new ApiError(409, "Outpass is not valid for campus exit");
                }

                if (outpass.std_status === "Out") {
                    throw new ApiError(400, "Student is already recorded as outside campus");
                }

                await client.query(
                    `INSERT INTO visit_log (outpass_id, student_id, gate, exit_guard_id, actual_departure)
                     VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP);`,
                    [outpass.id, outpass.student_id, gate || "Main Gate", guardId]
                );

                await client.query(
                    `UPDATE outpass
                     SET std_status = 'Out', hostel_std_status = 'Out', updated_at = CURRENT_TIMESTAMP
                     WHERE id = $1;`,
                    [outpass.id]
                );

                await client.query(
                    `INSERT INTO guard_action_log (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, 'exit', $3, $4, $5, CURRENT_TIMESTAMP);`,
                    [crypto.randomUUID(), outpass.id, gate || req.guardDevice?.gate || "Main Gate", "Gate exit recorded", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            student_name: outpass.name,
                            roll_no: outpass.roll_no,
                            status: "Out"
                        },
                        "Exit recorded successfully"
                    )
                );
            }

            if (action === "enter") {
                if (outpass.std_status !== "Out") {
                    throw new ApiError(400, "Student is not recorded as outside campus");
                }

                await client.query(
                    `UPDATE visit_log
                     SET actual_arrival = CURRENT_TIMESTAMP,
                         entry_guard_id = $1,
                         updated_at = CURRENT_TIMESTAMP
                     WHERE id = (
                         SELECT id
                         FROM visit_log
                         WHERE outpass_id = $2 AND actual_arrival IS NULL
                         ORDER BY created_at DESC
                         LIMIT 1
                     );`,
                    [guardId, outpass.id]
                );

                await client.query(
                    `UPDATE outpass
                     SET std_status = 'In', hostel_std_status = 'In', is_active = false, updated_at = CURRENT_TIMESTAMP
                     /* [HOSTEL GUARD DISABLED] is_active = CASE WHEN hostel_std_status = 'In' THEN false ELSE true END */
                     WHERE id = $1;`,
                    [outpass.id]
                );

                await client.query(
                    `INSERT INTO guard_action_log (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, 'enter', $3, $4, $5, CURRENT_TIMESTAMP);`,
                    [crypto.randomUUID(), outpass.id, gate || req.guardDevice?.gate || "Main Gate", "Gate entry recorded", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            student_name: outpass.name,
                            roll_no: outpass.roll_no,
                            status: "In"
                        },
                        "Entry recorded successfully"
                    )
                );
            }
        } catch (error) {
            await client.query("ROLLBACK");
            throw error;
        } finally {
            client.release();
        }
    })
);

/*
=================================================
AUTOMATIC BARCODE / QR SCAN ENTRY & EXIT
POST /api/guard/scan
=================================================
*/
router.post(
    "/scan",
    asyncHandler(async (req, res) => {
        let { outpass_id, gate, remark, action } = req.body;
        const guardId = req.guardDevice?.id || req.user?.id || null;

        if (!outpass_id) {
            throw new ApiError(400, "outpass_id (UUID) is required");
        }

        // Clean outpass_id in case scanner includes whitespace/newlines
        outpass_id = String(outpass_id).trim();

        const client = await pool.connect();

        try {
            await client.query("BEGIN");

            const outpassRes = await client.query(
                `SELECT 
                    o.*, 
                    s.name AS student_name, 
                    s.roll_no, 
                    s.phone, 
                    s.hostel, 
                    s.department,
                    r.room_number AS room
                 FROM outpass o
                 JOIN students s ON o.student_id = s.id
                 LEFT JOIN room r ON r.id = s.physical_room_id
                 WHERE o.id = $1
                 FOR UPDATE OF o;`,
                [outpass_id]
            );

            if (outpassRes.rows.length === 0) {
                throw new ApiError(404, "Invalid Outpass: No record found with this ID / Barcode");
            }

            const outpass = outpassRes.rows[0];

            if (outpass.outp_status !== "Approved") {
                throw new ApiError(400, `Outpass cannot be scanned. Current approval status: ${outpass.outp_status}`);
            }

            // Determine target action: if not explicitly specified ('exit' | 'enter'), toggle automatically
            let targetAction = action;
            if (!targetAction || targetAction === "auto") {
                targetAction = (outpass.std_status === "Out") ? "enter" : "exit";
            }

            if (targetAction === "exit") {
                if (!outpass.is_active || /* [HOSTEL GUARD DISABLED] outpass.hostel_std_status !== "Out" || */
                    new Date(outpass.departure_datetime) > new Date() ||
                    new Date(outpass.arrival_datetime) < new Date()) {
                    throw new ApiError(409, "Outpass is not valid for campus exit");
                }
                if (outpass.std_status === "Out") {
                    throw new ApiError(400, `Student ${outpass.student_name} (${outpass.roll_no}) is already recorded as OUTSIDE campus`);
                }

                await client.query(
                    `INSERT INTO visit_log (outpass_id, student_id, gate, exit_guard_id, actual_departure)
                     VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP);`,
                    [outpass.id, outpass.student_id, gate || "Main Gate", guardId]
                );

                await client.query(
                    `UPDATE outpass
                     SET std_status = 'Out', hostel_std_status = 'Out', updated_at = CURRENT_TIMESTAMP
                     WHERE id = $1;`,
                    [outpass.id]
                );

                const actionLogId = crypto.randomUUID();
                await client.query(
                    `INSERT INTO guard_action_log (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
                     ON CONFLICT (id) DO NOTHING;`,
                    [actionLogId, outpass.id, "exit", gate || "Main Gate", remark || "Scanned at gate (EXIT)", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            action: "EXIT",
                            outpass_id: outpass.id,
                            student_name: outpass.student_name,
                            roll_no: outpass.roll_no,
                            hostel: outpass.hostel,
                            room: outpass.room,
                            department: outpass.department,
                            phone: outpass.phone,
                            outpass_type: outpass.outpass_type,
                            place_of_visit: outpass.place_of_visit,
                            purpose: outpass.purpose,
                            status: "Out",
                            departure_time: new Date().toISOString()
                        },
                        `EXIT recorded for ${outpass.student_name} (${outpass.roll_no})`
                    )
                );
            } else if (targetAction === "enter") {
                if (outpass.std_status !== "Out") {
                    throw new ApiError(400, `Student ${outpass.student_name} (${outpass.roll_no}) is already recorded as INSIDE campus`);
                }

                await client.query(
                    `UPDATE visit_log
                     SET actual_arrival = CURRENT_TIMESTAMP,
                         entry_guard_id = $1,
                         updated_at = CURRENT_TIMESTAMP
                     WHERE id = (
                         SELECT id
                         FROM visit_log
                         WHERE outpass_id = $2 AND actual_arrival IS NULL
                         ORDER BY created_at DESC
                         LIMIT 1
                     );`,
                    [guardId, outpass.id]
                );

                await client.query(
                    `UPDATE outpass
                     SET std_status = 'In', hostel_std_status = 'In', is_active = false, updated_at = CURRENT_TIMESTAMP
                     /* [HOSTEL GUARD DISABLED] is_active = CASE WHEN hostel_std_status = 'In' THEN false ELSE true END */
                     WHERE id = $1;`,
                    [outpass.id]
                );

                const actionLogId = crypto.randomUUID();
                await client.query(
                    `INSERT INTO guard_action_log (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
                     ON CONFLICT (id) DO NOTHING;`,
                    [actionLogId, outpass.id, "enter", gate || "Main Gate", remark || "Scanned at gate (RETURN)", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            action: "RETURN",
                            outpass_id: outpass.id,
                            student_name: outpass.student_name,
                            roll_no: outpass.roll_no,
                            hostel: outpass.hostel,
                            room: outpass.room,
                            department: outpass.department,
                            phone: outpass.phone,
                            outpass_type: outpass.outpass_type,
                            place_of_visit: outpass.place_of_visit,
                            purpose: outpass.purpose,
                            status: "In",
                            arrival_time: new Date().toISOString()
                        },
                        `RETURN recorded for ${outpass.student_name} (${outpass.roll_no})`
                    )
                );
            } else {
                throw new ApiError(400, "Invalid action: must be 'exit', 'enter', or 'auto'");
            }
        } catch (error) {
            await client.query("ROLLBACK");
            throw error;
        } finally {
            client.release();
        }
    })
);

/*
=================================================
OFFLINE GUARD LOGS SYNC
POST /api/guard/sync-logs
=================================================
*/
router.post(
    "/sync-logs",
    asyncHandler(async (req, res) => {
        const { logs } = req.body;

        if (!Array.isArray(logs) || logs.length === 0) {
            throw new ApiError(400, "logs array is required");
        }

        if (logs.length > 500) {
            throw new ApiError(400, "Maximum 500 logs allowed per sync request");
        }

        // Sort chronologically by timestamp so exits process before entries
        const sortedLogs = [...logs].sort((a, b) => {
            const timeA = new Date(a.timestamp || a.actioned_at || 0).getTime();
            const timeB = new Date(b.timestamp || b.actioned_at || 0).getTime();
            return timeA - timeB;
        });

        const synced_ids = [];
        const failed_ids = [];
        const conflicts = [];
        const reject = (id, reason, serverStatus = null) => {
            failed_ids.push(id);
            conflicts.push({ id, reason, server_status: serverStatus });
        };
        const guardId = req.guardDevice?.id || req.user?.id || null;

        const client = await pool.connect();

        try {
            for (const log of sortedLogs) {
                const { id, outpass_id, action, gate, remark, timestamp } = log;

                if (!id || !outpass_id || !action) {
                    reject(id || "unknown", "INVALID_LOG");
                    continue;
                }

                const actionedAt = timestamp ? new Date(timestamp) : new Date();
                if (isNaN(actionedAt.getTime()) || actionedAt.getTime() > Date.now() + 5 * 60 * 1000) {
                    reject(id, "INVALID_TIMESTAMP");
                    continue;
                }

                try {
                    await client.query("BEGIN");

                    const claim = await client.query(
                        `INSERT INTO guard_action_log (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)
                         ON CONFLICT (id) DO NOTHING RETURNING id;`,
                        [id, outpass_id, action, gate || "Main Gate", remark || "", guardId, actionedAt]
                    );
                    if (claim.rowCount === 0) {
                        const original = await client.query('SELECT outpass_id, action, guard_id FROM guard_action_log WHERE id = $1', [id]);
                        await client.query('ROLLBACK');
                        const same = original.rows[0] && original.rows[0].outpass_id === outpass_id &&
                            original.rows[0].action === action && original.rows[0].guard_id === guardId;
                        if (same) synced_ids.push(id);
                        else reject(id, "EVENT_ID_CONFLICT");
                        continue;
                    }

                    const outpassRes = await client.query(
                        `SELECT id, student_id, outp_status, std_status, hostel_std_status,
                                is_active, departure_datetime, arrival_datetime
                         FROM outpass
                         WHERE id = $1
                         FOR UPDATE;`,
                        [outpass_id]
                    );

                    if (outpassRes.rows.length === 0) {
                        await client.query("ROLLBACK");
                        reject(id, "OUTPASS_NOT_FOUND");
                        continue;
                    }

                    const outpass = outpassRes.rows[0];

                    if (action === "exit") {
                        if (outpass.std_status === "In" && outpass.outp_status === "Approved" &&
                            outpass.is_active && /* [HOSTEL GUARD DISABLED] outpass.hostel_std_status === "Out" && */
                            actionedAt >= new Date(outpass.departure_datetime) &&
                            actionedAt <= new Date(outpass.arrival_datetime)) {
                            await client.query(
                                `INSERT INTO visit_log (outpass_id, student_id, gate, exit_guard_id, actual_departure)
                                 VALUES ($1, $2, $3, $4, $5);`,
                                [outpass_id, outpass.student_id, gate || "Main Gate", guardId, actionedAt]
                            );

                                await client.query(
                                    `UPDATE outpass
                                     SET std_status = 'Out', hostel_std_status = 'Out', updated_at = CURRENT_TIMESTAMP
                                     WHERE id = $1;`,
                                    [outpass_id]
                                );
                        } else {
                            await client.query("ROLLBACK");
                            reject(id, "STATE_CONFLICT", outpass.std_status);
                            continue;
                        }
                    } else if (action === "enter") {
                        if (outpass.std_status === "Out") {
                            await client.query(
                                `UPDATE visit_log
                                 SET actual_arrival = $1, entry_guard_id = $2, updated_at = CURRENT_TIMESTAMP
                                 WHERE outpass_id = $3 AND actual_arrival IS NULL;`,
                                [actionedAt, guardId, outpass_id]
                            );

                            await client.query(
                                `UPDATE outpass
                                 SET std_status = 'In', hostel_std_status = 'In', is_active = false, updated_at = CURRENT_TIMESTAMP
                                 /* [HOSTEL GUARD DISABLED] is_active = CASE WHEN hostel_std_status = 'In' THEN false ELSE true END */
                                 WHERE id = $1;`,
                                [outpass_id]
                            );
                        } else {
                            await client.query("ROLLBACK");
                            reject(id, "STATE_CONFLICT", outpass.std_status);
                            continue;
                        }
                    } else {
                        await client.query("ROLLBACK");
                        reject(id, "INVALID_ACTION");
                        continue;
                    }

                    await client.query("COMMIT");
                    synced_ids.push(id);
                } catch (err) {
                    try {
                        await client.query("ROLLBACK");
                    } catch (e) {}
                    reject(id, "PROCESSING_ERROR");
                }
            }
        } finally {
            client.release();
        }

        return res.status(200).json(
            new ApiResponse(
                200,
                { synced_ids, failed_ids, conflicts },
                `Synced ${synced_ids.length} log(s), failed ${failed_ids.length}`
            )
        );
    })
);

/*
=================================================
DAY SCHOLAR MANAGEMENT
=================================================
*/

// GET all day scholars
router.get(
    "/dayscholar",
    asyncHandler(async (req, res) => {
        const scholars = await pool.query(
            `SELECT ds.*,
                    (SELECT dsl.direction
                     FROM day_scholar_log dsl
                     WHERE dsl.day_scholar_id = ds.id
                     ORDER BY dsl.timestamp DESC
                     LIMIT 1) AS last_direction
             FROM day_scholar ds
             ORDER BY ds.name ASC
             LIMIT 1000;`
        );
        return res.status(200).json(scholars.rows);
    })
);

// GET day scholar logs
router.get(
    "/dayscholar/logs",
    asyncHandler(async (req, res) => {
        const logs = await pool.query(`
            SELECT 
                l.*,
                ds.name AS scholar_name,
                ds.roll_no AS scholar_roll_no
            FROM day_scholar_log l
            JOIN day_scholar ds ON l.day_scholar_id = ds.id
            ORDER BY l.timestamp DESC
            LIMIT 100;
        `);
        return res.status(200).json(logs.rows);
    })
);

// POST mark day scholar ENTRY or EXIT
router.post(
    "/dayscholar/log",
    asyncHandler(async (req, res) => {
        const { scholar_id, direction } = req.body;

        if (!scholar_id || !direction || !["ENTRY", "EXIT"].includes(direction)) {
            throw new ApiError(400, "Invalid request data. direction must be ENTRY or EXIT.");
        }

        const gateName = req.guardDevice?.gate || "Main Gate";
        const id = crypto.randomUUID();
        const newLog = await pool.query(
            `INSERT INTO day_scholar_log (id, day_scholar_id, direction, gate)
             SELECT $1, ds.id, $3, $4 FROM day_scholar ds
             JOIN students s ON s.id = ds.student_id
             WHERE ds.id = $2 AND s.residency_type = 'DAY_SCHOLAR'
             RETURNING *;`,
            [id, scholar_id, direction, gateName]
        );
        if (newLog.rowCount !== 1) throw new ApiError(403, "Student is not registered as an eligible day scholar");

        return res.status(201).json(newLog.rows[0]);
    })
);

// POST add a new day scholar
router.post(
    "/dayscholar",
    asyncHandler(async (req, res) => {
        const { name, roll_no, degree_type, phone } = req.body;

        if (!name || !roll_no) {
            throw new ApiError(400, "Name and roll_no are required");
        }

        const student = await pool.query(
            `SELECT id, name, degree_type FROM students WHERE roll_no = $1 AND residency_type = 'DAY_SCHOLAR' LIMIT 1;`,
            [roll_no]
        );

        if (student.rowCount === 0) {
            throw new ApiError(403, "Student is not designated as a day scholar");
        }

        const canonicalStudent = student.rows[0];
        if (degree_type && degree_type !== canonicalStudent.degree_type) {
            throw new ApiError(400, "degree_type does not match the student record");
        }

        try {
            const newScholar = await pool.query(
                `INSERT INTO day_scholar (name, roll_no, degree_type, phone, student_id)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING *;`,
                [canonicalStudent.name, roll_no, canonicalStudent.degree_type, phone, canonicalStudent.id]
            );

            return res.status(201).json(newScholar.rows[0]);
        } catch (err) {
            if (err.code === "23505") {
                throw new ApiError(409, "Roll number already exists");
            }
            throw err;
        }
    })
);

module.exports = router;
