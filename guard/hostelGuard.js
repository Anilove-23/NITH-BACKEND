const express = require("express");
const crypto = require("crypto");
const router = express.Router();
const pool = require("../db/db");
const asyncHandler = require("../utils/asyncHandler");
const ApiError = require("../utils/apiError");
const ApiResponse = require("../utils/apiResponse");
const { verifyGuardDevice } = require("../middleware/guardDeviceAuth");
const { deviceLimiter } = require('../middleware/rateLimiter');
const { publishPending, currentCursor, changesSince } = require('../utils/outpassSyncFeed');

// All subsequent hostel guard endpoints require device verification
router.use(verifyGuardDevice);
router.use((req, res, next) => {
    if (!req.path.startsWith('/hostel-')) return next();
    if (req.guardDevice?.guard_type !== 'HOSTEL_GATE' || !req.guardDevice?.hostel_id) {
        return next(new ApiError(403, "This device is not configured as a Hostel Gate terminal for an assigned hostel."));
    }
    return deviceLimiter(req, res, next);
});

/*
=================================================
HOSTEL GUARD MONITOR
GET /api/guard/hostel-monitor
Returns approved active outpasses for the hostel this device guards.
Supports delta sync via ?updated_since=
=================================================
*/
router.get(
    "/hostel-monitor",
    asyncHandler(async (req, res) => {
        const { cursor } = req.query;
        const device = req.guardDevice;

        // Hostel guard must have a hostel_id bound to their device
        const hostelId = device.hostel_id;
        if (!hostelId) {
            throw new ApiError(403, "This device is not assigned to any hostel. Please contact Chief Warden.");
        }

        let query = `
            SELECT
                o.*,
                o.outp_status  AS status,
                o.hostel_std_status,
                o.arrival_datetime AS return_by,
                s.name         AS name,
                s.roll_no      AS roll_no,
                s.department   AS department,
                s.phone        AS phone,
                s.hostel       AS hostel,
                s.hostel_id    AS hostel_id,
                COALESCE(
                    s.current_year,
                    CASE
                        WHEN s.roll_no IS NOT NULL
                             AND s.roll_no ~ '^[0-9]{2}[A-Za-z]'
                        THEN GREATEST(1,
                            EXTRACT(YEAR FROM NOW())::int
                            - (2000 + SUBSTRING(s.roll_no FROM 1 FOR 2)::int)
                            + 1
                        )
                        ELSE NULL
                    END
                ) AS current_year,
                s.degree_type  AS degree_type,
                r.room_number  AS room,
                r.room_number  AS room_no,
                s.parent_number AS parent_contact,
                EXISTS (
                    SELECT 1 FROM hostel_visit_log hvl
                    WHERE hvl.outpass_id = o.id AND hvl.auto_exit = true
                ) AS _auto_exit_hostel
            FROM outpass o
            JOIN students s ON o.student_id = s.id
            LEFT JOIN room r ON r.id = s.physical_room_id
            WHERE s.hostel_id = $1
        `;

        const params = [hostelId];

        await publishPending();
        if (cursor !== undefined) {
            if (!/^\d+$/.test(String(cursor))) throw new ApiError(400, 'Invalid sync cursor');
            const { events, hasMore } = await changesSince(cursor, hostelId);
            const ids = [...new Set(events.map(event => event.outpass_id))];
            const rows = ids.length
                ? (await pool.query(`${query} AND o.id = ANY($2::text[])`, [hostelId, ids])).rows
                : [];
            const byId = new Map(rows.map(row => [row.id, row]));
            const changes = events.map(event => byId.get(event.outpass_id) || {
                id: event.outpass_id, outp_status: 'Deleted', is_active: false
            });
            return res.status(200).json(new ApiResponse(200, {
                data: changes, delta: true, has_more: hasMore,
                sync_cursor: events.at(-1)?.seq || cursor
            }, 'Hostel outpass changes fetched successfully'));
        }

        const syncCursor = /^\d+$/.test(String(req.query.snapshot_cursor || ''))
            ? req.query.snapshot_cursor : await currentCursor();

        // Full sync: only Approved + active outpasses
        query += ` AND o.outp_status = 'Approved' AND o.is_active = true
                   AND o.id > $2::text ORDER BY o.id ASC LIMIT 251`;
        const result = await pool.query(query, [hostelId, String(req.query.page_after || '')]);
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
                "Hostel guard monitor data fetched successfully"
            )
        );
    })
);

/*
=================================================
HOSTEL REAL-TIME RECORD ENTRY / EXIT
POST /api/guard/hostel-record-entry
action: 'hostel_exit' | 'hostel_enter'

Business rules:
  hostel_exit:
    - 1st year (current_year = 1): always required
    - 2nd+ year: skip allowed if hostel_std_status already 'Out' at outpass creation
                 (auto_exit was set on hostel_visit_log)
    - Cannot exit if already Out
  hostel_enter:
    - Always required for ALL students regardless of year
    - On hostel_enter: if outpass std_status is still 'In' (student never went
      through main gate — e.g. short local trip), mark outpass complete
=================================================
*/
router.post(
    "/hostel-record-entry",
    asyncHandler(async (req, res) => {
        const { outpass_id, action, remark } = req.body;
        const device = req.guardDevice;
        const guardId = device.id;

        if (!outpass_id || !action) {
            throw new ApiError(400, "outpass_id and action ('hostel_exit' or 'hostel_enter') are required");
        }

        if (action !== "hostel_exit" && action !== "hostel_enter") {
            throw new ApiError(400, "Invalid action: must be 'hostel_exit' or 'hostel_enter'");
        }

        const client = await pool.connect();

        try {
            await client.query("BEGIN");

            // Fetch outpass + student with year info
            const outpassRes = await client.query(
                `SELECT
                    o.*,
                    s.name,
                    s.roll_no,
                    s.current_year,
                    s.hostel_id AS student_hostel_id
                 FROM outpass o
                 JOIN students s ON o.student_id = s.id
                 WHERE o.id = $1
                 FOR UPDATE;`,
                [outpass_id]
            );

            if (outpassRes.rows.length === 0) {
                throw new ApiError(404, "Outpass not found");
            }

            const outpass = outpassRes.rows[0];
            const isFirstYear = outpass.current_year === 1;

            // Guard should only manage students in their hostel
            if (device.hostel_id && outpass.student_hostel_id && device.hostel_id !== outpass.student_hostel_id) {
                throw new ApiError(403, "This student does not belong to your assigned hostel.");
            }

            if (outpass.outp_status !== "Approved") {
                throw new ApiError(400, "Outpass is not approved");
            }

            // ─── HOSTEL EXIT ───────────────────────────────────────────────────
            if (action === "hostel_exit") {
                if (!outpass.is_active || new Date(outpass.departure_datetime) > new Date() ||
                    new Date(outpass.arrival_datetime) < new Date()) {
                    throw new ApiError(409, "Outpass is not valid for hostel exit");
                }
                if (outpass.hostel_std_status === "Out") {
                    throw new ApiError(400, "Student is already recorded as outside hostel");
                }

                // Create hostel_visit_log row with exit time
                await client.query(
                    `INSERT INTO hostel_visit_log
                        (outpass_id, student_id, hostel_id, hostel_exit_time, exit_guard_id, remark, auto_exit)
                     VALUES ($1, $2, $3, CURRENT_TIMESTAMP, $4, $5, false);`,
                    [outpass.id, outpass.student_id, device.hostel_id, guardId, remark || ""]
                );

                // Update hostel_std_status
                await client.query(
                    `UPDATE outpass
                     SET hostel_std_status = 'Out', updated_at = CURRENT_TIMESTAMP
                     WHERE id = $1;`,
                    [outpass.id]
                );

                await client.query(
                    `INSERT INTO hostel_guard_action_log
                        (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, 'hostel_exit', $3, $4, $5, CURRENT_TIMESTAMP);`,
                    [crypto.randomUUID(), outpass.id, device.gate || "Hostel Gate", remark || "", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            student_name: outpass.name,
                            roll_no: outpass.roll_no,
                            hostel_status: "Out",
                            is_first_year: isFirstYear
                        },
                        "Hostel exit recorded successfully"
                    )
                );
            }

            // ─── HOSTEL ENTER ──────────────────────────────────────────────────
            if (action === "hostel_enter") {
                if (outpass.hostel_std_status !== "Out") {
                    throw new ApiError(400, "Student is not recorded as outside hostel");
                }

                // Update existing hostel_visit_log with entry time
                await client.query(
                    `UPDATE hostel_visit_log
                     SET hostel_entry_time = CURRENT_TIMESTAMP,
                         entry_guard_id = $1,
                         updated_at = CURRENT_TIMESTAMP
                     WHERE id = (
                         SELECT id FROM hostel_visit_log
                         WHERE outpass_id = $2
                         ORDER BY created_at DESC
                         LIMIT 1
                     );`,
                    [guardId, outpass.id]
                );

                // Update hostel status back to In
                await client.query(
                    `UPDATE outpass
                     SET hostel_std_status = 'In', updated_at = CURRENT_TIMESTAMP
                     WHERE id = $1;`,
                    [outpass.id]
                );

                // If student also never left campus (std_status still 'In'),
                // the outpass journey is fully complete — close it.
                if (outpass.std_status === "In") {
                    await client.query(
                        `UPDATE outpass
                         SET is_active = false, updated_at = CURRENT_TIMESTAMP
                         WHERE id = $1;`,
                        [outpass.id]
                    );
                }

                await client.query(
                    `INSERT INTO hostel_guard_action_log
                        (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                     VALUES ($1, $2, 'hostel_enter', $3, $4, $5, CURRENT_TIMESTAMP);`,
                    [crypto.randomUUID(), outpass.id, device.gate || "Hostel Gate", remark || "", guardId]
                );

                await client.query("COMMIT");

                return res.status(200).json(
                    new ApiResponse(
                        200,
                        {
                            student_name: outpass.name,
                            roll_no: outpass.roll_no,
                            hostel_status: "In",
                            outpass_closed: outpass.std_status === "In",
                            is_first_year: isFirstYear
                        },
                        "Hostel entry recorded successfully"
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
OFFLINE HOSTEL GUARD LOGS SYNC
POST /api/guard/hostel-sync-logs
=================================================
*/
router.post(
    "/hostel-sync-logs",
    asyncHandler(async (req, res) => {
        const { logs } = req.body;
        const device = req.guardDevice;
        const guardId = device.id;

        if (!Array.isArray(logs) || logs.length === 0) {
            throw new ApiError(400, "logs array is required");
        }

        if (logs.length > 500) {
            throw new ApiError(400, "Maximum 500 logs allowed per sync request");
        }

        // Sort chronologically — hostel_exit before hostel_enter
        const sortedLogs = [...logs].sort((a, b) => {
            return new Date(a.timestamp || 0).getTime() - new Date(b.timestamp || 0).getTime();
        });

        const synced_ids = [];
        const failed_ids = [];
        const conflicts = [];
        const reject = (id, reason, serverStatus = null) => {
            failed_ids.push(id);
            conflicts.push({ id, reason, server_status: serverStatus });
        };

        const client = await pool.connect();

        try {
            // Batch pre-fetch all already processed log IDs in a single query
            for (const log of sortedLogs) {
                const { id, outpass_id, action, remark, timestamp } = log;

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
                        `INSERT INTO hostel_guard_action_log
                            (id, outpass_id, action, gate, remark, guard_id, actioned_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)
                         ON CONFLICT (id) DO NOTHING RETURNING id;`,
                        [id, outpass_id, action, device.gate || "Hostel Gate", remark || "", guardId, actionedAt]
                    );
                    if (claim.rowCount === 0) {
                        const original = await client.query('SELECT outpass_id, action, guard_id FROM hostel_guard_action_log WHERE id = $1', [id]);
                        await client.query('ROLLBACK');
                        const same = original.rows[0] && original.rows[0].outpass_id === outpass_id &&
                            original.rows[0].action === action && original.rows[0].guard_id === guardId;
                        if (same) synced_ids.push(id);
                        else reject(id, "EVENT_ID_CONFLICT");
                        continue;
                    }

                    const outpassRes = await client.query(
                        `SELECT o.id, o.student_id, o.outp_status, o.hostel_std_status, o.std_status,
                                o.is_active, o.departure_datetime, o.arrival_datetime,
                                s.current_year, s.hostel_id AS student_hostel_id
                         FROM outpass o
                         JOIN students s ON o.student_id = s.id
                         WHERE o.id = $1
                         FOR UPDATE;`,
                        [outpass_id]
                    );

                    if (outpassRes.rows.length === 0) {
                        await client.query("ROLLBACK");
                        reject(id, "OUTPASS_NOT_FOUND");
                        continue;
                    }

                    const outpass = outpassRes.rows[0];

                    if (device.hostel_id && outpass.student_hostel_id && device.hostel_id !== outpass.student_hostel_id) {
                        await client.query("ROLLBACK");
                        reject(id, "HOSTEL_MISMATCH");
                        continue;
                    }

                    if (action === "hostel_exit") {
                        if (outpass.hostel_std_status === "In" && outpass.outp_status === "Approved" &&
                            outpass.is_active && actionedAt >= new Date(outpass.departure_datetime) &&
                            actionedAt <= new Date(outpass.arrival_datetime)) {
                            await client.query(
                                `INSERT INTO hostel_visit_log
                                    (outpass_id, student_id, hostel_id, hostel_exit_time, exit_guard_id, remark, auto_exit)
                                 VALUES ($1, $2, $3, $4, $5, $6, false)
                                 ON CONFLICT DO NOTHING;`,
                                [outpass_id, outpass.student_id, device.hostel_id, actionedAt, guardId, remark || ""]
                            );

                            await client.query(
                                `UPDATE outpass SET hostel_std_status = 'Out', updated_at = CURRENT_TIMESTAMP WHERE id = $1;`,
                                [outpass_id]
                            );
                        }
                        else {
                            await client.query('ROLLBACK');
                            reject(id, "STATE_CONFLICT", outpass.hostel_std_status);
                            continue;
                        }
                    } else if (action === "hostel_enter") {
                        if (outpass.hostel_std_status === "Out") {
                            await client.query(
                                `UPDATE hostel_visit_log
                                 SET hostel_entry_time = $1, entry_guard_id = $2, updated_at = CURRENT_TIMESTAMP
                                 WHERE outpass_id = $3 AND hostel_entry_time IS NULL;`,
                                [actionedAt, guardId, outpass_id]
                            );

                            await client.query(
                                `UPDATE outpass SET hostel_std_status = 'In', updated_at = CURRENT_TIMESTAMP WHERE id = $1;`,
                                [outpass_id]
                            );

                            // Close outpass if student never went through main gate
                            if (outpass.std_status === "In") {
                                await client.query(
                                    `UPDATE outpass SET is_active = false, updated_at = CURRENT_TIMESTAMP WHERE id = $1;`,
                                    [outpass_id]
                                );
                            }
                        }
                        else {
                            await client.query('ROLLBACK');
                            reject(id, "STATE_CONFLICT", outpass.hostel_std_status);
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
                    try { await client.query("ROLLBACK"); } catch (_) {}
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
                `Synced ${synced_ids.length} hostel log(s), failed ${failed_ids.length}`
            )
        );
    })
);

module.exports = router;
