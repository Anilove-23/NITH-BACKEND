const express = require("express");
const router = express.Router();
const crypto = require("crypto");
const pool = require("../db/db");
const auth = require("../middleware/middleware");
const authorizeRoles = require("../middleware/authorizeRoles");
const asyncHandler = require("../utils/asyncHandler");
const ApiError = require("../utils/apiError");
const ApiResponse = require("../utils/apiResponse");
const { outpassCreateLimiter } = require('../middleware/rateLimiter');

// ─── IST Date Helper ─────────────────────────────────────────────────────────
function getISTDateParts(d) {
    if (!d || isNaN(d.getTime())) return { dateStr: "", minutes: 0 };
    const formatter = new Intl.DateTimeFormat("en-CA", {
        timeZone: "Asia/Kolkata",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23"
    });
    const parts = formatter.formatToParts(d);
    const map = {};
    for (const p of parts) {
        map[p.type] = p.value;
    }
    const dateStr = `${map.year}-${map.month}-${map.day}`;
    const minutes = (parseInt(map.hour, 10) || 0) * 60 + (parseInt(map.minute, 10) || 0);
    return { dateStr, minutes };
}

/*
=================================================
CREATE OUTPASS
POST /api/outpass/create or POST /api/outpasses/create
=================================================
*/
router.post(
    "/create",
    auth,
    outpassCreateLimiter,
    authorizeRoles("student"),
    asyncHandler(async (req, res) => {
        const {
            outpass_type,
            place_of_visit,
            purpose,
            departure_datetime,
            arrival_datetime,
            parent_contact,
            is_emergency = false
        } = req.body;

        const studentId = req.user?.id;

        if (!studentId) {
            throw new ApiError(401, "Unauthorized: Student identity missing");
        }

        if (typeof outpass_type !== "string" || !outpass_type.trim() || typeof parent_contact !== "string" || !parent_contact.trim()) {
            throw new ApiError(400, "Required fields are missing: outpass_type and parent_contact are required");
        }

        const client = await pool.connect();

        try {
            await client.query("BEGIN");

            // =================================================
            // FETCH STUDENT + HOSTEL
            // =================================================
            const studentQuery = `
                SELECT
                    s.id,
                    s.hostel_id,
                    s.hostel,
                    s.name,
                    COALESCE(s.hostel_id, h.id) AS final_hostel_id,
                    COALESCE(h.name, s.hostel) AS final_hostel_name,
                    h.local_outpass_cutoff
                FROM students s
                LEFT JOIN hostel h
                    ON s.hostel_id = h.id OR LOWER(TRIM(s.hostel)) = LOWER(TRIM(h.name))
                WHERE s.id = $1
                FOR UPDATE OF s;
            `;

            const studentResult = await client.query(studentQuery, [studentId]);

            if (studentResult.rows.length === 0) {
                throw new ApiError(401, "Student profile not found. Please log in again.");
            }

            const student = studentResult.rows[0];
            student.hostel_id = student.final_hostel_id;
            student.hostel = student.final_hostel_name;

            if (!student.hostel_id) {
                throw new ApiError(400, "Student is not assigned to any valid hostel. Please contact your hostel warden.");
            }

            // =================================================
            // NORMALIZE OUTPASS TYPE
            // =================================================
            const rawType = outpass_type.trim().toLowerCase();
            const typeMap = {
                local: "Local",
                outstation: "Outstation",
                home: "Home"
            };

            const normalizedType = typeMap[rawType];
            if (!normalizedType) {
                throw new ApiError(400, "Invalid outpass type. Must be 'Local', 'Outstation', or 'Home'");
            }

            const isLocalOutpass = normalizedType === "Local";

            // =================================================
            // VALIDATE EMERGENCY FLAG
            // =================================================
            if (typeof is_emergency !== "boolean") {
                throw new ApiError(400, "Invalid emergency flag: must be a boolean");
            }

            // =================================================
            // AUTO HANDLE LOCAL OUTPASS / VALIDATE PURPOSE
            // =================================================
            const trimmedPlace = typeof place_of_visit === "string" ? place_of_visit.trim() : "";
            const trimmedPurpose = typeof purpose === "string" ? purpose.trim() : "";

            const finalPlace = isLocalOutpass ? (trimmedPlace || "Local") : trimmedPlace;
            const finalPurpose = isLocalOutpass ? (trimmedPurpose || "Local Visit") : trimmedPurpose;

            if (!isLocalOutpass && (!finalPlace || !finalPurpose)) {
                throw new ApiError(
                    400,
                    "Place of visit and purpose are required for Home and Outstation outpasses."
                );
            }

            if (is_emergency && !trimmedPurpose) {
                throw new ApiError(400, "Purpose is required for emergency outpass.");
            }

            // =================================================
            // CHECK EXISTING ACTIVE OUTPASS (Strict Segregation)
            // =================================================
            await client.query(
                `UPDATE outpass SET is_active = false, updated_at = CURRENT_TIMESTAMP
                 WHERE student_id = $1 AND is_active = true
                   AND outp_status IN ('Pending', 'Approved')
                   AND std_status = 'In' AND hostel_std_status = 'In'
                   AND arrival_datetime < NOW()`,
                [studentId]
            );
            const existingQuery = `
                SELECT outpass_type
                FROM outpass
                WHERE
                    student_id = $1
                    AND is_active = true
                    AND outp_status IN ('Pending', 'Approved');
            `;

            const existingResult = await client.query(existingQuery, [studentId]);

            const hasLocal = existingResult.rows.some((row) => row.outpass_type === "Local");
            const hasLongTrip = existingResult.rows.some(
                (row) => row.outpass_type === "Home" || row.outpass_type === "Outstation"
            );

            if (isLocalOutpass && hasLocal) {
                throw new ApiError(400, "You already have an active Local outpass.");
            }

            if (!isLocalOutpass && hasLongTrip) {
                throw new ApiError(400, "You already have an active Home/Outstation outpass.");
            }

            // =================================================
            // DETERMINE HOSTEL STATUS (for skip logic)
            // =================================================
            // Fetch student year and current hostel status
            const studentYearRes = await client.query(
                `SELECT s.current_year,
                        COALESCE(
                            (SELECT o.hostel_std_status FROM outpass o
                             WHERE o.student_id = s.id
                               AND o.is_active = true
                               AND o.hostel_std_status = 'Out'
                             ORDER BY o.created_at DESC LIMIT 1),
                            'In'
                        ) AS current_hostel_status
                 FROM students s WHERE s.id = $1;`,
                [studentId]
            );
            const studentYear = studentYearRes.rows[0]?.current_year ?? 1;
            const currentHostelStatus = studentYearRes.rows[0]?.current_hostel_status ?? "In";
            const isFirstYear = studentYear === 1;

            // Non-first-year students who are already outside hostel: auto-skip hostel exit
            // The new outpass starts with hostel_std_status = 'Out' + auto hostel_visit_log entry
            const autoExitHostel = !isFirstYear && currentHostelStatus === "Out";


            // =================================================

            // VALIDATE DATE / TIME (Timezone Aware - Asia/Kolkata)
            // =================================================
            let departure = null;
            let arrival = null;

            if (departure_datetime) {
                if (!/(?:Z|[+-]\d{2}:\d{2})$/i.test(departure_datetime)) {
                    throw new ApiError(400, "Departure time must include a timezone offset.");
                }
                departure = new Date(departure_datetime);
                if (isNaN(departure.getTime())) {
                    throw new ApiError(400, "Invalid departure date.");
                }

                // Allow 60 minute tolerance for past timestamps and clock skew
                if (departure.getTime() < Date.now() - 1000 * 60 * 60) {
                    throw new ApiError(400, "Departure time cannot be in the past");
                }
            }

            if (arrival_datetime) {
                if (!/(?:Z|[+-]\d{2}:\d{2})$/i.test(arrival_datetime)) {
                    throw new ApiError(400, "Arrival time must include a timezone offset.");
                }
                arrival = new Date(arrival_datetime);
                if (isNaN(arrival.getTime())) {
                    throw new ApiError(400, "Invalid arrival date.");
                }

                if (departure && arrival <= departure) {
                    throw new ApiError(400, "Arrival time must be after departure time");
                }
            }

            if (!departure || !arrival) {
                throw new ApiError(400, "Departure and arrival times are required.");
            }

            if (isLocalOutpass) {
                const departureIST = getISTDateParts(departure);
                const arrivalIST = getISTDateParts(arrival);

                // Both departure and arrival must be on the same calendar day
                if (departureIST.dateStr !== arrivalIST.dateStr) {
                    throw new ApiError(400, "Local outpass departure and arrival must be on the same day.");
                }

                // LOCAL OUTPASS CUTOFF VALIDATION
                if (student.local_outpass_cutoff) {
                    const [cutoffHour, cutoffMinute] = String(student.local_outpass_cutoff)
                        .split(":")
                        .map(Number);
                    const cutoffMinutes = cutoffHour * 60 + (cutoffMinute || 0);

                    if (departureIST.minutes > cutoffMinutes && !is_emergency) {
                        throw new ApiError(
                            400,
                            `Local outpass departure cannot be after the hostel cutoff time (${student.local_outpass_cutoff}).`
                        );
                    }
                }
            }

            // =================================================
            // INSERT OUTPASS
            // =================================================
            const outpassId = crypto.randomUUID();
            const insertQuery = `
                INSERT INTO outpass (
                    id,
                    student_id,
                    outpass_type,
                    place_of_visit,
                    purpose,
                    departure_datetime,
                    arrival_datetime,
                    parent_contact.trim(),
                    outp_status,
                    std_status,
                    hostel_std_status,
                    is_active,
                    is_emergency
                )
                VALUES (
                    $1, $2, $3, $4,
                    $5, $6, $7, $8,
                    'Pending', 'In', $9, true, $10
                )
                RETURNING *, outp_status as status;
            `;

            const insertValues = [
                outpassId,
                studentId,
                normalizedType,
                finalPlace,
                finalPurpose,
                departure?.toISOString() ?? null,
                arrival?.toISOString() ?? null,
                parent_contact.trim(),
                autoExitHostel ? "Out" : "In",   // hostel_std_status
                is_emergency
            ];

            const insertResult = await client.query(insertQuery, insertValues);

            // If student was already outside hostel (non-1st-year auto-bypass),
            // create a hostel_visit_log row marking the exit as auto-generated.
            if (autoExitHostel) {
                await client.query(
                    `INSERT INTO hostel_visit_log
                        (outpass_id, student_id, hostel_id, hostel_exit_time, auto_exit, remark)
                     VALUES ($1, $2, $3, CURRENT_TIMESTAMP, true, 'Auto: student was outside hostel when outpass was created');`,
                    [outpassId, studentId, student.hostel_id]
                );
            }

            await client.query("COMMIT");

            const createdOutpass = insertResult.rows[0];

            return res.status(201).json(
                new ApiResponse(
                    201,
                    {
                        ...createdOutpass,
                        assigned_hostel: {
                            hostel_id: student.hostel_id,
                            hostel_name: student.hostel
                        },
                        auto_exit_hostel: autoExitHostel,
                        is_first_year: isFirstYear
                    },
                    autoExitHostel
                        ? `Outpass created. Hostel exit auto-recorded (you were already outside hostel).`
                        : `Outpass request sent to ${student.hostel} successfully`
                )
            );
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
GET MY OUTPASSES
GET /api/outpass/my or GET /api/outpass/me
=================================================
*/
const getMyOutpassesHandler = asyncHandler(async (req, res) => {
    const studentId = req.user?.id;

    if (!studentId) {
        throw new ApiError(401, "Unauthorized: Student login required");
    }

    const query = `
        SELECT 
            o.*,
            o.outp_status AS status,
            s.hostel,
            s.hostel_id,
            lr.latest_remark
        FROM outpass o
        JOIN students s
            ON o.student_id = s.id
        LEFT JOIN LATERAL (
            SELECT
                json_build_object(
                    'admin_id', r.admin_id,
                    'admin_role', r.admin_role,
                    'remark', r.remark,
                    'created_at', r.created_at
                ) AS latest_remark
            FROM outpass_remarks r
            WHERE r.outpass_id = o.id
            ORDER BY r.created_at DESC
            LIMIT 1
        ) lr ON true
        WHERE o.student_id = $1
        ORDER BY o.created_at DESC;
    `;

    const result = await pool.query(query, [studentId]);

    return res.status(200).json(
        new ApiResponse(200, result.rows, "Outpasses fetched successfully")
    );
});

router.get("/my", auth, authorizeRoles("student"), getMyOutpassesHandler);
router.get("/me", auth, authorizeRoles("student"), getMyOutpassesHandler);

/*
=================================================
GET ACTIVE OUTPASS
GET /api/outpass/active or GET /api/outpasses/active
=================================================
*/
router.get(
    "/active",
    auth,
    authorizeRoles("student"),
    asyncHandler(async (req, res) => {
        const studentId = req.user?.id;

        if (!studentId) {
            throw new ApiError(401, "Unauthorized: Student login required");
        }

        const query = `
            SELECT
                o.*,
                o.outp_status AS status,
                s.hostel,
                s.hostel_id,
                COALESCE(
                    json_agg(
                        json_build_object(
                            'admin_id', r.admin_id,
                            'admin_role', r.admin_role,
                            'remark', r.remark,
                            'created_at', r.created_at
                        )
                        ORDER BY r.created_at ASC
                    ) FILTER (WHERE r.id IS NOT NULL),
                    '[]'::json
                ) AS remarks
            FROM outpass o
            JOIN students s
                ON o.student_id = s.id
            LEFT JOIN outpass_remarks r
                ON r.outpass_id = o.id
            WHERE
                o.student_id = $1
                AND o.is_active = true
            GROUP BY
                o.id,
                s.hostel,
                s.hostel_id
            ORDER BY
                CASE
                    WHEN o.outpass_type = 'Local' THEN 1
                    ELSE 2
                END,
                o.created_at DESC;
        `;

        const result = await pool.query(query, [studentId]);

        return res.status(200).json(
            new ApiResponse(200, result.rows, "Active outpasses fetched successfully")
        );
    })
);

/*
=================================================
CANCEL OUTPASS
PATCH /api/outpass/cancel/:id or PUT /api/outpass/:id/cancel
=================================================
*/
const cancelOutpassHandler = asyncHandler(async (req, res) => {
    const { id } = req.params;
    const studentId = req.user?.id;

    if (!studentId) {
        throw new ApiError(401, "Unauthorized: Student login required");
    }

    if (!id) {
        throw new ApiError(400, "Invalid outpass ID");
    }

    const client = await pool.connect();

    try {
        await client.query("BEGIN");

        const checkQuery = `
            SELECT *
            FROM outpass
            WHERE id = $1 AND student_id = $2
            FOR UPDATE;
        `;

        const checkResult = await client.query(checkQuery, [id, studentId]);

        if (checkResult.rows.length === 0) {
            throw new ApiError(404, "Outpass not found");
        }

        const outpass = checkResult.rows[0];

        if (!outpass.is_active) {
            throw new ApiError(400, "Outpass is already inactive");
        }

        if (outpass.outp_status !== "Pending" && outpass.outp_status !== "Approved") {
            throw new ApiError(400, "Only Pending or Approved outpasses can be cancelled");
        }

        if (outpass.std_status === "Out" || outpass.hostel_std_status === "Out") {
            throw new ApiError(400, "Cannot cancel outpass after exiting hostel or campus");
        }

        const updateQuery = `
            UPDATE outpass
            SET
                outp_status = 'Cancelled',
                is_active = false,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $1
            RETURNING *, outp_status as status;
        `;

        const updateResult = await client.query(updateQuery, [id]);

        await client.query("COMMIT");

        return res.status(200).json(
            new ApiResponse(
                200,
                updateResult.rows[0],
                "Outpass cancelled successfully"
            )
        );
    } catch (error) {
        await client.query("ROLLBACK");
        throw error;
    } finally {
        client.release();
    }
});

router.patch("/cancel/:id", auth, authorizeRoles("student"), cancelOutpassHandler);
router.put("/:id/cancel", auth, authorizeRoles("student"), cancelOutpassHandler);

/*
=================================================
GET SINGLE OUTPASS
GET /api/outpass/:id
=================================================
*/
router.get(
    "/:id",
    auth,
    authorizeRoles("student"),
    asyncHandler(async (req, res) => {
        const { id } = req.params;
        const studentId = req.user?.id;

        if (!studentId) {
            throw new ApiError(401, "Unauthorized: Student login required");
        }

        const outpassQuery = `
            SELECT
                o.*,
                o.outp_status AS status,
                s.name,
                s.roll_no,
                s.department,
                s.hostel,
                s.hostel_id,
                r.room_number AS room
            FROM outpass o
            JOIN students s ON o.student_id = s.id
            LEFT JOIN room r ON s.physical_room_id = r.id
            WHERE o.id = $1 AND o.student_id = $2;
        `;

        const outpassResult = await pool.query(outpassQuery, [id, studentId]);

        if (outpassResult.rows.length === 0) {
            throw new ApiError(404, "Outpass not found");
        }

        const remarksQuery = `
            SELECT
                r.id,
                r.admin_id,
                r.admin_role,
                r.remark,
                r.created_at,
                COALESCE(a.name, 'System') AS author_name
            FROM outpass_remarks r
            LEFT JOIN authority a ON r.admin_id = a.id
            WHERE r.outpass_id = $1
            ORDER BY r.created_at ASC;
        `;

        const remarksResult = await pool.query(remarksQuery, [id]);

        return res.status(200).json(
            new ApiResponse(
                200,
                {
                    outpass: outpassResult.rows[0],
                    remarks: remarksResult.rows
                },
                "Outpass fetched successfully"
            )
        );
    })
);

module.exports = router;
