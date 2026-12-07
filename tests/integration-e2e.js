/**
 * tests/integration-e2e.js
 * Comprehensive end-to-end integration test covering all actor roles:
 * - Student Login & OTP
 * - Outpass Creation
 * - Warden Login & Approval
 * - Chief Warden Login & Guard Device Management
 * - Guard Terminal Activation (Main Gate + Hostel Gate)
 * - Monitor Feed Synchronization
 * - Complete 4-Step Physical Gate Movement Cycle (Hostel Exit -> Main Exit -> Main Return -> Hostel Return)
 * - Attendant Allotment
 */

process.env.TESTING_MODE = 'true';
process.env.NODE_ENV = 'development';

const app = require('../index');
const http = require('http');
const crypto = require('crypto');
const pool = require('../db/db');

function makeFingerprint(str) {
    return crypto.createHash('sha256').update(str).digest('hex');
}

async function runE2E() {
    console.log("================================================================================");
    console.log("             RUNNING COMPREHENSIVE END-TO-END SYSTEM TEST");
    console.log("================================================================================\n");

    const server = http.createServer(app);
    await new Promise(r => server.listen(0, r));
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    console.log(`Server dynamically running on ${base}\n`);

    const DHAULADHAR_HOSTEL_ID = '872027eb-381f-48e5-ae59-b7d2af261f24';
    let testOutpassId = null;

    try {
        // 1. Student Login
        console.log("1. Testing Student Login & OTP (24bcs017@nith.ac.in)...");
        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: '24bcs017@nith.ac.in', password: '1234' })
        });
        if (loginRes.status !== 200) throw new Error("Student login failed");

        const otpRes = await fetch(`${base}/api/auth/verify-login-otp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: '24bcs017@nith.ac.in', otp: '123456' })
        });
        if (otpRes.status !== 200) throw new Error("Student OTP verification failed");
        const studentCookies = (otpRes.headers.getSetCookie ? otpRes.headers.getSetCookie() : [otpRes.headers.get('set-cookie')])
            .map(c => c.split(';')[0]).join('; ');
        console.log("   ? Student authenticated.\n");

        // 2. Student Outpass Request
        console.log("2. Student requests Home outpass...");
        await pool.query("UPDATE outpass SET is_active = false WHERE student_id = '0a0479a3-e28d-4f11-8fc8-9c417019b1c6' AND is_active = true");
        const createRes = await fetch(`${base}/api/outpass/create`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Cookie': studentCookies },
            body: JSON.stringify({
                outpass_type: 'Home',
                place_of_visit: 'Shimla',
                purpose: 'Family Function',
                departure_datetime: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
                arrival_datetime: new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString(),
                parent_contact: '9876543210',
                is_emergency: false
            })
        });
        const createData = await createRes.json();
        if (!createRes.ok) throw new Error("Outpass creation failed: " + JSON.stringify(createData));
        testOutpassId = createData.data?.id || createData.id;
        console.log(`   ? Outpass ${testOutpassId} created (Pending).\n`);

        // 3. Warden Login & Approval
        console.log("3. Warden (warden.dhauladhar@nith.ac.in) approves outpass...");
        const wardenLoginRes = await fetch(`${base}/api/authority/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'warden.dhauladhar@nith.ac.in', password: '1234' })
        });
        const wardenData = await wardenLoginRes.json();
        const wardenToken = wardenData.token || wardenData.accessToken;
        const wardenCookie = (wardenLoginRes.headers.getSetCookie ? wardenLoginRes.headers.getSetCookie() : [wardenLoginRes.headers.get('set-cookie')])
            .map(c => c.split(';')[0]).join('; ');

        const approveRes = await fetch(`${base}/api/outpass/approve/${testOutpassId}`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${wardenToken}`,
                'Cookie': wardenCookie
            },
            body: JSON.stringify({ remark: 'Approved by Warden' })
        });
        if (!approveRes.ok) throw new Error("Warden approval failed");
        console.log("   ? Outpass approved by Warden.\n");

        // 4. Chief Warden Registers Guard Devices
        console.log("4. Chief Warden registers Main & Hostel gate terminals...");
        const chiefLoginRes = await fetch(`${base}/api/authority/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'chiefwarden@nith.ac.in', password: '1234' })
        });
        const chiefData = await chiefLoginRes.json();
        const chiefToken = chiefData.token || chiefData.accessToken;
        const chiefCookie = (chiefLoginRes.headers.getSetCookie ? chiefLoginRes.headers.getSetCookie() : [chiefLoginRes.headers.get('set-cookie')])
            .map(c => c.split(';')[0]).join('; ');

        await pool.query("DELETE FROM guard_devices WHERE phone IN ('9998887771', '9998887772')");

        const regHostel = await (await fetch(`${base}/api/management/devices`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${chiefToken}`, 'Cookie': chiefCookie },
            body: JSON.stringify({ phone: '9998887771', device_name: 'Dhauladhar Hostel Gate Scanner', gate: 'Hostel Gate', guard_type: 'HOSTEL_GATE', hostel_id: DHAULADHAR_HOSTEL_ID })
        })).json();

        const regMain = await (await fetch(`${base}/api/management/devices`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${chiefToken}`, 'Cookie': chiefCookie },
            body: JSON.stringify({ phone: '9998887772', device_name: 'Campus Main Gate Scanner', gate: 'Main Gate', guard_type: 'MAIN_GATE' })
        })).json();
        console.log("   ? Devices registered.\n");

        // 5. Activate Terminals
        console.log("5. Activating Guard Terminals...");
        const hostelFp = makeFingerprint('hostel-fp-test');
        const mainFp = makeFingerprint('main-fp-test');

        const actHostel = await (await fetch(`${base}/api/guard/device/activate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone: '9998887771', activation_code: regHostel.activation_code, fingerprint_hash: hostelFp, device_info: {} })
        })).json();
        const hostelDevId = regHostel.device_id || actHostel.data?.device?.id;
        const hostelDevToken = actHostel.data?.device_token || actHostel.device_token;

        const actMain = await (await fetch(`${base}/api/guard/device/activate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone: '9998887772', activation_code: regMain.activation_code, fingerprint_hash: mainFp, device_info: {} })
        })).json();
        const mainDevId = regMain.device_id || actMain.data?.device?.id;
        const mainDevToken = actMain.data?.device_token || actMain.device_token;
        console.log("   ? Terminals activated with hardware tokens.\n");

        // 6. Monitor Sync
        console.log("6. Verifying Guard Monitor sync feeds...");
        const hFeed = await fetch(`${base}/api/guard/hostel-monitor`, { headers: { 'x-device-id': hostelDevId, 'x-device-token': hostelDevToken, 'x-device-fingerprint': hostelFp } });
        const mFeed = await fetch(`${base}/api/guard/monitor`, { headers: { 'x-device-id': mainDevId, 'x-device-token': mainDevToken, 'x-device-fingerprint': mainFp } });
        if (!hFeed.ok || !mFeed.ok) throw new Error("Monitor feed sync failed");
        console.log("   ? Real-time outpass sync feeds operational.\n");

        // 7. Complete Gate Movement Flow
        console.log("7. Executing Complete 4-Step Physical Gate Movement Lifecycle:");
        const hexit = await fetch(`${base}/api/guard/hostel-sync-logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-device-id': hostelDevId, 'x-device-token': hostelDevToken, 'x-device-fingerprint': hostelFp },
            body: JSON.stringify({ logs: [{ id: crypto.randomUUID(), outpass_id: testOutpassId, action: 'hostel_exit', timestamp: new Date().toISOString() }] })
        });
        if (!hexit.ok) throw new Error("Hostel exit failed");
        console.log("   -> 7A: Student exited Hostel Gate (hostel_std_status: Out, std_status: In)");

        const mexit = await fetch(`${base}/api/guard/record-entry`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-device-id': mainDevId, 'x-device-token': mainDevToken, 'x-device-fingerprint': mainFp },
            body: JSON.stringify({ outpass_id: testOutpassId, action: 'exit' })
        });
        if (!mexit.ok) throw new Error("Main exit failed");
        console.log("   -> 7B: Student exited Campus Main Gate (hostel_std_status: Out, std_status: Out)");

        const menter = await fetch(`${base}/api/guard/record-entry`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-device-id': mainDevId, 'x-device-token': mainDevToken, 'x-device-fingerprint': mainFp },
            body: JSON.stringify({ outpass_id: testOutpassId, action: 'enter' })
        });
        if (!menter.ok) throw new Error("Main return failed");
        let passCheck = (await pool.query("SELECT std_status, hostel_std_status, is_active FROM outpass WHERE id = $1", [testOutpassId])).rows[0];
        if (passCheck.std_status !== 'In' || passCheck.is_active !== true) throw new Error("Pass was incorrectly deactivated before hostel return!");
        console.log("   -> 7C: Student returned through Campus Main Gate (is_active REMAINS TRUE for hostel check-in)");

        const henter = await fetch(`${base}/api/guard/hostel-sync-logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-device-id': hostelDevId, 'x-device-token': hostelDevToken, 'x-device-fingerprint': hostelFp },
            body: JSON.stringify({ logs: [{ id: crypto.randomUUID(), outpass_id: testOutpassId, action: 'hostel_enter', timestamp: new Date().toISOString() }] })
        });
        if (!henter.ok) throw new Error("Hostel return failed");
        passCheck = (await pool.query("SELECT std_status, hostel_std_status, is_active FROM outpass WHERE id = $1", [testOutpassId])).rows[0];
        if (passCheck.hostel_std_status !== 'In' || passCheck.is_active !== false) throw new Error("Pass lifecycle failed to close on final hostel entry");
        console.log("   -> 7D: Student checked back into Hostel Room (is_active: false, Journey Complete)");
        console.log("   ? Full Gate Movement Lifecycle Verified.\n");

        // 8. Attendant Allotment
        console.log("8. Testing Attendant Allotment by Warden...");
        const newAttendant = `attendant.allot.${Date.now()}@nith.ac.in`;
        const allot = await fetch(`${base}/api/management/attendants`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${wardenToken}`, 'Cookie': wardenCookie },
            body: JSON.stringify({ name: 'Allotted Attendant', email: newAttendant, password: 'password123', phone: '9876543211', hostel: 'Dhauladhar Boys Hostel', hostel_id: DHAULADHAR_HOSTEL_ID })
        });
        if (!allot.ok) throw new Error("Attendant allotment failed");
        await pool.query("DELETE FROM authority WHERE email = $1", [newAttendant]);
        console.log("   ? Attendant allotted and cleaned up.\n");

        console.log("================================================================================");
        console.log("     ?? ALL END-TO-END INTEGRATION TESTS PASSED SUCCESSFULLY! ??");
        console.log("================================================================================\n");

    } catch (err) {
        console.error("\n? E2E TEST FAILED:", err.message);
        process.exitCode = 1;
    } finally {
        server.close();
        await pool.end();
        process.exit(process.exitCode || 0);
    }
}

runE2E();
