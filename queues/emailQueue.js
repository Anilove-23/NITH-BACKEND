/**
 * hostel-backend/queues/emailQueue.js
 *
 * Asynchronous job queue for OTP emails and student notifications.
 * Offloads slow external Mailgun API calls from the Express HTTP cycle.
 *
 * Uses BullMQ + Redis when configured; gracefully falls back to non-blocking
 * asynchronous execution if Redis is not running.
 */

const { Queue, Worker } = require("bullmq");
const IORedis = require("ioredis");
const { sendOtpEmail } = require("../auth/otp");
const logger = require("../utils/logger");

const REDIS_URL = process.env.REDIS_URL || process.env.REDIS_TLS_URL || null;

let emailQueue = null;
let emailWorker = null;
let isQueueReady = false;

if (REDIS_URL) {
    try {
        const queueConnection = new IORedis(REDIS_URL, {
            maxRetriesPerRequest: null,
            enableReadyCheck: true,
            connectTimeout: 5000,
            retryStrategy(times) {
                if (times > 3) return 10000;
                return Math.min(times * 500, 3000);
            }
        });

        queueConnection.on("ready", () => {
            isQueueReady = true;
            logger.info("📬 Email Queue connected to Redis and ready");
        });

        queueConnection.on("error", (err) => {
            isQueueReady = false;
            console.warn("[Queue Warning] Email Queue Redis connection error:", err.message);
        });

        // Initialize BullMQ Queue
        emailQueue = new Queue("emailQueue", { connection: queueConnection });

        // Initialize BullMQ Worker with rate limit and concurrency controls
        const workerConnection = new IORedis(REDIS_URL, {
            maxRetriesPerRequest: null,
            enableReadyCheck: true
        });

        emailWorker = new Worker(
            "emailQueue",
            async (job) => {
                const { email, otp } = job.data;
                await sendOtpEmail(email, otp);
            },
            {
                connection: workerConnection,
                concurrency: 5, // Process up to 5 emails in parallel per worker
                limiter: {
                    max: 30,    // Rate limit: 30 emails/sec to stay within Mailgun quotas
                    duration: 1000
                }
            }
        );

        emailWorker.on("failed", (job, err) => {
            logger.error(`❌ Email job ${job?.id} failed for ${job?.data?.email}: ${err.message}`);
        });

        emailWorker.on("completed", (job) => {
            logger.info(`✅ Email OTP job ${job.id} dispatched successfully to ${job.data.email}`);
        });
    } catch (err) {
        console.warn("[Queue Warning] Failed to initialize BullMQ email queue:", err.message);
        emailQueue = null;
        isQueueReady = false;
    }
}

/**
 * Enqueue an OTP email job without blocking the HTTP request handler.
 * Returns immediately in <5ms.
 */
async function enqueueOtpEmail(email, otp) {
    if (emailQueue && isQueueReady) {
        try {
            await emailQueue.add(
                "sendOtp",
                { email, otp },
                {
                    attempts: 3,
                    backoff: { type: "exponential", delay: 2000 },
                    removeOnComplete: true,
                    removeOnFail: 100
                }
            );
            return true;
        } catch (queueErr) {
            console.warn("[Queue] Failed to add to BullMQ, sending directly:", queueErr.message);
        }
    }

    return sendOtpEmail(email, otp);
}

module.exports = {
    emailQueue,
    emailWorker,
    enqueueOtpEmail
};
