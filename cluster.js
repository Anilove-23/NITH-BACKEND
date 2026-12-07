/**
 * hostel-backend/cluster.js
 *
 * Multi-core cluster manager for Node.js.
 * Utilizes all available CPU cores to scale throughput to 500+ RPS.
 * Provides automatic worker restart and zero-downtime resilience.
 */

const cluster = require("cluster");
const os = require("os");
const logger = require("./utils/logger");

if (cluster.isPrimary || cluster.isMaster) {
    // [OTP DISABLED] require('./queues/durableOtp').startOtpDispatcher();
    const numCPUs = process.env.WEB_CONCURRENCY 
        ? parseInt(process.env.WEB_CONCURRENCY, 10) 
        : Math.max(1, os.cpus().length);

    logger.info(`🚀 Primary cluster master ${process.pid} is running. Forking ${numCPUs} worker processes...`);

    // Fork workers
    for (let i = 0; i < numCPUs; i++) {
        cluster.fork();
    }

    cluster.on("online", (worker) => {
        logger.info(`Worker ${worker.process.pid} is online and ready to accept requests`);
    });

    cluster.on("exit", (worker, code, signal) => {
        logger.warn(`Worker ${worker.process.pid} died (exit code: ${code}, signal: ${signal}). Spawning replacement...`);
        cluster.fork();
    });

    // Graceful shutdown handling
    const shutdown = () => {
        logger.info("Master received termination signal. Gracefully stopping workers...");
        for (const id in cluster.workers) {
            cluster.workers[id].kill("SIGTERM");
        }
        process.exit(0);
    };

    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
} else {
    // Workers share the same TCP port
    const app = require("./index.js");
    const PORT = process.env.PORT || 4000;
    app.listen(PORT, () => {
        logger.info(`⚡ Cluster worker ${process.pid} listening on port ${PORT}`);
    });
}
