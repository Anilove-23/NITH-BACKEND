const { Pool, types } = require("pg");
require("dotenv").config();
const logger = require("../utils/logger");

// Parse TIMESTAMP WITHOUT TIME ZONE (OID 1114) as UTC since pool enforces timezone=UTC
types.setTypeParser(1114, (val) => {
  if (!val) return null;
  const iso = val.includes("T") ? val : val.replace(" ", "T");
  return new Date(iso.endsWith("Z") ? iso : `${iso}Z`);
});

const connectionString = process.env.DATABASE_URL || process.env.NEXT_PUBLIC_DATABASE || "";

// Detect if cloud database requiring SSL
const isCloudDb = connectionString.includes("neon.tech") || 
                  connectionString.includes("render.com") || 
                  process.env.NODE_ENV === "production" || 
                  process.env.DB_SSL === "true";

const cluster = require("cluster");
const defaultPoolMax = cluster.isWorker ? 5 : 50;
const defaultPoolMin = cluster.isWorker ? 1 : 5;

const poolMax = parseInt(process.env.DB_POOL_MAX || String(defaultPoolMax), 10);
const poolMin = parseInt(process.env.DB_POOL_MIN || String(defaultPoolMin), 10);
const idleTimeoutMillis = parseInt(process.env.DB_IDLE_TIMEOUT || "30000", 10);
const connectionTimeoutMillis = parseInt(process.env.DB_CONNECTION_TIMEOUT || "10000", 10);

const pool = new Pool({
  connectionString,
  ssl: isCloudDb ? { rejectUnauthorized: true } : false,
  max: poolMax,
  min: poolMin,
  idleTimeoutMillis,
  connectionTimeoutMillis,
  options: '-c timezone=UTC',
  statement_timeout: parseInt(process.env.DB_STATEMENT_TIMEOUT || "15000", 10), // Prevents runaway blocking queries
});

pool.on("connect", () => {
  logger.db("Successfully established connection to PostgreSQL database");
});

pool.on("error", (err) => {
  logger.dbError(err, null, { context: "Unexpected error on idle PostgreSQL pool client" });
  // Do not kill process on idle client drop from Neon serverless
});

// Intercept and wrap pool.query to automatically log any query failures
const originalQuery = pool.query.bind(pool);
pool.query = async function (text, params, callback) {
  try {
    return await originalQuery(text, params, callback);
  } catch (err) {
    logger.dbError(err, null, { context: "Database query execution failure", code: err.code });
    throw err;
  }
};

module.exports = pool;
