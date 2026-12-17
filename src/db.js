import { createHash } from "node:crypto";
let poolPromise;
async function getPool() {
  if (!process.env.DATABASE_URL) return null;
  if (!poolPromise) poolPromise = import("pg").then(({Pool}) => new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_SSL === "true" ? {rejectUnauthorized:true} : undefined,max:10,idleTimeoutMillis:30000,connectionTimeoutMillis:5000}));
  return poolPromise;
}
export async function databaseHealth() {
  if (!process.env.DATABASE_URL) return {configured:false,ok:false};
  try { const pool = await getPool(); await pool.query("SELECT 1"); return {configured:true,ok:true}; }
  catch { return {configured:true,ok:false}; }
}
export async function recordScan({submittedUrl,result}) {
  const pool = await getPool();
  if (!pool) return false;
  const urlHash = createHash("sha256").update(submittedUrl).digest("hex");
  await pool.query("INSERT INTO scan_events (url_sha256, hostname, risk, score, reasons) VALUES ($1, $2, $3, $4, $5)",[urlHash,result.hostname ?? null,result.risk,result.score,result.reasons ?? []]);
  return true;
}
export async function closeDatabase() {
  if (!poolPromise) return;
  const pool = await poolPromise;
  if (pool) await pool.end();
  poolPromise = undefined;
}
