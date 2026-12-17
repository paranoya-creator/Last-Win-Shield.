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
export async function recordScan({submittedUrl,result,userId = null}) {
  const pool = await getPool();
  if (!pool) return false;
  const urlHash = createHash("sha256").update(submittedUrl).digest("hex");
  await pool.query("INSERT INTO scan_events (url_sha256, hostname, risk, score, reasons, user_id) VALUES ($1, $2, $3, $4, $5, $6)",[urlHash,result.hostname ?? null,result.risk,result.score,result.reasons ?? [],userId]);
  return true;
}
export async function closeDatabase() {
  if (!poolPromise) return;
  const pool = await poolPromise;
  if (pool) await pool.end();
  poolPromise = undefined;
}

export async function createUser({id,email,passwordHash}) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const result = await pool.query(
    "INSERT INTO users (id,email,password_hash) VALUES ($1,$2,$3) RETURNING id,email,created_at",
    [id,email,passwordHash]
  );
  return result.rows[0];
}
export async function findUserByEmail(email) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const result = await pool.query(
    "SELECT id,email,password_hash,created_at FROM users WHERE email = $1 LIMIT 1",
    [email]
  );
  return result.rows[0] ?? null;
}
export async function createUserSession({userId,tokenHash,expiresAt}) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  await pool.query(
    "INSERT INTO user_sessions (user_id,token_sha256,expires_at) VALUES ($1,$2,$3)",
    [userId,tokenHash,expiresAt]
  );
}
export async function findUserBySessionHash(tokenHash) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const result = await pool.query(
    "SELECT u.id,u.email,u.created_at FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_sha256=$1 AND s.expires_at>NOW() LIMIT 1",
    [tokenHash]
  );
  return result.rows[0] ?? null;
}
export async function deleteUserSession(tokenHash) {
  const pool = await getPool();
  if (!pool) return;
  await pool.query("DELETE FROM user_sessions WHERE token_sha256=$1",[tokenHash]);
}
export async function deleteAllUserSessions(userId) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const result = await pool.query("DELETE FROM user_sessions WHERE user_id=$1",[userId]);
  return result.rowCount ?? 0;
}

export async function getUserScanHistory(userId, limit = 50) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const safeLimit = Math.min(100, Math.max(1, Number.parseInt(limit, 10) || 50));
  const result = await pool.query(
    "SELECT id,hostname,risk,score,reasons,created_at FROM scan_events WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2",
    [userId,safeLimit]
  );
  return result.rows;
}


export async function updateUserPasswordAndRevokeSessions(userId, passwordHash) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const updated = await client.query(
      "UPDATE users SET password_hash=$2 WHERE id=$1 RETURNING id",
      [userId, passwordHash]
    );
    if (!updated.rowCount) throw new Error("Account not found.");
    const revoked = await client.query(
      "DELETE FROM user_sessions WHERE user_id=$1",
      [userId]
    );
    await client.query("COMMIT");
    return revoked.rowCount ?? 0;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function findUserById(userId) {
  const pool = await getPool();
  if (!pool) throw new Error("Database is not configured.");
  const result = await pool.query(
    "SELECT id,email,password_hash,created_at FROM users WHERE id=$1 LIMIT 1",
    [userId]
  );
  return result.rows[0] ?? null;
}
