import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL is required to run migrations."); process.exit(1); }
const {Pool} = await import("pg");
const pool = new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_SSL === "true" ? {rejectUnauthorized:true} : undefined});
const here = dirname(fileURLToPath(import.meta.url));
try { const sql = await readFile(resolve(here,"../migrations/001_initial.sql"),"utf8"); await pool.query(sql); console.log("Database migration 001 applied."); }
finally { await pool.end(); }
