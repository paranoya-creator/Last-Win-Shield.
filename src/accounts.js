import {
  createHash,
  randomBytes,
  randomUUID,
  scrypt as scryptCallback,
  timingSafeEqual
} from "node:crypto";
import { promisify } from "node:util";
import {
  createUser,
  findUserByEmail,
  createUserSession,
  findUserBySessionHash,
  deleteUserSession,
  updateUserPasswordAndRevokeSessions
} from "./db.js";

const scrypt = promisify(scryptCallback);
const KEY_LENGTH = 64;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, KEY_LENGTH);
  return `scrypt$${salt.toString("hex")}$${derived.toString("hex")}`;
}

export async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== "string") return false;
  const [algorithm, saltHex, keyHex, extra] = storedHash.split("$");
  if (algorithm !== "scrypt" || !saltHex || !keyHex || extra !== undefined) return false;
  if (!/^[a-f0-9]{32}$/i.test(saltHex) || !/^[a-f0-9]{128}$/i.test(keyHex)) return false;
  const expected = Buffer.from(keyHex, "hex");
  const actual = await scrypt(password, Buffer.from(saltHex, "hex"), KEY_LENGTH);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function registerAccount(email, password) {
  const passwordHash = await hashPassword(password);
  return createUser({ id: randomUUID(), email, passwordHash });
}

export async function authenticateAccount(email, password) {
  const user = await findUserByEmail(email);
  if (!user || !(await verifyPassword(password, user.password_hash))) return null;
  return { id: user.id, email: user.email, created_at: user.created_at };
}

export async function issueSession(userId) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
  await createUserSession({
    userId,
    tokenHash: hashToken(token),
    expiresAt
  });
  return { token, expiresAt };
}

export async function getSessionUser(token) {
  if (typeof token !== "string" || token.length < 40 || token.length > 100) return null;
  return findUserBySessionHash(hashToken(token));
}

export async function revokeSession(token) {
  if (typeof token !== "string" || token.length < 40 || token.length > 100) return;
  await deleteUserSession(hashToken(token));
}


export async function changeAccountPassword(userId, currentPassword, newPassword) {
  const { findUserById } = await import("./db.js");
  const user = await findUserById(userId);
  if (!user || !(await verifyPassword(currentPassword, user.password_hash))) {
    return { changed: false };
  }
  const passwordHash = await hashPassword(newPassword);
  const revokedSessions = await updateUserPasswordAndRevokeSessions(userId, passwordHash);
  return { changed: true, revokedSessions };
}
