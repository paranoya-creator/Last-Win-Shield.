import { timingSafeEqual, createHash } from "node:crypto";
const WINDOW_MS = 60_000;
const MAX_REQUESTS = 60;
const buckets = new Map();
function equalSecret(actual, expected) {
  const a = createHash("sha256").update(actual).digest();
  const b = createHash("sha256").update(expected).digest();
  return timingSafeEqual(a, b);
}
export function authorizeRequest(req) {
  const configuredKey = process.env.API_KEY;
  if (!configuredKey) return process.env.NODE_ENV !== "production";
  const header = req.headers.authorization ?? "";
  if (!header.startsWith("Bearer ")) return false;
  return equalSecret(header.slice(7), configuredKey);
}
export function consumeRateLimit(req, now = Date.now()) {
  const address = req.socket.remoteAddress ?? "unknown";
  const current = buckets.get(address);
  const bucket = !current || now - current.startedAt >= WINDOW_MS ? {startedAt:now,count:0} : current;
  bucket.count += 1;
  buckets.set(address, bucket);
  if (buckets.size > 10_000) for (const [key,value] of buckets) if (now - value.startedAt >= WINDOW_MS) buckets.delete(key);
  return {allowed:bucket.count <= MAX_REQUESTS,limit:MAX_REQUESTS,remaining:Math.max(0,MAX_REQUESTS-bucket.count),retryAfter:Math.max(1,Math.ceil((bucket.startedAt+WINDOW_MS-now)/1000))};
}

const AUTH_WINDOW_MS = 15 * 60_000;
const AUTH_MAX_REQUESTS = 10;
const authBuckets = new Map();

export function consumeAuthRateLimit(req, now = Date.now()) {
  const address = req.socket.remoteAddress ?? "unknown";
  const current = authBuckets.get(address);
  const bucket = !current || now - current.startedAt >= AUTH_WINDOW_MS
    ? { startedAt: now, count: 0 }
    : current;
  bucket.count += 1;
  authBuckets.set(address, bucket);
  if (authBuckets.size > 10_000) {
    for (const [key, value] of authBuckets) {
      if (now - value.startedAt >= AUTH_WINDOW_MS) authBuckets.delete(key);
    }
  }
  return {
    allowed: bucket.count <= AUTH_MAX_REQUESTS,
    limit: AUTH_MAX_REQUESTS,
    remaining: Math.max(0, AUTH_MAX_REQUESTS - bucket.count),
    retryAfter: Math.max(1, Math.ceil((bucket.startedAt + AUTH_WINDOW_MS - now) / 1000))
  };
}
