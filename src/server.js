import { createServer } from "node:http";
import { analyzeUrl } from "./analyzer.js";
import { authorizeRequest, consumeRateLimit } from "./security.js";
import { databaseHealth, recordScan, closeDatabase } from "./db.js";
import { checkUrlReputation } from "./threat-intel.js";
const PORT = Number.parseInt(process.env.PORT ?? "8080", 10);
const HOST = process.env.HOST ?? "0.0.0.0";
const MAX_BODY = 8192;
const VERSION = "0.2.0";
function send(res, status, data) {
  res.writeHead(status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer","x-frame-options":"DENY"});
  res.end(JSON.stringify(data));
}
async function readJson(req) {
  let body = "";
  for await (const chunk of req) { body += chunk; if (Buffer.byteLength(body) > MAX_BODY) { const e = new Error("Request body too large."); e.statusCode = 413; throw e; } }
  try { return JSON.parse(body || "{}"); } catch { const e = new Error("Некорректный JSON."); e.statusCode = 400; throw e; }
}
const server = createServer(async (req, res) => {
  const pathname = new URL(req.url ?? "/", "http://localhost").pathname;
  if (req.method === "GET" && pathname === "/health") {
    const database = await databaseHealth();
    return send(res, database.configured && !database.ok ? 503 : 200, {status:database.configured && !database.ok ? "degraded" : "ok",service:"Last Win Shield API",version:VERSION,database});
  }
  if (!pathname.startsWith("/api/")) return send(res, 404, {error:"Not found"});
  if (!authorizeRequest(req)) return send(res, 401, {error:"Требуется действительный API-ключ."});
  const rate = consumeRateLimit(req);
  res.setHeader("x-ratelimit-limit", String(rate.limit));
  res.setHeader("x-ratelimit-remaining", String(rate.remaining));
  if (!rate.allowed) { res.setHeader("retry-after", String(rate.retryAfter)); return send(res, 429, {error:"Слишком много запросов. Повторите позже."}); }
  if (req.method === "POST" && pathname === "/api/v1/analyze-url") {
    try {
      const data = await readJson(req);
      if (typeof data.url !== "string") return send(res, 400, {error:"Поле url обязательно и должно быть строкой."});
      const result = analyzeUrl(data.url);
      result.threatIntelligence = await checkUrlReputation(data.url);
      if (result.threatIntelligence.status === "match") {
        result.risk = "high";
        result.score = 100;
        result.reasons = [...result.reasons, "Провайдер Google Safe Browsing сообщил об известной угрозе."];
        result.advice = ["Не открывайте ссылку.", "Если вы уже открыли её, закройте страницу и не вводите данные.", "При вводе пароля смените его через официальный сайт и завершите неизвестные сеансы."];
      }
      try { await recordScan({submittedUrl:data.url,result}); } catch (error) { console.error("Scan persistence failed:", error.message); }
      return send(res, 200, result);
    } catch (error) { return send(res, error.statusCode ?? 400, {error:error.message ?? "Ошибка запроса."}); }
  }
  return send(res, 404, {error:"Not found"});
});
server.listen(PORT, HOST, () => console.log("Last Win Shield API v" + VERSION + " listening on " + HOST + ":" + PORT));
async function shutdown() { server.close(async () => { await closeDatabase(); process.exit(0); }); }
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, shutdown);
