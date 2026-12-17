import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { analyzeUrl } from "./analyzer.js";
import { buildCyberAnalysis } from "./ai-analyst.js";
import { authorizeRequest, consumeRateLimit } from "./security.js";
import { databaseHealth, recordScan, closeDatabase } from "./db.js";
import { checkUrlReputation } from "./threat-intel.js";
const PORT = Number.parseInt(process.env.PORT ?? "8080", 10);
const HOST = process.env.HOST ?? "0.0.0.0";
const MAX_BODY = 8192;
const VERSION = "0.4.0";
const ROOT = dirname(fileURLToPath(import.meta.url));
function send(res, status, data) {
  res.writeHead(status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer","x-frame-options":"DENY"});
  res.end(JSON.stringify(data));
}
async function readJson(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > MAX_BODY) {
      const error = new Error("Request body too large.");
      error.statusCode = 413;
      throw error;
    }
  }
  try { return JSON.parse(body || "{}"); }
  catch { const error = new Error("Некорректный JSON."); error.statusCode = 400; throw error; }
}
const server = createServer(async (req, res) => {
  const pathname = new URL(req.url ?? "/", "http://localhost").pathname;
  if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
    try {
      const page = await readFile(join(ROOT, "../public/index.html"));
      res.writeHead(200, {"content-type":"text/html; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer","x-frame-options":"DENY","content-security-policy":"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"});
      return res.end(page);
    } catch (error) {
      console.error("Web interface unavailable:", error.message);
      return send(res, 503, {error:"Веб-интерфейс пока недоступен."});
    }
  }
  if (req.method === "GET" && pathname === "/health") {
    const database = await databaseHealth();
    const degraded = database.configured && !database.ok;
    return send(res, degraded ? 503 : 200, {status:degraded ? "degraded" : "ok",service:"Last Win Shield API",version:VERSION,database});
  }
  if (!pathname.startsWith("/api/")) return send(res, 404, {error:"Not found"});
  if (!authorizeRequest(req)) return send(res, 401, {error:"Требуется действительный API-ключ."});
  const rate = consumeRateLimit(req);
  res.setHeader("x-ratelimit-limit", String(rate.limit));
  res.setHeader("x-ratelimit-remaining", String(rate.remaining));
  if (!rate.allowed) {
    res.setHeader("retry-after", String(rate.retryAfter));
    return send(res, 429, {error:"Слишком много запросов. Повторите позже."});
  }
  if (req.method === "POST" && pathname === "/api/v1/analyze-url") {
    try {
      const data = await readJson(req);
      if (typeof data.url !== "string") return send(res, 400, {error:"Поле url обязательно и должно быть строкой."});
      const result = analyzeUrl(data.url);
      result.threatIntelligence = result.status === "analyzed"
        ? await checkUrlReputation(data.url)
        : {provider:"google_safe_browsing",status:"not_checked",matches:[],checkedAt:null};
      if (result.threatIntelligence.status === "match") {
        result.risk = "high";
        result.score = 100;
        result.reasons = [...(result.reasons ?? []), "Провайдер Google Safe Browsing сообщил об известной угрозе."];
        result.advice = ["Не открывайте ссылку.", "Если вы уже открыли её, закройте страницу и не вводите данные.", "При вводе пароля смените его через официальный сайт и завершите неизвестные сеансы."];
      }
      result.analyst = buildCyberAnalysis({analysis:result,threatIntelligence:result.threatIntelligence});
      try { await recordScan({submittedUrl:data.url,result}); }
      catch (error) { console.error("Scan persistence failed:", error.message); }
      return send(res, 200, result);
    } catch (error) {
      return send(res, error.statusCode ?? 400, {error:error.message ?? "Ошибка запроса."});
    }
  }
  return send(res, 404, {error:"Not found"});
});
server.listen(PORT, HOST, () => console.log("Last Win Shield API v" + VERSION + " listening on " + HOST + ":" + PORT));
async function shutdown() {
  server.close(async () => { await closeDatabase(); process.exit(0); });
}
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, shutdown);
