import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { analyzeUrl } from "./analyzer.js";
import { buildCyberAnalysis } from "./ai-analyst.js";
import { authorizeRequest, consumeRateLimit, consumeAuthRateLimit } from "./security.js";
import { databaseHealth, recordScan, getUserScanHistory, deleteAllUserSessions, closeDatabase } from "./db.js";
import { checkUrlReputation } from "./threat-intel.js";
import { registerAccount, authenticateAccount, issueSession, getSessionUser, revokeSession, changeAccountPassword } from "./accounts.js";
const PORT = Number.parseInt(process.env.PORT ?? "8080", 10);
const HOST = process.env.HOST ?? "0.0.0.0";
const MAX_BODY = 8192;
const VERSION = "0.4.0";
const ROOT = dirname(fileURLToPath(import.meta.url));
function readCookie(header, name) {
  for (const part of (header ?? "").split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return null;
}
function sessionCookie(token, maxAge = 604800) {
  return `lws_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`;
}
function isSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}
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
  const rate = consumeRateLimit(req);
  res.setHeader("x-ratelimit-limit", String(rate.limit));
  res.setHeader("x-ratelimit-remaining", String(rate.remaining));
  if (!rate.allowed) {
    res.setHeader("retry-after", String(rate.retryAfter));
    return send(res, 429, {error:"Слишком много запросов. Повторите позже."});
  }

  if (pathname.startsWith("/api/v1/auth/")) {
    if (req.method !== "GET" && !isSameOrigin(req)) return send(res, 403, {error:"Запрос отклонён: неверный источник."});
    if (req.method === "POST") {
      const authRate = consumeAuthRateLimit(req);
      res.setHeader("x-auth-ratelimit-limit", String(authRate.limit));
      res.setHeader("x-auth-ratelimit-remaining", String(authRate.remaining));
      if (!authRate.allowed) {
        res.setHeader("retry-after", String(authRate.retryAfter));
        return send(res, 429, {error:"Слишком много попыток входа. Повторите позже."});
      }
    }
    const database = await databaseHealth();
    if (!database.configured || !database.ok) return send(res, 503, {error:"Сервис аккаунтов временно недоступен."});

    if (req.method === "POST" && pathname === "/api/v1/auth/register") {
      try {
        const data = await readJson(req);
        const email = typeof data.email === "string" ? data.email.trim().toLowerCase() : "";
        const password = typeof data.password === "string" ? data.password : "";
        if (email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) {
          return send(res, 400, {error:"Укажите корректный email."});
        }
        if (password.length < 12 || password.length > 128) {
          return send(res, 400, {error:"Пароль должен содержать от 12 до 128 символов."});
        }
        const user = await registerAccount(email, password);
        const session = await issueSession(user.id);
        res.setHeader("set-cookie", sessionCookie(session.token));
        return send(res, 201, {user:{id:user.id,email:user.email,createdAt:user.created_at}});
      } catch (error) {
        if (error.code === "23505") return send(res, 409, {error:"Аккаунт с таким email уже существует."});
        console.error("Account registration failed:", error.message);
        return send(res, 500, {error:"Не удалось создать аккаунт."});
      }
    }

    if (req.method === "POST" && pathname === "/api/v1/auth/login") {
      try {
        const data = await readJson(req);
        const email = typeof data.email === "string" ? data.email.trim().toLowerCase() : "";
        const password = typeof data.password === "string" ? data.password : "";
        if (!email || !password || password.length > 128) return send(res, 400, {error:"Введите email и пароль."});
        const user = await authenticateAccount(email, password);
        if (!user) return send(res, 401, {error:"Неверный email или пароль."});
        const session = await issueSession(user.id);
        res.setHeader("set-cookie", sessionCookie(session.token));
        return send(res, 200, {user:{id:user.id,email:user.email,createdAt:user.created_at}});
      } catch (error) {
        console.error("Account login failed:", error.message);
        return send(res, 500, {error:"Не удалось выполнить вход."});
      }
    }

    if (req.method === "GET" && pathname === "/api/v1/auth/me") {
      try {
        const token = readCookie(req.headers.cookie, "lws_session");
        const user = await getSessionUser(token);
        if (!user) return send(res, 401, {error:"Требуется вход в аккаунт."});
        return send(res, 200, {user:{id:user.id,email:user.email,createdAt:user.created_at}});
      } catch (error) {
        console.error("Session lookup failed:", error.message);
        return send(res, 503, {error:"Не удалось проверить сессию."});
      }
    }

    if (req.method === "POST" && pathname === "/api/v1/auth/change-password") {
      try {
        const user = await getSessionUser(readCookie(req.headers.cookie, "lws_session"));
        if (!user) return send(res, 401, {error:"Войдите в аккаунт, чтобы изменить пароль."});
        const data = await readJson(req);
        const currentPassword = typeof data.currentPassword === "string" ? data.currentPassword : "";
        const newPassword = typeof data.newPassword === "string" ? data.newPassword : "";
        if (!currentPassword || newPassword.length < 12 || newPassword.length > 128) {
          return send(res, 400, {error:"Введите текущий пароль и новый пароль длиной от 12 до 128 символов."});
        }
        const changed = await changeAccountPassword(user.id, currentPassword, newPassword);
        if (!changed.changed) return send(res, 400, {error:"Текущий пароль указан неверно."});
        const session = await issueSession(user.id);
        res.setHeader("set-cookie", sessionCookie(session.token));
        return send(res, 200, {status:"password_changed",revokedSessions:changed.revokedSessions});
      } catch (error) {
        console.error("Password change failed:", error.message);
        return send(res, 500, {error:"Не удалось изменить пароль."});
      }
    }

    if (req.method === "POST" && pathname === "/api/v1/auth/logout-all") {
      try {
        const user = await getSessionUser(readCookie(req.headers.cookie, "lws_session"));
        if (!user) return send(res, 401, {error:"Войдите в аккаунт, чтобы завершить сеансы на всех устройствах."});
        const revokedSessions = await deleteAllUserSessions(user.id);
        res.setHeader("set-cookie", sessionCookie("", 0));
        return send(res, 200, {status:"all_sessions_revoked",revokedSessions});
      } catch (error) {
        console.error("Global logout failed:", error.message);
        return send(res, 500, {error:"Не удалось завершить сеансы на всех устройствах."});
      }
    }

    if (req.method === "POST" && pathname === "/api/v1/auth/logout") {
      try {
        await revokeSession(readCookie(req.headers.cookie, "lws_session"));
        res.setHeader("set-cookie", sessionCookie("", 0));
        return send(res, 200, {status:"signed_out"});
      } catch (error) {
        console.error("Logout failed:", error.message);
        return send(res, 500, {error:"Не удалось завершить сеанс."});
      }
    }
    return send(res, 404, {error:"Not found"});
  }

  if (req.method === "GET" && pathname === "/api/v1/scans") {
    try {
      const user = await getSessionUser(readCookie(req.headers.cookie, "lws_session"));
      if (!user) return send(res, 401, {error:"Войдите в аккаунт, чтобы открыть историю проверок."});
      const history = await getUserScanHistory(user.id, new URL(req.url ?? "/", "http://localhost").searchParams.get("limit"));
      return send(res, 200, {items:history.map((item) => ({
        id:item.id,
        hostname:item.hostname,
        risk:item.risk,
        score:item.score,
        reasons:item.reasons,
        createdAt:item.created_at
      }))});
    } catch (error) {
      console.error("Scan history failed:", error.message);
      return send(res, 503, {error:"История проверок временно недоступна."});
    }
  }

  let sessionUser = null;
  if (!authorizeRequest(req)) {
    try {
      sessionUser = await getSessionUser(readCookie(req.headers.cookie, "lws_session"));
    } catch (error) {
      console.error("Session authorization failed:", error.message);
      return send(res, 503, {error:"Не удалось проверить сессию."});
    }
    if (!sessionUser) return send(res, 401, {error:"Требуется вход в аккаунт или действительный API-ключ."});
    if (req.method !== "GET" && !isSameOrigin(req)) return send(res, 403, {error:"Запрос отклонён: неверный источник."});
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
      try { await recordScan({submittedUrl:data.url,result,userId:sessionUser?.id ?? null}); }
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
