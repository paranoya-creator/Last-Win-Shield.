const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","cutt.ly"]);
const SUSPICIOUS_TLDS = new Set(["zip","mov","click","country","gq","tk","work"]);

function invalid(reason) {
  return { status:"invalid", risk:"unknown", score:0, reasons:[reason], advice:["Не открывайте ссылку, пока её происхождение не проверено."] };
}

function isPrivateHost(host) {
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host === "::1" || host === "0.0.0.0") return true;
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)) return true;
  const match = host.match(/^172\.(\d+)\./);
  return !!match && +match[1] >= 16 && +match[1] <= 31;
}

export function analyzeUrl(value) {
  if (typeof value !== "string" || value.length > 2048) return invalid("Ссылка должна быть строкой длиной до 2048 символов.");
  let url;
  try { url = new URL(value.trim()); } catch { return invalid("Некорректный URL."); }
  if (!["http:","https:"].includes(url.protocol)) return invalid("Разрешены только HTTP- и HTTPS-ссылки.");
  if (url.username || url.password) return invalid("Ссылка содержит встроенные учётные данные.");
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || isPrivateHost(host)) return invalid("Локальные и частные адреса не принимаются.");
  let score = 0;
  const reasons = [];
  const add = (points, text) => { score += points; reasons.push(text); };
  if (url.protocol === "http:") add(15, "Используется HTTP без шифрования.");
  if (SHORTENERS.has(host)) add(30, "Сервис сокращения скрывает конечный адрес.");
  if (host.includes("xn--")) add(30, "Домен содержит Punycode; проверьте риск подмены похожими символами.");
  if (host.split(".").length >= 5) add(10, "Необычно много уровней поддоменов.");
  if (/(login|verify|wallet|secure|account|bonus|gift|claim|bank|update)/i.test(host)) add(15, "В домене есть слова, часто встречающиеся в приманках; это не доказательство атаки.");
  if (SUSPICIOUS_TLDS.has(host.split(".").at(-1))) add(15, "Доменная зона требует дополнительной проверки.");
  if (url.href.length > 180) add(5, "Ссылка необычно длинная.");
  score = Math.min(score, 100);
  const risk = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
  if (!reasons.length) reasons.push("Базовые эвристики не обнаружили очевидных признаков риска.");
  const advice = risk === "high"
    ? ["Не открывайте ссылку и не вводите пароли, коды или платёжные данные.", "Проверьте домен через официальный источник.", "Если уже ввели данные, смените пароль на официальном сайте и завершите неизвестные сеансы."]
    : risk === "medium"
      ? ["Не переходите по неожиданной ссылке.", "Сверьте домен с официальным адресом сервиса.", "Не скачивайте файлы и не вводите личные данные до проверки."]
      : ["Низкий риск не означает, что ссылка безопасна.", "Убедитесь, что домен действительно принадлежит ожидаемому сервису."];
  return {
    status:"analyzed", risk, score, hostname:host, reasons, advice,
    limitations:[
      "Это предварительная эвристическая оценка, а не антивирусный вердикт.",
      "На этом этапе ссылка не открывается и внешние серверы не запрашиваются.",
      "Генеративная ИИ-модель не подключена; пояснение формируется на основе доступных сигналов."
    ]
  };
}
