const THREAT_LABELS = {
  MALWARE: "вредоносное ПО",
  SOCIAL_ENGINEERING: "социальная инженерия или фишинг",
  UNWANTED_SOFTWARE: "нежелательное программное обеспечение",
  POTENTIALLY_HARMFUL_APPLICATION: "потенциально опасное приложение",
};

export function buildCyberAnalysis({ analysis, threatIntelligence }) {
  const matches = Array.isArray(threatIntelligence?.matches) ? threatIntelligence.matches : [];
  const providerMatch = threatIntelligence?.status === "match";
  const findings = [];

  for (const reason of analysis?.reasons ?? []) {
    findings.push({ source: "heuristic", statement: reason });
  }
  for (const match of matches) {
    findings.push({
      source: "threat_intelligence",
      statement: "Google Safe Browsing обнаружил категорию: " + (THREAT_LABELS[match.threatType] ?? "известная угроза") + ".",
      threatType: match.threatType,
    });
  }

  let severity = analysis?.risk ?? "unknown";
  let summary;
  let consequences = [];

  if (providerMatch) {
    severity = "high";
    summary = "Репутационный провайдер сообщил об известной угрозе. Не переходите по этой ссылке.";
    consequences = [
      "Возможная установка вредоносного программного обеспечения или заражение устройства.",
      "Возможная кража паролей, платёжных данных или другой информации при взаимодействии с фишинговой страницей.",
    ];
  } else if (analysis?.status === "invalid") {
    summary = "Ссылка не прошла базовую проверку формата или адреса. Не открывайте её.";
    consequences = ["Некорректный или локальный адрес не был проверен на репутацию."];
  } else if (severity === "high") {
    summary = "Эвристические признаки указывают на повышенный риск, но это ещё не подтверждённый вердикт.";
    consequences = ["При фишинге возможна кража учётных данных.", "Неожиданные загрузки могут содержать вредоносные файлы."];
  } else if (severity === "medium") {
    summary = "Есть признаки, требующие дополнительной проверки перед переходом.";
    consequences = ["Сокращённая или необычная ссылка может вести на неизвестный сайт.", "Поддельная страница может запрашивать пароли или платёжные данные."];
  } else {
    summary = "Явных признаков риска в доступных сигналах не найдено. Это не подтверждает безопасность ссылки.";
    consequences = ["Новая или целевая атака может отсутствовать в репутационных базах.", "Осторожность всё равно необходима перед вводом данных или загрузкой файлов."];
  }

  const providerStatus = threatIntelligence?.status ?? "not_checked";
  const nextSteps = severity === "high"
    ? ["Не открывайте ссылку и не скачивайте файлы.", "Не вводите пароли, коды подтверждения и данные карты.", "Если данные уже вводились — смените пароль через официальный сайт и завершите неизвестные сеансы."]
    : severity === "medium"
      ? ["Проверьте домен через официальный сайт или приложение сервиса.", "Не вводите личные данные и не скачивайте файлы, пока адрес не подтверждён."]
      : ["Сверьте домен с официальным адресом сервиса.", "Не считайте отсутствие найденных угроз гарантией безопасности."];

  return {
    mode: "evidence_based",
    language: "ru",
    severity,
    summary,
    findings,
    possibleConsequences: consequences,
    recommendedActions: nextSteps,
    evidence: {
      heuristic: analysis?.status === "analyzed" ? "available" : "limited",
      reputationProvider: providerStatus,
      aiModel: "not_connected",
    },
    limitations: [
      "Это объяснение сформировано правилами на основе доступных сигналов, а не подключённой генеративной ИИ-моделью.",
      "Отсутствие совпадений в репутационной базе не доказывает безопасность.",
      "Система не открывает проверяемую ссылку и не анализирует содержимое сайта.",
    ],
  };
}
