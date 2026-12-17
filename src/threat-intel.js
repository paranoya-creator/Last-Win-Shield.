const ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"];
const PLATFORM_TYPES = ["ANY_PLATFORM"];
const ENTRY_TYPES = ["URL"];

export async function checkUrlReputation(url) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) return {provider:"google_safe_browsing",status:"not_configured",matches:[],checkedAt:null};
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(ENDPOINT + "?key=" + encodeURIComponent(apiKey), {
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({client:{clientId:"last-win-shield",clientVersion:"0.2.0"},threatInfo:{threatTypes:THREAT_TYPES,platformTypes:PLATFORM_TYPES,threatEntryTypes:ENTRY_TYPES,threatEntries:[{url}]}}),
      signal:controller.signal,
    });
    if (!response.ok) return {provider:"google_safe_browsing",status:"unavailable",matches:[],checkedAt:new Date().toISOString(),errorCode:"provider_http_error"};
    const data = await response.json();
    const matches = Array.isArray(data.matches) ? data.matches.map(item => ({threatType:item.threatType,platformType:item.platformType})) : [];
    return {provider:"google_safe_browsing",status:matches.length ? "match" : "no_match",matches,checkedAt:new Date().toISOString(),note:"No match is not proof that a URL is safe."};
  } catch {
    return {provider:"google_safe_browsing",status:"unavailable",matches:[],checkedAt:new Date().toISOString(),errorCode:"provider_request_failed"};
  } finally { clearTimeout(timeout); }
}
