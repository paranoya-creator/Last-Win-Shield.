import test from "node:test";
import assert from "node:assert/strict";
import { buildCyberAnalysis } from "../src/ai-analyst.js";

test("analyst explains a confirmed reputation match without claiming model access", () => {
  const result = buildCyberAnalysis({
    analysis: { status: "analyzed", risk: "low", reasons: ["test signal"] },
    threatIntelligence: { status: "match", matches: [{ threatType: "SOCIAL_ENGINEERING" }] },
  });
  assert.equal(result.severity, "high");
  assert.equal(result.evidence.aiModel, "not_connected");
  assert.ok(result.findings.some(item => item.source === "threat_intelligence"));
  assert.ok(result.recommendedActions.length > 0);
});

test("analyst treats no reputation match as inconclusive", () => {
  const result = buildCyberAnalysis({
    analysis: { status: "analyzed", risk: "low", reasons: [] },
    threatIntelligence: { status: "no_match", matches: [] },
  });
  assert.match(result.summary, /не подтверждает безопасность/);
  assert.equal(result.evidence.reputationProvider, "no_match");
});

test("analyst preserves invalid input as unknown or invalid severity", () => {
  const result = buildCyberAnalysis({
    analysis: { status: "invalid", risk: "unknown", reasons: ["invalid URL"] },
    threatIntelligence: { status: "not_configured", matches: [] },
  });
  assert.equal(result.severity, "unknown");
  assert.equal(result.evidence.aiModel, "not_connected");
});
