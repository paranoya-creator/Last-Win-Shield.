import test from "node:test";
import assert from "node:assert/strict";
import { analyzeUrl } from "../src/analyzer.js";

test("rejects malformed and unsupported URLs",()=>{
  assert.equal(analyzeUrl("not a url").status,"invalid");
  assert.equal(analyzeUrl("javascript:alert(1)").status,"invalid");
});
test("rejects local network targets",()=>{
  assert.equal(analyzeUrl("http://127.0.0.1/admin").status,"invalid");
  assert.equal(analyzeUrl("http://192.168.1.1/").status,"invalid");
});
test("ordinary HTTPS gets cautious low-risk result",()=>{
  const r=analyzeUrl("https://example.com");
  assert.equal(r.status,"analyzed");assert.equal(r.risk,"low");
  assert.ok(r.limitations.length);
});
test("shortened links require caution",()=>{
  const r=analyzeUrl("https://bit.ly/example");
  assert.equal(r.risk,"medium");
});
test("heuristics never claim proof of safety",()=>{
  assert.ok(analyzeUrl("https://example.com").advice.some(x=>x.includes("не означает")));
});
