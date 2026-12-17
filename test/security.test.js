import test from "node:test";
import assert from "node:assert/strict";
import { authorizeRequest, consumeRateLimit } from "../src/security.js";
test("API key is required in production", () => {
  const oldMode = process.env.NODE_ENV;
  const oldKey = process.env.API_KEY;
  process.env.NODE_ENV = "production";
  process.env.API_KEY = "test-secret";
  assert.equal(authorizeRequest({headers:{authorization:"Bearer test-secret"}}), true);
  assert.equal(authorizeRequest({headers:{authorization:"Bearer wrong"}}), false);
  assert.equal(authorizeRequest({headers:{}}), false);
  if (oldMode === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = oldMode;
  if (oldKey === undefined) delete process.env.API_KEY; else process.env.API_KEY = oldKey;
});
test("development permits requests when no shared key is configured", () => {
  const oldMode = process.env.NODE_ENV;
  const oldKey = process.env.API_KEY;
  process.env.NODE_ENV = "development";
  delete process.env.API_KEY;
  assert.equal(authorizeRequest({headers:{}}), true);
  if (oldMode === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = oldMode;
  if (oldKey === undefined) delete process.env.API_KEY; else process.env.API_KEY = oldKey;
});
test("rate limiter blocks request 61 in a one-minute window", () => {
  const req = {socket:{remoteAddress:"test-client"}};
  let result;
  for (let i=0;i<61;i++) result = consumeRateLimit(req, 1_000);
  assert.equal(result.allowed, false);
  assert.equal(result.remaining, 0);
});

test("authentication rate limiter blocks the 11th attempt in 15 minutes", async () => {
  const { consumeAuthRateLimit } = await import("../src/security.js");
  const req = { socket: { remoteAddress: "auth-test-client" } };
  let result;
  for (let i = 0; i < 10; i++) result = consumeAuthRateLimit(req, 5_000);
  assert.equal(result.allowed, true);
  result = consumeAuthRateLimit(req, 5_000);
  assert.equal(result.allowed, false);
  assert.equal(result.remaining, 0);
  result = consumeAuthRateLimit(req, 905_001);
  assert.equal(result.allowed, true);
});
