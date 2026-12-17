import test from "node:test";
import assert from "node:assert/strict";
import { checkUrlReputation } from "../src/threat-intel.js";
test("threat intelligence reports not_configured when no provider key exists", async () => {
  const previous = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  const result = await checkUrlReputation("https://example.com");
  assert.equal(result.provider, "google_safe_browsing");
  assert.equal(result.status, "not_configured");
  if (previous === undefined) delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  else process.env.GOOGLE_SAFE_BROWSING_API_KEY = previous;
});
