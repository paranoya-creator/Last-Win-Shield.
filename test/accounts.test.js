import test from "node:test";
import assert from "node:assert/strict";
import { hashPassword, verifyPassword } from "../src/accounts.js";

test("password hashes are salted and verify the original password", async () => {
  const first = await hashPassword("correct horse battery staple");
  const second = await hashPassword("correct horse battery staple");
  assert.notEqual(first, second);
  assert.equal(await verifyPassword("correct horse battery staple", first), true);
  assert.equal(await verifyPassword("incorrect password", first), false);
});

test("password verification rejects malformed stored hashes", async () => {
  assert.equal(await verifyPassword("anything", "plain-text-password"), false);
  assert.equal(await verifyPassword("anything", "scrypt$bad$bad"), false);
});
