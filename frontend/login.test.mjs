import test from "node:test";
import assert from "node:assert/strict";
import { loginRetrySeconds, loginThrottleMessage, apiResponseHeaders } from "./public/login.mjs";

test("valid bounded retry seconds and readable login message", () => {
  assert.equal(loginRetrySeconds("1"), 1);
  assert.equal(loginRetrySeconds("60"), 60);
  assert.equal(loginThrottleMessage("1"), "Too many login attempts. Try again in 1 second.");
  assert.equal(loginThrottleMessage("60"), "Too many login attempts. Try again in 60 seconds.");
});
test("untrusted, missing and excessive headers produce generic retry message", () => {
  for (const value of [null, undefined, "0", "61", "001", "1.5", "-1", "60\nInjected", "never", ["10"], 10, " 5", "5 "]) {
    assert.equal(loginRetrySeconds(value), null);
    assert.equal(loginThrottleMessage(value), "Too many login attempts. Wait briefly and try again.");
  }
});
test("proxy preserves only validated Retry-After on 429", () => {
  assert.deepEqual(apiResponseHeaders(429, { "retry-after": "17", cookie: "not forwarded" }),
    { "Content-Type": "application/json", "Retry-After": "17" });
  for (const status of [200, 401, 403, 503]) {
    assert.deepEqual(apiResponseHeaders(status, { "retry-after": "17" }), { "Content-Type": "application/json" });
  }
  for (const raw of ["0", "61", "x", ["17"], undefined]) {
    assert.deepEqual(apiResponseHeaders(429, { "retry-after": raw }), { "Content-Type": "application/json" });
  }
});
