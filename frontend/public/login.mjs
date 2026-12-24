// Retry advice is accepted only as the bounded delta-seconds sent by CYBERNEX.
export function loginRetrySeconds(raw) {
  if (typeof raw !== "string" || !/^[1-9][0-9]?$/.test(raw)) return null;
  const seconds = Number(raw);
  return seconds <= 60 ? seconds : null;
}

export function loginThrottleMessage(raw) {
  const seconds = loginRetrySeconds(raw);
  return seconds === null
    ? "Too many login attempts. Wait briefly and try again."
    : `Too many login attempts. Try again in ${seconds} second${seconds === 1 ? "" : "s"}.`;
}

export function apiResponseHeaders(status, upstream) {
  const headers = { "Content-Type": "application/json" };
  const seconds = loginRetrySeconds(upstream["retry-after"]);
  if (status === 429 && seconds !== null) headers["Retry-After"] = String(seconds);
  return headers;
}
