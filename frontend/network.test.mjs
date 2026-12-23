import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { lookup, interfaces, search, local } from "./network.mjs";

test("Only public addresses receive a country estimate", () => {
  for (const [ip, scope] of [
    ["192.168.1.42", "Private"],
    ["10.0.0.7", "Private"],
    ["172.30.0.1", "Private"],
    ["fc00::1", "Private"],
    ["fe80::1%12", "Link-local"],
    ["169.254.30.1", "Link-local"],
    ["127.0.0.1", "Loopback"],
    ["::1", "Loopback"],
    ["192.0.2.42", "Reserved"],
    ["2001:db8::1", "Reserved"],
    ["100.64.0.1", "Shared"],
    ["0.0.0.0", "Unspecified"],
  ]) {
    const info = lookup(ip);
    assert.equal(info.scope, scope, ip);
    assert.equal(info.cc, null, ip);
  }
});
test("Mapped IPv6 addresses match the corresponding IPv4 record", () => {
  const mapped = lookup("::ffff:192.168.1.1");
  assert.equal(mapped.normalized, "192.168.1.1");
  assert.equal(mapped.scope, "Private");
  assert.equal(mapped.cc, null);
});
test("Invalid and malformed addresses do not produce a location", () => {
  for (const invalid of [
    "",
    "-",
    "999.1.1.1",
    "8.8.8.8%13",
    "::1%",
    "127.0.0.1:8001",
    "192.168.1.42/24",
    "example.com",
    "a".repeat(90),
    null,
    {},
  ])
    assert.equal(lookup(invalid), null);
});
test("Bundled IPv4 and IPv6 databases work offline", () => {
  assert.equal(lookup("8.8.8.8").cc, "US");
  assert.match(lookup("2606:4700:4700::1111").cc, /^[A-Z]{2}$/);
});
test("City prefix and alias search returns coordinates and region", () => {
  const [place] = search("Bangalore");
  assert.equal(place.name, "Bengaluru");
  assert.equal(place.region, "Karnataka");
  assert.equal(place.cc, "IN");
  assert.ok(
    Math.abs(place.lat - 12.97) < 0.1 && Math.abs(place.lng - 77.59) < 0.1,
  );
  assert.deepEqual(search(" Bengaluru "), search("bangalore"));
  assert.deepEqual(search("  "), []);
  assert.deepEqual(search("a"), []);
  assert.ok(search("sa").length <= 20);
});
test("Adapter discovery filters internal interfaces and omits MAC addresses", () => {
  const wifi = {
    address: "192.168.1.42",
    family: "IPv4",
    mac: "00:00:00:00:00:00",
    internal: false,
  };
  const r = interfaces(() => ({
    "Wi-Fi": [wifi],
    Loopback: [{ internal: true, address: "127.0.0.1" }],
  }));
  assert.deepEqual(r.adapters, [
    { name: "Wi-Fi", address: wifi.address, family: "IPv4" },
  ]);
});
test("Blocked adapter access keeps manual entry available", () => {
  const blocked = interfaces(() => {
    throw Error("EPERM");
  });
  assert.deepEqual(blocked.adapters, []);
  assert.equal(blocked.unavailable, true);
});
async function request(path, body, auth = "Bearer fixture") {
  const req = Readable.from([Buffer.from(JSON.stringify(body))]);
  req.headers = { authorization: auth };
  let status, data;
  await local(
    req,
    {
      writeHead(n) {
        status = n;
      },
      end(text) {
        data = JSON.parse(text);
      },
    },
    path,
  );
  return { status, data };
}
test("Local helpers require authentication and restrict adapter inventory to admins", async (t) => {
  let role = "viewer";
  const mock = t.mock.method(globalThis, "fetch", async (url, opts) => {
    assert.equal(url, "http://127.0.0.1:8001/api/v1/auth/me");
    assert.equal(opts.headers.Authorization, "Bearer fixture");
    assert.equal(opts.body, undefined);
    return Response.json({ role });
  });
  assert.equal((await request("/local/interfaces", {}, "")).status, 401);
  assert.equal(mock.mock.callCount(), 0);
  assert.equal((await request("/local/interfaces", {})).status, 403);
  const resp = await request("/local/lookup", { ips: ["8.8.8.8"] });
  assert.equal(resp.data[0].cc, "US");
  role = "analyst";
  assert.equal((await request("/local/interfaces", {})).status, 403);
  assert.equal(
    (await request("/local/lookup", { ips: Array(501).fill("::1") })).status,
    400,
  );
  role = "unknown";
  assert.equal((await request("/local/cities", { q: "berlin" })).status, 403);
  role = "admin";
  assert.equal((await request("/local/interfaces", {})).status, 200);
});
