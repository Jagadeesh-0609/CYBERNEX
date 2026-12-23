import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { hostname, networkInterfaces } from "node:os";
import { isIP } from "node:net";
import ipaddr from "./data/ipaddr.cjs";

const databases = new Map();
function database(key) {
  if (!databases.has(key))
    databases.set(
      key,
      gunzipSync(
        readFileSync(new URL("./data/" + key + ".gz", import.meta.url)),
      ),
    );
  return databases.get(key);
}
let places;
const normalize = (s) =>
  s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
export function search(q) {
  if (typeof q !== "string" || q.length < 2 || q.length > 100) return [];
  const term = normalize(q.trim()).replace(/^bangalore$/, "bengaluru");
  if (term.length < 2) return [];
  if (!places)
    places = JSON.parse(database("cities").toString()).map(
      ([name, region, cc, lat, lng]) => ({
        name,
        region,
        cc,
        lat,
        lng,
        key: normalize(name),
      }),
    );
  const matches = [];
  for (const site of places) {
    if (site.key.startsWith(term)) matches.push(site);
  }
  return matches.sort((a, b) => a.key.length - b.key.length).slice(0, 20);
}
// Fixed-width inclusive ranges. Both 128-bit endpoints remain byte arrays.
function locate(addr) {
  const key = Buffer.from(addr.toByteArray()),
    n = key.length;
  const bytes = database(n === 4 ? "ip4" : "ip6"),
    stride = n * 2 + 2;
  let low = 0,
    high = bytes.length / stride - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1,
      p = mid * stride;
    if (key.compare(bytes, p, p + n) < 0) high = mid - 1;
    else if (key.compare(bytes, p + n, p + 2 * n) > 0) low = mid + 1;
    else return bytes.toString("ascii", p + 2 * n, p + stride);
  }
  return null;
}
export function lookup(ip) {
  if (
    typeof ip !== "string" ||
    ip.length > 80 ||
    !isIP(ip.split("%")[0]) ||
    (ip.includes("%") && !ip.includes(":")) ||
    !/^([a-f0-9:.]+)(%[a-z0-9_-]+)?$/i.test(ip)
  )
    return null;
  const raw = ip.split("%")[0],
    addr = ipaddr.process(raw),
    range = addr.range();
  const scope =
    {
      private: "Private",
      uniqueLocal: "Private",
      loopback: "Loopback",
      linkLocal: "Link-local",
      reserved: "Reserved",
      carrierGradeNat: "Shared",
      multicast: "Multicast",
      unspecified: "Unspecified",
      unicast: "Public",
    }[range] || "Special use";
  return {
    ip,
    normalized: addr.toString(),
    family: "IPv" + isIP(raw),
    scope,
    cc: scope === "Public" ? locate(addr) : null,
  };
}
export function interfaces(readAdapters = networkInterfaces) {
  let nics;
  try {
    nics = readAdapters();
  } catch {
    return { host: hostname(), adapters: [], unavailable: true };
  }

  return {
    host: hostname(),
    adapters: Object.entries(nics).flatMap(([name, entries]) =>
      entries
        .filter((e) => !e.internal)
        .map((e) => ({ name, address: e.address, family: e.family })),
    ),
  };
}
export async function local(req, res, path) {
  const send = (n, value) => {
    res.writeHead(n, { "Content-Type": "application/json" });
    res.end(JSON.stringify(value));
  };
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return send(401, {});
  const check = await fetch("http://127.0.0.1:8001/api/v1/auth/me", {
    headers: { Authorization: auth },
    redirect: "error",
    signal: AbortSignal.timeout(7000),
  });
  if (!check.ok) return send(check.status, {});
  const { role } = await check.json();
  if (!["admin", "analyst", "viewer"].includes(role)) return send(403, {});
  if (path === "/local/interfaces")
    return role === "admin" ? send(200, interfaces()) : send(403, {});
  let text = "";
  req.setEncoding("utf8");
  for await (const part of req) {
    text += part;
    if (text.length > 50000) return send(413, {});
  }
  let params;
  try {
    params = JSON.parse(text);
  } catch {
    return send(400, {});
  }
  if (path === "/local/cities") return send(200, search(params?.q));
  if (
    path === "/local/lookup" &&
    Array.isArray(params?.ips) &&
    params.ips.length <= 500
  )
    return send(200, params.ips.map(lookup));
  send(400, {});
}
