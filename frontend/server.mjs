import { local } from "./network.mjs";
import { apiResponseHeaders } from "./public/login.mjs";
import http from "node:http";
import { readFile } from "node:fs/promises";
const host = "127.0.0.1:5173";
const files = {
  "/": "text/html",
  "/console.css": "text/css",
  "/app.js": "text/javascript",
  "/report.mjs": "text/javascript",
  "/login.mjs": "text/javascript",
  "/notifications.mjs": "text/javascript",
  "/escalations.mjs": "text/javascript",
  "/hunting.mjs": "text/javascript",
  "/retention.mjs": "text/javascript",
  "/map.js": "text/javascript",
  "/icons.js": "text/javascript",
  "/terrain.webp": "image/webp",
  "/regular.ttf": "font/ttf",
  "/bold.ttf": "font/ttf",
  "/display.ttf": "font/ttf",
};
http
  .createServer(async (req, res) => {
    const end = (n, msg) => {
      res.writeHead(n);
      res.end(msg);
    };
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    );
    if (
      req.headers.host !== host ||
      (req.headers.origin && req.headers.origin !== "http://" + host)
    )
      return end(403);
    const path = req.url.split("?")[0];
    if (path.startsWith("/local/")) {
      if (req.method !== "POST" || req.headers.origin !== "http://" + host)
        return end(403);
      try {
        return await local(req, res, path);
      } catch {
        return end(502);
      }
    }
    if (path.startsWith("/api/v1/")) {
      if (
        !["GET", "POST"].includes(req.method) ||
        (req.method === "POST" && req.headers.origin !== "http://" + host)
      )
        return end(403);
      const headers = {
        accept: "application/json",
        "content-type": "application/json",
      };
      if (req.headers.authorization)
        headers.authorization = req.headers.authorization;
      const proxy = http.request(
        {
          hostname: "127.0.0.1",
          port: 8001,
          path: req.url,
          method: req.method,
          headers,
        },
        (r) => {
          res.writeHead(r.statusCode, apiResponseHeaders(r.statusCode, r.headers));
          r.on("error", () => res.destroy()).pipe(res);
        },
      );
      proxy.setTimeout(20000, () => proxy.destroy());
      proxy.on("error", () => (res.headersSent ? res.destroy() : end(502)));
      req.pipe(proxy);
      return;
    }
    if (!Object.hasOwn(files, path) || req.method !== "GET") return end(404);
    try {
      const data = await readFile(
        new URL(
          "./public" + (path === "/" ? "/index.html" : path),
          import.meta.url,
        ),
      );
      res.setHeader("Content-Type", files[path]);
      res.end(data);
    } catch {
      end(404);
    }
  })
  .listen(5173, "127.0.0.1", () =>
    console.log("CYBERNEX dashboard  http://" + host),
  );
