// Self-host UI: serve the dashboard and proxy API/SSE traffic to the control plane.
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 80;
const UI_DIR = path.join(__dirname);
const API_BASE = process.env.KORISEC_API_BASE || "http://control-plane:8080";

function loadApiKey() {
  const direct = (process.env.KORISEC_API_KEY || "").trim();
  if (direct) return direct;
  const filePath = (process.env.KORISEC_API_KEY_FILE || "").trim();
  if (!filePath) return "";
  try {
    return fs.readFileSync(filePath, "utf8").trim();
  } catch {
    return "";
  }
}

const API_KEY = loadApiKey();

function contentType(filePath) {
  const ext = path.extname(filePath);
  if (ext === ".html") return "text/html; charset=utf-8";
  if (ext === ".js") return "application/javascript; charset=utf-8";
  if (ext === ".css") return "text/css; charset=utf-8";
  if (ext === ".json") return "application/json; charset=utf-8";
  if (ext === ".svg") return "image/svg+xml";
  if (ext === ".png") return "image/png";
  return "text/plain; charset=utf-8";
}

function proxyReq(req, res) {
  const target = new URL(req.url, API_BASE);
  const headers = { ...req.headers, host: target.host };
  if (API_KEY && !headers.authorization) {
    headers.authorization = `Bearer ${API_KEY}`;
  }
  const upstream = http.request(
    {
      hostname: target.hostname,
      port: target.port || 80,
      path: target.pathname + target.search,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    }
  );
  upstream.on("error", (err) => {
    res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Proxy error: " + err.message);
  });
  if (req.method === "GET" || req.method === "HEAD") {
    upstream.end();
  } else {
    req.pipe(upstream);
  }
}

const server = http.createServer((req, res) => {
  const urlPath = decodeURIComponent((req.url || "/").split("?")[0]);
  const relative = urlPath === "/" ? "/index.html" : urlPath;
  const filePath = path.normalize(path.join(UI_DIR, relative));
  if (!filePath.startsWith(UI_DIR)) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Forbidden");
    return;
  }

  fs.readFile(filePath, (err, content) => {
    if (!err) {
      res.writeHead(200, { "Content-Type": contentType(filePath) });
      res.end(content);
      return;
    }
    if (err.code === "ENOENT") {
      proxyReq(req, res);
      return;
    }
    res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Server error");
  });
});

server.listen(PORT, () => {
  console.log(`KoriSec UI listening on :${PORT}`);
});
