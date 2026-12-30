// Phase 0/1 UI server — serves the dashboard static files and proxies
// SSE streams to the control plane API.
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 80;
const UI_DIR = path.join(__dirname);

const server = http.createServer((req, res) => {
  let url = req.url === "/" ? "/index.html" : req.url;
  const filePath = path.join(UI_DIR, url);

  // Serve static files from the UI directory.
  fs.readFile(filePath, (err, content) => {
    if (err) {
      if (err.code === "ENOENT") {
        // Fallback: proxy SSE or API to control plane if requested.
        if (url.startsWith("/api") || url.startsWith("/stream")) {
          proxyReq(req, res);
          return;
        }
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("Not found");
        return;
      }
      res.writeHead(500);
      res.end("Server error");
      return;
    });

    const ext = path.extname(filePath);
    const contentType = ext === ".html" ? "text/html" : ext === ".js" ? "application/javascript" : ext === ".css" ? "text/css" : "text/plain";
    res.writeHead(200, { "Content-Type": contentType });
    res.end(content);
  });
});

function proxyReq(req, res) {
  const target = process.env.KORISEC_API_BASE || "http://control-plane:8080";
  const url = new URL(req.url, target);
  const options = {
    hostname: url.hostname,
    port: url.port,
    path: url.pathname + url.search,
    method: req.method,
    headers: req.headers,
  };
  const proxyReq = require("http").request(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode, proxyRes.headers);
    proxyRes.pipe(res);
  });
  proxyReq.on("error", (e) => {
    res.writeHead(502, { "Content-Type": "text/plain" });
    res.end("Proxy error: " + e.message);
  });
  if (req.method === "POST" || req.method === "PUT") {
    req.pipe(proxyReq);
  } else {
    proxyReq.end();
  }
}

server.listen(PORT, () => {
  console.log(`KoriSec UI listening on :${PORT}`);
});
