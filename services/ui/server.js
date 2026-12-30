# Placeholder UI server (Phase 0). Serves a minimal status page and proxies
# SSE streams to the control plane.
const http = require("http");

const PORT = process.env.PORT || 80;

const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end("KoriSec UI (Phase 0 placeholder)\\nSee /api on the control plane.\\n");
});

server.listen(PORT, () => {
  console.log(`KoriSec UI listening on :${PORT}`);
});
