"use strict";

const { createServer, getConfig } = require("./proxy");

const config = getConfig();
const server = createServer(config);

server.listen(config.port, () => {
  console.log(`proxy server listening on http://127.0.0.1:${config.port}`);
});

function shutdown() {
  server.close(() => {
    process.exit(0);
  });
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
