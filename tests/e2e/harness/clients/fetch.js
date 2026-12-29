// SPDX-License-Identifier: Apache-2.0
// An ordinary HTTPS client in Node: nothing here says which certificates to trust.
const request = require("https").get(process.argv[2], { timeout: 20000 }, (reply) => {
  if (reply.statusCode !== 200) {
    console.error(`HTTP ${reply.statusCode}`);
    process.exitCode = 1;
  }
  reply.pipe(process.stdout);
});
request.on("timeout", () => request.destroy(new Error("timeout")));
request.on("error", (error) => {
  console.error(String(error));
  process.exitCode = 1;
});
