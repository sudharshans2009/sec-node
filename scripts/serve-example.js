import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(fileURLToPath(new URL("../", import.meta.url)));
const port = Number(process.env.SEC_EXAMPLE_PORT || 4173);
const contentTypes = new Map([
  [".css", "text/css; charset=utf-8"],
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
]);
const allowedFiles = new Set([
  "/examples/calculator-demo/index.html",
  "/examples/calculator-demo/app.js",
  "/examples/calculator-demo/style.css",
  "/examples/calculator-demo/src/calculator.sec.bin",
  "/keys/sec-public.pem",
  "/packages/sec-browser/index.js",
  "/packages/sec-browser/module-graph.js",
  "/packages/sec-common/canonical.js",
  "/packages/sec-common/module-facade.js",
  "/packages/sec-common/module-linker.js",
  "/packages/sec-compiler/parser.js",
  "/node_modules/acorn/dist/acorn.mjs",
]);

const server = http.createServer((request, response) => {
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { Allow: "GET, HEAD" }).end();
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(
      new URL(request.url, "http://localhost").pathname,
    );
  } catch {
    response.writeHead(400).end("Bad request");
    return;
  }
  if (pathname === "/") pathname = "/examples/calculator-demo/";
  if (pathname.endsWith("/")) pathname += "index.html";
  if (!allowedFiles.has(pathname)) {
    response.writeHead(404).end("Not found");
    return;
  }

  const filePath = path.resolve(root, `.${pathname}`);

  fs.stat(filePath, (statError, stats) => {
    if (statError || !stats.isFile()) {
      response.writeHead(404).end("Not found");
      return;
    }

    response.writeHead(200, {
      "Content-Type":
        contentTypes.get(path.extname(filePath)) || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    if (request.method === "HEAD") {
      response.end();
      return;
    }
    fs.createReadStream(filePath).pipe(response);
  });
});

server.listen(port, "127.0.0.1", () => {
  console.log(
    `Calculator demo: http://127.0.0.1:${port}/examples/calculator-demo/`,
  );
});
