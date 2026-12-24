import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const temporaryDirectory = fs.mkdtempSync(
  path.join(os.tmpdir(), "sec-node-package-check-"),
);

try {
  const packedOutput = execFileSync(
    "npm",
    [
      "pack",
      "--json",
      "--ignore-scripts",
      "--pack-destination",
      temporaryDirectory,
    ],
    { cwd: repositoryRoot, encoding: "utf8" },
  );
  const [{ filename }] = JSON.parse(packedOutput);
  const archivePath = path.join(temporaryDirectory, filename);
  const consumerDirectory = path.join(temporaryDirectory, "consumer");
  fs.mkdirSync(consumerDirectory);
  fs.writeFileSync(
    path.join(consumerDirectory, "package.json"),
    JSON.stringify({ private: true, type: "module" }),
  );

  execFileSync(
    "npm",
    [
      "install",
      "--offline",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      archivePath,
    ],
    { cwd: consumerDirectory, stdio: "inherit" },
  );

  const consumerTest = `
    import assert from "node:assert/strict";
    import sec from "sec-node";
    import browserSec from "sec-node/browser";
    import * as compiler from "sec-node/compiler";
    import * as parser from "sec-node/parser";
    import * as management from "sec-node/management";
    import * as runtime from "sec-node/runtime";

    assert.equal(typeof sec.init, "function");
    assert.equal(typeof browserSec.import, "function");
    assert.equal(typeof compiler.analyzeSecFile, "function");
    assert.equal(typeof parser.parseSecArtifact, "function");
    assert.equal(typeof management.verifySec, "function");
    assert.equal(typeof runtime.createSecRuntime, "function");
  `;
  execFileSync(
    process.execPath,
    ["--input-type=module", "--eval", consumerTest],
    { cwd: consumerDirectory, stdio: "inherit" },
  );

  const packageDirectory = path.join(
    consumerDirectory,
    "node_modules",
    "sec-node",
  );
  const packageMetadata = JSON.parse(
    fs.readFileSync(path.join(packageDirectory, "package.json"), "utf8"),
  );
  assert.ok(packageMetadata.exports["./cli"]);
  assert.ok(packageMetadata.bin["sec-node"]);
  execFileSync(
    process.execPath,
    [path.join(packageDirectory, "packages/sec-compiler/cli.js"), "init"],
    { cwd: consumerDirectory, stdio: "inherit" },
  );
  assert.ok(fs.existsSync(path.join(consumerDirectory, "sec.config.mjs")));

  for (const declarationPath of [
    "types/index.d.ts",
    "types/browser.d.ts",
    "types/compiler.d.ts",
    "types/parser.d.ts",
  ]) {
    assert.ok(
      fs.existsSync(path.join(packageDirectory, declarationPath)),
      `Packed package is missing ${declarationPath}`,
    );
  }
  for (const documentationPath of [
    "ROADMAP.md",
    "docs/USER_GUIDE.md",
    "docs/TROUBLESHOOTING.md",
  ]) {
    assert.ok(
      fs.existsSync(path.join(packageDirectory, documentationPath)),
      `Packed package is missing ${documentationPath}`,
    );
  }
} finally {
  fs.rmSync(temporaryDirectory, { recursive: true, force: true });
}
