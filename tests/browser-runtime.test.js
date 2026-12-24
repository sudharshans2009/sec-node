import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { compileSecCode } from "../packages/sec-management/management.js";
import browserSec from "../packages/sec-browser/index.js";
import { buildSecModuleGraph } from "../packages/sec-browser/module-graph.js";

function graphRecord(source, sourceName, url, permissions = ["calculate"]) {
  return {
    artifactUrl: new URL(url),
    artifact: {
      metadata: { source: sourceName },
      policy: { users: { root: permissions } },
    },
    source,
  };
}

describe("SEC browser runtime", () => {
  it("verifies and runs a signed encrypted ESM artifact", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const privatePem = privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();
    const publicPem = publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
    const artifact = compileSecCode(
      `export async function add(a, b) { return a + b; }
       export default { add };`,
      `export default {
        version: "2.0",
        name: "calculator",
        users: { root: { permissions: ["add"] } }
      };`,
      {
        privateKeyPem: privatePem,
        publicKeyPem: publicPem,
        password: "root-password",
      },
    );
    const previousDocument = Object.getOwnPropertyDescriptor(
      globalThis,
      "document",
    );
    const previousCrypto = Object.getOwnPropertyDescriptor(
      globalThis,
      "crypto",
    );
    const previousFetch = Object.getOwnPropertyDescriptor(globalThis, "fetch");
    Object.defineProperty(globalThis, "document", {
      configurable: true,
      value: { baseURI: "https://example.test/" },
    });
    Object.defineProperty(globalThis, "crypto", {
      configurable: true,
      value: crypto.webcrypto,
    });
    Object.defineProperty(globalThis, "fetch", {
      configurable: true,
      value: async () => new Response(artifact, { status: 200 }),
    });

    try {
      const calculator = browserSec.import("calculator", {
        username: "root",
        password: "root-password",
        trustedPublicKeyPem: publicPem,
        artifacts: {
          calculator: "calculator.sec.bin",
        },
      });
      await calculator.ready();
      assert.equal(await calculator.add(2, 3), 5);
      await assert.rejects(calculator.missing(), /permission denied/);
    } finally {
      for (const [name, descriptor] of [
        ["document", previousDocument],
        ["crypto", previousCrypto],
        ["fetch", previousFetch],
      ]) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else delete globalThis[name];
      }
    }
  });

  it("enforces distinct operation grants for browser users", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const privatePem = privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();
    const publicPem = publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
    const artifact = compileSecCode(
      `export function viewReport() { return "Quarterly report"; }
       export function createReport(title) { return "Created report: " + title; }
       export function deleteReport(title) { return "Deleted report: " + title; }`,
      `export default {
        version: "2.0",
        name: "multiuser-reports",
        users: {
          viewer: { permissions: ["viewReport"] },
          editor: { permissions: ["viewReport", "createReport"] },
          admin: { permissions: ["*"] }
        }
      };`,
      {
        privateKeyPem: privatePem,
        publicKeyPem: publicPem,
        password: "root-password",
      },
    );
    const previousDocument = Object.getOwnPropertyDescriptor(
      globalThis,
      "document",
    );
    const previousCrypto = Object.getOwnPropertyDescriptor(
      globalThis,
      "crypto",
    );
    const previousFetch = Object.getOwnPropertyDescriptor(globalThis, "fetch");
    Object.defineProperty(globalThis, "document", {
      configurable: true,
      value: { baseURI: "https://example.test/" },
    });
    Object.defineProperty(globalThis, "crypto", {
      configurable: true,
      value: crypto.webcrypto,
    });
    Object.defineProperty(globalThis, "fetch", {
      configurable: true,
      value: async () => new Response(artifact, { status: 200 }),
    });

    const userApi = (username) =>
      browserSec.import("reports", {
        username,
        password: "root-password",
        trustedPublicKeyPem: publicPem,
        artifacts: { reports: "reports.sec.bin" },
      });

    try {
      const viewer = userApi("viewer");
      const editor = userApi("editor");
      const admin = userApi("admin");

      assert.equal(await viewer.viewReport(), "Quarterly report");
      await assert.rejects(viewer.createReport("Q2"), /permission denied/);
      assert.equal(await editor.createReport("Q2"), "Created report: Q2");
      await assert.rejects(editor.deleteReport("Q1"), /permission denied/);
      assert.equal(await admin.deleteReport("Q1"), "Deleted report: Q1");
    } finally {
      for (const [name, descriptor] of [
        ["document", previousDocument],
        ["crypto", previousCrypto],
        ["fetch", previousFetch],
      ]) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else delete globalThis[name];
      }
    }
  });

  it("maps relative JS imports to SEC artifacts and preserves plain-JS fallback", async () => {
    const root = graphRecord(
      `import { multiply } from "./calc-util.js";
       export function calculate(value) { return multiply(value, 2); }`,
      "calc.js",
      "https://example.test/app/calc.sec.bin",
    );
    const secureDependency = graphRecord(
      `export function multiply(value, by) { return value * by; }`,
      "calc-util.js",
      "https://example.test/app/calc-util.sec.bin",
      ["multiply"],
    );
    const sourceModules = [];
    const fetches = [];
    const rootUrl = await buildSecModuleGraph(root, {
      username: "root",
      async fetchSecArtifact(url, allowMissing = false) {
        fetches.push(url.href);
        if (url.href === secureDependency.artifactUrl.href)
          return secureDependency;
        if (allowMissing) return null;
        throw new Error("Missing test artifact");
      },
      createModuleUrl(source) {
        const url = `blob:test/${sourceModules.length}`;
        sourceModules.push({ url, source });
        return url;
      },
    });

    assert.deepEqual(fetches, ["https://example.test/app/calc-util.sec.bin"]);
    assert.equal(rootUrl, "blob:test/3");
    assert.match(sourceModules[2].source, /from "blob:test\/1"/);

    const plainRoot = graphRecord(
      `import { triple } from "./helper.js";
       export function calculate(value) { return triple(value); }
       export function getUrl() { return import.meta.url; }`,
      "calc.js",
      "https://example.test/app/calc.sec.bin",
    );
    plainRoot.artifact.policy.users.root = ["calculate", "getUrl"];
    const plainSources = [];
    await buildSecModuleGraph(plainRoot, {
      username: "root",
      async fetchSecArtifact(_url, allowMissing = false) {
        if (allowMissing) return null;
        throw new Error("Missing test artifact");
      },
      createModuleUrl(source) {
        const url = `blob:plain/${plainSources.length}`;
        plainSources.push(source);
        return url;
      },
    });
    assert.match(
      plainSources[0],
      /from "https:\/\/example\.test\/app\/helper\.js"/,
    );
    assert.match(plainSources[0], /"https:\/\/example\.test\/app\/calc\.js"/);
  });

  it("rejects cyclic browser SEC graphs instead of producing broken Blob links", async () => {
    const root = graphRecord(
      `import { other } from "./other.js";
       export function calculate(value) { return other(value); }`,
      "root.js",
      "https://example.test/app/root.sec.bin",
    );
    const other = graphRecord(
      `import { calculate } from "./root.js";
       export function other(value) { return calculate(value); }`,
      "other.js",
      "https://example.test/app/other.sec.bin",
      ["other"],
    );

    await assert.rejects(
      buildSecModuleGraph(root, {
        username: "root",
        async fetchSecArtifact(url, allowMissing = false) {
          if (url.href === other.artifactUrl.href) return other;
          if (allowMissing) return null;
          throw new Error("Missing test artifact");
        },
        createModuleUrl(source) {
          return `blob:cycle/${source.length}`;
        },
      }),
      /SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED/,
    );
  });
});
