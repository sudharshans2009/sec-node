import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  compileSecCode,
  createSecRuntime,
  decryptSec,
  inspectSecArtifact,
  parseSecArtifact,
  runSecOperation,
  verifySec,
} from "../packages/sec-management/index.js";

const source = `
  export async function double(value) {
    return Number(value) * 2;
  }
  export async function secret() {
    return "private";
  }
  export default { double, secret };
`;

const sidecar = `
  export default {
    version: "2.0",
    name: "safe",
    users: { alice: { permissions: ["double"] } }
  };
`;

function createArtifact() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const privatePem = privateKey
    .export({ type: "pkcs8", format: "pem" })
    .toString();
  const publicPem = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();
  const artifact = compileSecCode(source, sidecar, {
    sourcePath: "safe.js",
    privateKeyPem: privatePem,
    publicKeyPem: publicPem,
    password: "root-password",
  });
  return { artifact, publicPem };
}

function createSigningKeys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function compileArtifact(source, sourcePath, users, keys) {
  const sidecarSource = `export default ${JSON.stringify({
    version: "2.0",
    name: path.parse(sourcePath).name,
    users,
  })};`;
  return compileSecCode(source, sidecarSource, {
    sourcePath,
    ...keys,
    password: "root-password",
  });
}

describe("SEC Node API", () => {
  it("creates, verifies, decrypts, and runs an encrypted normal ESM module", async () => {
    const { artifact, publicPem } = createArtifact();
    assert.equal(Buffer.isBuffer(artifact), true);
    assert.equal(parseSecArtifact(artifact).format, "SEC");
    assert.equal(
      inspectSecArtifact(parseSecArtifact(artifact)).encrypted,
      true,
    );
    assert.equal(verifySec(artifact, publicPem).format, "SEC");
    const decrypted = decryptSec(artifact, {
      trustedPublicKeyPem: publicPem,
      password: "root-password",
    });
    assert.equal(decrypted.metadata.name, "safe");
    assert.ok(decrypted.source.includes("Number(value)"));
    assert.throws(
      () =>
        decryptSec(artifact, {
          trustedPublicKeyPem: publicPem,
          password: "wrong-password",
        }),
      /SEC_DECRYPTION_FAILED/,
    );
    assert.throws(() => verifySec(artifact, "not the signing key"));
    assert.equal(
      await runSecOperation(artifact, {
        trustedPublicKeyPem: publicPem,
        username: "alice",
        password: "root-password",
        operation: "double",
        args: [3],
      }),
      6,
    );
    await assert.rejects(
      runSecOperation(artifact, {
        trustedPublicKeyPem: publicPem,
        username: "alice",
        password: "root-password",
        operation: "secret",
      }),
      /SEC_PERMISSION_DENIED/,
    );
    assert.equal(
      await runSecOperation(artifact, {
        trustedPublicKeyPem: publicPem,
        username: "alice",
        password: "root-password",
        authProvider: {
          authenticate: async ({ username, password }) =>
            username === "alice" && password === "root-password",
        },
        operation: "double",
        args: [4],
      }),
      8,
    );
  });

  it("returns an immediate sec.import facade with async ESM operations", async () => {
    const { artifact, publicPem } = createArtifact();
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-api-test-"));
    const artifactPath = path.join(directory, "safe.sec.bin");
    fs.writeFileSync(artifactPath, artifact);
    try {
      const sec = createSecRuntime();
      sec.init({
        username: "alice",
        password: "root-password",
        trustedPublicKeyPem: publicPem,
        artifacts: {
          calculator: artifactPath,
        },
      });
      const calculator = sec.import("calculator");
      assert.equal(typeof calculator.double, "function");
      assert.equal(await calculator.double(2), 4);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("loads native SEC imports as one graph and enforces each module's permissions", async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-graph-test-"));
    const keys = createSigningKeys();
    const rootPath = path.join(directory, "root.sec.bin");
    fs.writeFileSync(
      rootPath,
      compileArtifact(
        `import childApi, { adjust } from "./child.js";
       export { adjust as exposedAdjust } from "./child.js";
       export function base(value) { return Number(value) + 1; }
       export function calculate(value) { return childApi.adjust(base(value)); }`,
        "root.js",
        {
          alice: { permissions: ["base", "calculate", "exposedAdjust"] },
          bob: { permissions: ["base", "calculate", "exposedAdjust"] },
        },
        keys,
      ),
    );
    fs.writeFileSync(
      path.join(directory, "child.sec.bin"),
      compileArtifact(
        `import { base } from "./root.js";
       export function adjust(value) { return base(value) + 2; }
       export function other() { return 0; }
       export default { adjust };`,
        "child.js",
        {
          alice: { permissions: ["adjust"] },
          bob: { permissions: ["other"] },
        },
        keys,
      ),
    );

    try {
      const alice = createSecRuntime({
        username: "alice",
        password: "root-password",
        trustedPublicKeyPem: keys.publicKeyPem,
      }).import(rootPath);
      assert.equal(await alice.calculate(2), 6);
      assert.equal(await alice.exposedAdjust(2), 5);

      const bob = createSecRuntime({
        username: "bob",
        password: "root-password",
        trustedPublicKeyPem: keys.publicKeyPem,
      }).import(rootPath);
      await assert.rejects(bob.calculate(2), /SEC_PERMISSION_DENIED/);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("uses a plain JavaScript dependency only when its SEC artifact is absent", async () => {
    const directory = fs.mkdtempSync(
      path.join(os.tmpdir(), "sec-fallback-test-"),
    );
    const keys = createSigningKeys();
    const rootPath = path.join(directory, "root.sec.bin");
    fs.writeFileSync(
      rootPath,
      compileArtifact(
        `import { triple } from "./helper.js";
       export function calculate(value) { return triple(value); }`,
        "root.js",
        { alice: { permissions: ["calculate"] } },
        keys,
      ),
    );
    fs.writeFileSync(
      path.join(directory, "helper.js"),
      "export function triple(value) { return value * 3; }",
    );
    const runtime = createSecRuntime({
      username: "alice",
      password: "root-password",
      trustedPublicKeyPem: keys.publicKeyPem,
    });

    try {
      assert.equal(await runtime.import(rootPath).calculate(4), 12);
      fs.writeFileSync(
        path.join(directory, "helper.sec.bin"),
        Buffer.from("invalid SEC artifact"),
      );
      await assert.rejects(
        runtime.import(rootPath).calculate(4),
        /INVALID_RESOURCE/,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("keeps plain dynamic imports relative and rejects secure dynamic imports", async () => {
    const directory = fs.mkdtempSync(
      path.join(os.tmpdir(), "sec-dynamic-test-"),
    );
    const keys = createSigningKeys();
    const rootPath = path.join(directory, "root.sec.bin");
    fs.writeFileSync(
      rootPath,
      compileArtifact(
        `export async function calculate(value) {
         const { triple } = await import("./helper.js");
         return triple(value);
       }`,
        "root.js",
        { alice: { permissions: ["calculate"] } },
        keys,
      ),
    );
    fs.writeFileSync(
      path.join(directory, "helper.js"),
      "export function triple(value) { return value * 3; }",
    );
    const runtime = createSecRuntime({
      username: "alice",
      password: "root-password",
      trustedPublicKeyPem: keys.publicKeyPem,
    });

    try {
      assert.equal(await runtime.import(rootPath).calculate(4), 12);
      fs.writeFileSync(
        path.join(directory, "helper.sec.bin"),
        Buffer.from("present"),
      );
      await assert.rejects(
        runtime.import(rootPath).calculate(4),
        /SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT/,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("rebases import.meta.url to the source path beside a moved artifact", async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-url-test-"));
    const keys = createSigningKeys();
    const rootPath = path.join(directory, "moved.sec.bin");
    fs.writeFileSync(
      rootPath,
      compileArtifact(
        `export function getUrl() { return import.meta.url; }`,
        "calculator.js",
        { alice: { permissions: ["getUrl"] } },
        keys,
      ),
    );

    try {
      const runtime = createSecRuntime({
        username: "alice",
        password: "root-password",
        trustedPublicKeyPem: keys.publicKeyPem,
      });
      assert.equal(
        await runtime.import(rootPath).getUrl(),
        pathToFileURL(path.join(directory, "calculator.js")).href,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
