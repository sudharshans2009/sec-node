import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { compileSecCode } from "../packages/sec-management/management.js";
import {
  parseSecArtifact,
  inspectSecArtifact,
} from "../packages/sec-compiler/parser.js";

describe("SEC binary parser", () => {
  it("parses a compiled SEC2 artifact without evaluating its source", () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const artifact = compileSecCode(
      `export function add(a, b) { return a + b; }`,
      `export default {
        version: "2.0",
        name: "calculator",
        users: { root: { permissions: ["add"] } }
      };`,
      {
        privateKeyPem: privateKey
          .export({ type: "pkcs8", format: "pem" })
          .toString(),
        publicKeyPem: publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
        password: "test-password",
      },
    );
    const parsed = parseSecArtifact(artifact);
    assert.equal(parsed.format, "SEC");
    assert.equal(parsed.version, "2.0");
    assert.equal(inspectSecArtifact(parsed).encrypted, true);
    assert.throws(() => parseSecArtifact("SEC_RESOURCE({});"), /binary data/);
    assert.throws(
      () => parseSecArtifact(Buffer.from("SEC2\0\0\0\x02{}")),
      /INVALID_RESOURCE/,
    );
    const headerLen = artifact.readUInt32BE(4);
    const header = JSON.parse(
      artifact.subarray(8, 8 + headerLen).toString("utf8"),
    );
    const ciphertext = artifact.subarray(8 + headerLen);
    for (const mutate of [
      (h) => delete h.metadata.source,
      (h) => delete h.metadata.resourceVersion,
      (h) => delete h.policy.version,
      (h) => delete h.policy.name,
    ]) {
      const brokenHeader = structuredClone(header);
      mutate(brokenHeader);
      const headerBytes = Buffer.from(JSON.stringify(brokenHeader), "utf8");
      const broken = Buffer.allocUnsafe(
        8 + headerBytes.length + ciphertext.length,
      );
      Buffer.from("SEC2").copy(broken, 0);
      broken.writeUInt32BE(headerBytes.length, 4);
      headerBytes.copy(broken, 8);
      ciphertext.copy(broken, 8 + headerBytes.length);
      assert.throws(() => parseSecArtifact(broken), /INVALID_RESOURCE/);
    }
  });
});
