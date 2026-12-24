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
  });
});
