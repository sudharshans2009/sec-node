import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  analyzeSecFile,
  encryptAndSign,
} from "../packages/sec-compiler/compiler.js";

const source = `
  export async function add(left, right) {
    return Number(left) + Number(right);
  }
  export default { add };
`;

const policy = `
  export default {
    version: "2.0",
    name: "calculator",
    users: { root: { permissions: ["add"] } }
  };
`;

describe("SEC compiler", () => {
  it("extracts static policy and validates permissions against normal ESM exports", () => {
    const compiled = analyzeSecFile(source, policy, "/tmp/calculator.js");
    assert.deepEqual(compiled.exports, ["add"]);
    assert.deepEqual(compiled.policy.users.root, ["add"]);
    assert.equal(compiled.metadata.source, "calculator.js");
    assert.match(compiled.metadata.sourceHash, /^[a-f0-9]{64}$/);
    assert.equal(compiled.source, source);
  });

  it("rejects permissions that refer to undeclared exports", () => {
    const invalid = policy.replace('"add"', '"missing"');
    assert.throws(
      () => analyzeSecFile(source, invalid),
      /Unknown SEC export permission/,
    );
  });

  it("rejects non-Ed25519 signing keys", () => {
    const compiled = analyzeSecFile(source, policy);
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });

    assert.throws(
      () =>
        encryptAndSign(compiled, {
          password: "test-password",
          privateKeyPem: privateKey.export({
            type: "pkcs8",
            format: "pem",
          }),
          publicKeyPem: publicKey.export({
            type: "spki",
            format: "pem",
          }),
        }),
      /SEC signing keys must be Ed25519/,
    );
  });

  it("rejects executable sidecar values rather than evaluating them", () => {
    const executable = policy.replace('name: "calculator"', "name: getName()");
    assert.throws(() => analyzeSecFile(source, executable), /static literals/);
  });

  it("rejects executable statements outside the static policy export", () => {
    const executable = `${policy}\nthrow new Error("must never run");`;
    assert.throws(
      () => analyzeSecFile(source, executable),
      /default-export a static object/,
    );
  });
});
