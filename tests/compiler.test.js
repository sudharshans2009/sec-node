import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  analyzeSecFile,
  buildSecBundle,
  encryptAndSign,
  parseSecPolicy,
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

  it("handles rest/assignment destructuring and default function exports", () => {
    const destructured = `
      export const { a = 1, ...restObj } = { a: 2, b: 3 };
      export const [first = 0, ...restArr] = [1, 2, 3];
      export default function fallback() { return a + first; }
    `;
    const destructuredPolicy = `
      export default {
        version: "2.0",
        name: "destructured",
        users: { root: { permissions: ["a", "restObj", "first", "restArr", "default"] } }
      };
    `;
    const compiled = analyzeSecFile(destructured, destructuredPolicy);
    assert.deepEqual(compiled.exports, [
      "a",
      "restObj",
      "first",
      "restArr",
      "default",
    ]);
  });

  it("rejects array or null policy user definitions", () => {
    assert.throws(
      () =>
        parseSecPolicy(
          `export default { version: "2.0", name: "bad", users: [{ permissions: ["add"] }] };`,
        ),
      /version 2.0, a name, and users/,
    );
    assert.throws(
      () =>
        parseSecPolicy(
          `export default { version: "2.0", name: "bad", users: { root: null } };`,
        ),
      /requires permissions for user root/,
    );
  });

  it("rejects dotted prefix permissions that do not match an exact export", () => {
    const dotted = policy.replace('"add"', '"ad"');
    assert.throws(
      () => analyzeSecFile(source, dotted),
      /Unknown SEC export permission/,
    );
  });

  it("rejects unbundled root-relative and query-string imports in bundles", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-bundle-dep-"));
    const src = path.join(directory, "src");
    fs.mkdirSync(src, { recursive: true });
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const keys = {
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    };
    const write = (name, code) => {
      fs.writeFileSync(path.join(src, `${name}.js`), code);
      fs.writeFileSync(
        path.join(src, `${name}.sec.js`),
        `export default { version: "2.0", name: "${name}", users: { root: { permissions: ["run"] } } };`,
      );
    };
    try {
      write(
        "entry",
        `import { x } from "./missing.js?v=1"; export function run() { return x; }`,
      );
      assert.throws(
        () =>
          buildSecBundle({ source: { directory: "./src" } }, "src/entry.js", {
            root: directory,
            ...keys,
            password: "pw",
          }),
        /SEC bundle dependency is not a configured source module/,
      );
      write(
        "entry",
        `import { x } from "/outside.js"; export function run() { return x; }`,
      );
      assert.throws(
        () =>
          buildSecBundle({ source: { directory: "./src" } }, "src/entry.js", {
            root: directory,
            ...keys,
            password: "pw",
          }),
        /SEC bundle dependency is not a configured source module/,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
