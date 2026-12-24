import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

describe("Node calculator example", () => {
  it("runs the standalone root user's demo artifact", () => {
    const result = spawnSync(
      process.execPath,
      ["examples/calculator-demo/node.js"],
      {
        cwd: process.cwd(),
        encoding: "utf8",
        env: {
          ...process.env,
          SEC_USERNAME: "root",
          SEC_PASSWORD: "demo-password",
        },
      },
    );

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /add\(12, 3\) = 15/);
    assert.match(result.stdout, /subtract\(12, 3\) = 9/);
    assert.match(result.stdout, /multiply\(12, 3\) = 36/);
    assert.match(result.stdout, /divide\(12, 3\) = 4/);
  });
});
