import { describe, it } from "node:test";
import assert from "node:assert/strict";
import calculator from "../examples/calculator-demo/src/calculator.js";

describe("calculator example operations", () => {
  it("supports the four arithmetic operations", async () => {
    assert.equal(await calculator.add("12", "3"), 15);
    assert.equal(await calculator.subtract("12", "3"), 9);
    assert.equal(await calculator.multiply("12", "3"), 36);
    assert.equal(await calculator.divide("12", "3"), 4);
  });

  it("rejects division by zero and invalid numeric input", async () => {
    await assert.rejects(calculator.divide("12", "0"), /Cannot divide by zero/);
    await assert.rejects(calculator.add("x", "3"), /Enter valid numbers/);
  });

  it("defines only the root user with calculator permissions", async () => {
    const { parseSecPolicy } =
      await import("../packages/sec-compiler/policy.js");
    const fs = await import("node:fs");
    const sidecar = fs.readFileSync(
      new URL(
        "../examples/calculator-demo/src/calculator.sec.js",
        import.meta.url,
      ),
      "utf8",
    );
    const policy = parseSecPolicy(sidecar);
    assert.deepEqual(Object.keys(policy.users), ["root"]);
    assert.equal(policy.users.root.permissions.length, 4);
  });
});
