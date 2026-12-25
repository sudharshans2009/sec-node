import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const cliPath = path.resolve("packages/sec-compiler/cli.js");

function runCli(cwd, args, extraEnv = {}) {
  const env = { ...process.env };
  for (const name of [
    "SEC_PASSWORD",
    "SEC_USERNAME",
    "SEC_SIGNING_PRIVATE_KEY",
    "SEC_SIGNING_PUBLIC_KEY",
  ]) {
    delete env[name];
  }
  Object.assign(env, extraEnv);
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    encoding: "utf8",
    env,
  });
}

describe("SEC CLI secret input", () => {
  it("initializes and builds a new Node project with ignored development keys", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-init-test-"));
    try {
      fs.writeFileSync(
        path.join(directory, "package.json"),
        JSON.stringify(
          {
            name: "sec-init-test",
            private: true,
            type: "module",
            scripts: { test: "node --test", "sec:build": "custom build" },
            customConfig: { preserved: true },
          },
          null,
          2,
        ),
      );
      const initialized = runCli(directory, ["init"]);
      assert.equal(initialized.status, 0, initialized.stderr);

      const projectPackage = JSON.parse(
        fs.readFileSync(path.join(directory, "package.json"), "utf8"),
      );
      assert.equal(projectPackage.scripts.test, "node --test");
      assert.equal(projectPackage.scripts["sec:build"], "custom build");
      assert.equal(projectPackage.scripts["sec:check"], "sec-node check");
      assert.equal(projectPackage.scripts["sec:exec"], "sec-node exec");
      assert.deepEqual(projectPackage.customConfig, { preserved: true });

      const configPath = path.join(directory, "sec.config.mjs");
      assert.ok(fs.existsSync(configPath));
      assert.ok(fs.existsSync(path.join(directory, "source/calculator.js")));
      assert.ok(
        fs.existsSync(path.join(directory, "source/calculator.sec.js")),
      );
      const privateKeyPath = path.join(directory, "keys/sec-private.pem");
      const publicKeyPath = path.join(directory, "keys/sec-public.pem");
      assert.ok(fs.existsSync(privateKeyPath));
      assert.ok(fs.existsSync(publicKeyPath));
      assert.equal(fs.statSync(privateKeyPath).mode & 0o777, 0o600);
      assert.match(
        fs.readFileSync(path.join(directory, ".gitignore"), "utf8"),
        /\/keys\//,
      );

      const packageJson = JSON.parse(fs.readFileSync("package.json", "utf8"));
      assert.equal(
        packageJson.bin["sec-node"],
        "./packages/sec-compiler/cli.js",
      );
      assert.equal(packageJson.bin.sec, packageJson.bin["sec-node"]);

      const checked = runCli(directory, ["check"]);
      assert.equal(checked.status, 0, checked.stderr);

      const built = runCli(directory, ["build", "--all"], {
        SEC_PASSWORD: "development-password",
      });
      assert.equal(built.status, 0, built.stderr);
      assert.ok(
        fs.existsSync(path.join(directory, "source/calculator.sec.bin")),
      );

      const verified = runCli(directory, [
        "verify",
        "source/calculator.sec.bin",
      ]);
      assert.equal(verified.status, 0, verified.stderr);

      const executed = runCli(
        directory,
        [
          "exec",
          "source/calculator.sec.bin",
          "--operation",
          "add",
          "--user",
          "root",
          "--args",
          "[2,3]",
        ],
        {
          SEC_PASSWORD: "development-password",
        },
      );
      assert.equal(executed.status, 0, executed.stderr);
      assert.equal(executed.stdout.trim(), "5");

      const bundled = runCli(
        directory,
        ["bundle", "source/calculator.js", "--out", "secure/calculator.sec"],
        { SEC_PASSWORD: "development-password" },
      );
      assert.equal(bundled.status, 0, bundled.stderr);
      assert.ok(fs.existsSync(path.join(directory, "secure/calculator.sec")));
      const bundledExecution = runCli(
        directory,
        [
          "exec",
          "secure/calculator.sec",
          "--operation",
          "add",
          "--user",
          "root",
          "--args",
          "[4,6]",
        ],
        { SEC_PASSWORD: "development-password" },
      );
      assert.equal(bundledExecution.status, 0, bundledExecution.stderr);
      assert.equal(bundledExecution.stdout.trim(), "10");

      const privateKey = fs.readFileSync(privateKeyPath, "utf8");
      const source = fs.readFileSync(
        path.join(directory, "source/calculator.js"),
        "utf8",
      );
      const repeated = runCli(directory, ["init"]);
      assert.equal(repeated.status, 0, repeated.stderr);
      assert.equal(fs.readFileSync(privateKeyPath, "utf8"), privateKey);
      assert.equal(
        fs.readFileSync(path.join(directory, "source/calculator.js"), "utf8"),
        source,
      );
      assert.equal(
        (
          fs
            .readFileSync(path.join(directory, ".gitignore"), "utf8")
            .match(/\/keys\//g) || []
        ).length,
        1,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("preserves existing SEC files, key files, config, and user scripts", () => {
    const directory = fs.mkdtempSync(
      path.join(os.tmpdir(), "sec-existing-test-"),
    );
    try {
      fs.mkdirSync(path.join(directory, "src"), { recursive: true });
      fs.mkdirSync(path.join(directory, "keys"), { recursive: true });
      fs.writeFileSync(
        path.join(directory, "package.json"),
        JSON.stringify(
          {
            name: "existing-node-project",
            type: "module",
            scripts: { start: "node app.js", "sec:check": "custom check" },
          },
          null,
          2,
        ),
      );
      const config = `export default {
  source: { directory: "./src" },
  output: { directory: "./out" }
};
`;
      const source =
        "export function add(a, b) { return Number(a) * Number(b); }\n";
      const sidecar = `export default {
  version: "2.0",
  name: "existing-calculator",
  users: { root: { permissions: ["add"] } }
};
`;
      fs.writeFileSync(path.join(directory, "sec.config.mjs"), config);
      fs.writeFileSync(path.join(directory, "src/calculator.js"), source);
      fs.writeFileSync(path.join(directory, "src/calculator.sec.js"), sidecar);
      fs.writeFileSync(
        path.join(directory, "keys/sec-private.pem"),
        "existing private",
      );
      fs.writeFileSync(
        path.join(directory, "keys/sec-public.pem"),
        "existing public",
      );
      fs.writeFileSync(path.join(directory, ".gitignore"), "node_modules/\n");

      const initialized = runCli(directory, ["init"]);
      assert.equal(initialized.status, 0, initialized.stderr);
      assert.equal(
        fs.readFileSync(path.join(directory, "sec.config.mjs"), "utf8"),
        config,
      );
      assert.equal(
        fs.readFileSync(path.join(directory, "src/calculator.js"), "utf8"),
        source,
      );
      assert.equal(
        fs.readFileSync(path.join(directory, "src/calculator.sec.js"), "utf8"),
        sidecar,
      );
      assert.equal(
        fs.readFileSync(path.join(directory, "keys/sec-private.pem"), "utf8"),
        "existing private",
      );
      assert.equal(
        fs.readFileSync(path.join(directory, "keys/sec-public.pem"), "utf8"),
        "existing public",
      );

      const projectPackage = JSON.parse(
        fs.readFileSync(path.join(directory, "package.json"), "utf8"),
      );
      assert.equal(projectPackage.scripts.start, "node app.js");
      assert.equal(projectPackage.scripts["sec:check"], "custom check");
      assert.equal(projectPackage.scripts["sec:build"], "sec-node build --all");
      assert.match(
        fs.readFileSync(path.join(directory, ".gitignore"), "utf8"),
        /node_modules\//,
      );
      assert.match(
        fs.readFileSync(path.join(directory, ".gitignore"), "utf8"),
        /\/keys\//,
      );

      const repeated = runCli(directory, ["init"]);
      assert.equal(repeated.status, 0, repeated.stderr);
      assert.equal(
        (
          fs
            .readFileSync(path.join(directory, ".gitignore"), "utf8")
            .match(/\/keys\//g) || []
        ).length,
        1,
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("reads a decryption password from stdin without echoing it", () => {
    const environment = { ...process.env };
    delete environment.SEC_PASSWORD;
    environment.SEC_USERNAME = "root";
    environment.SEC_SIGNING_PUBLIC_KEY = path.resolve("keys/sec-public.pem");

    const result = spawnSync(
      process.execPath,
      [
        "packages/sec-compiler/cli.js",
        "parse",
        "examples/calculator-demo/src/calculator.sec.bin",
        "--password-stdin",
      ],
      {
        cwd: process.cwd(),
        encoding: "utf8",
        input: "demo-password\n",
        env: environment,
      },
    );

    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.includes('"name": "calculator"'));
    assert.equal(
      result.stdout.includes("calculator-demo-key-change-me"),
      false,
    );
  });

  it("runs a trusted artifact operation and enforces the declared permissions", () => {
    const environment = { ...process.env };
    delete environment.SEC_PASSWORD;
    environment.SEC_USERNAME = "root";
    environment.SEC_SIGNING_PUBLIC_KEY = path.resolve("keys/sec-public.pem");

    const command = [
      "packages/sec-compiler/cli.js",
      "exec",
      "examples/calculator-demo/src/calculator.sec.bin",
      "--operation",
      "add",
      "--user",
      "root",
      "--args",
      "[12,3]",
      "--password-stdin",
    ];
    const result = spawnSync(process.execPath, command, {
      cwd: process.cwd(),
      encoding: "utf8",
      input: "demo-password\n",
      env: environment,
    });

    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "15");

    const deniedCommand = [...command];
    deniedCommand[4] = "calculator.unknown";
    const denied = spawnSync(process.execPath, deniedCommand, {
      cwd: process.cwd(),
      encoding: "utf8",
      input: "demo-password\n",
      env: environment,
    });
    assert.equal(denied.status, 1);
    assert.ok(denied.stderr.includes("SEC_OPERATION_NOT_FOUND"));
  });

  it("diagnoses stale artifacts and direct binary imports", () => {
    const directory = fs.mkdtempSync(
      path.join(os.tmpdir(), "sec-doctor-test-"),
    );
    try {
      fs.mkdirSync(path.join(directory, "source"), { recursive: true });
      fs.writeFileSync(
        path.join(directory, "package.json"),
        JSON.stringify({
          name: "sec-doctor-test",
          private: true,
          type: "module",
        }),
      );
      fs.writeFileSync(
        path.join(directory, "sec.config.mjs"),
        `export default {
  source: { directory: "./source" },
  output: { directory: "./source" }
};`,
      );
      fs.writeFileSync(
        path.join(directory, "source/calculator.js"),
        `
        import "./calculator.sec.js";
        import "./calculator.sec.bin";
        export function add(a, b) { return a + b; }
      `,
      );
      fs.writeFileSync(
        path.join(directory, "source/calculator.sec.js"),
        `export default {
  version: "2.0",
  name: "calculator",
  users: { root: { permissions: ["add"] } }
};`,
      );

      const result = runCli(directory, ["doctor"]);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /imports or references a \.sec\.js policy/);
      assert.match(
        result.stderr,
        /references \.sec\.bin without a visible sec\.import/,
      );
      assert.match(result.stderr, /missing; run sec-node build --all/);

      const jsonResult = runCli(directory, ["doctor", "--json"]);
      assert.equal(jsonResult.status, 1);
      const report = JSON.parse(jsonResult.stdout);
      assert.equal(report.ok, false);
      assert.ok(
        report.issues.some((issue) =>
          issue.includes("missing; run sec-node build --all"),
        ),
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("handles --json flags before or after positional arguments and missing config.output", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sec-cli-flags-"));
    try {
      fs.writeFileSync(
        path.join(directory, "package.json"),
        JSON.stringify({
          name: "sec-cli-flags",
          private: true,
          type: "module",
        }),
      );
      const init = runCli(directory, ["init"]);
      assert.equal(init.status, 0, init.stderr);
      fs.writeFileSync(
        path.join(directory, "sec.config.mjs"),
        `export default { source: { directory: "./source" } };\n`,
      );
      const built = runCli(directory, ["build", "--all", "--json"], {
        SEC_PASSWORD: "development-password",
      });
      assert.equal(built.status, 0, built.stderr);
      assert.equal(JSON.parse(built.stdout).ok, true);

      const parsed = runCli(directory, [
        "parse",
        "--json",
        "source/calculator.sec.bin",
      ]);
      assert.equal(parsed.status, 0, parsed.stderr);
      assert.equal(JSON.parse(parsed.stdout).ok, true);

      const verified = runCli(directory, [
        "verify",
        "source/calculator.sec.bin",
        "--json",
      ]);
      assert.equal(verified.status, 0, verified.stderr);
      assert.equal(JSON.parse(verified.stdout).ok, true);

      const bundled = runCli(
        directory,
        [
          "bundle",
          "--json",
          "source/calculator.js",
          "--out",
          "secure/calculator.sec",
        ],
        { SEC_PASSWORD: "development-password" },
      );
      assert.equal(bundled.status, 0, bundled.stderr);
      assert.equal(JSON.parse(bundled.stdout).ok, true);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
