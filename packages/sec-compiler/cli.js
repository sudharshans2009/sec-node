#!/usr/bin/env node
/**
 * Command-line interface for SEC project initialization and artifact operations.
 * @module sec-compiler/cli
 */

import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import readline from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { pathToFileURL } from "node:url";
import {
  analyzeSecFile,
  compileSecFile,
  checkSecProject,
  buildSecProject,
  buildSecBundle,
  getSecSourceFiles,
  resolveSigningKeyPaths,
} from "./compiler.js";
import { parseSecArtifact, inspectSecArtifact } from "./parser.js";
import {
  decryptSecArtifact,
  runSecOperation,
  verifySec,
} from "../sec-management/management.js";

const [, , command, ...args] = process.argv;
const root = process.cwd();
const jsonOutput = args.includes("--json");
const defaultConfig = `export default {
  source: { directory: "./source" },
  output: { directory: "./source" },
  signing: {
    privateKey: "./keys/sec-private.pem",
    publicKey: "./keys/sec-public.pem",
    privateKeyEnv: "SEC_SIGNING_PRIVATE_KEY",
    publicKeyEnv: "SEC_SIGNING_PUBLIC_KEY"
  }
};
`;

const defaultProjectScripts = {
  "sec:init": "sec-node init",
  "sec:check": "sec-node check",
  "sec:build": "sec-node build --all",
  "sec:watch": "sec-node watch",
  "sec:doctor": "sec-node doctor",
  "sec:parse": "sec-node parse",
  "sec:verify": "sec-node verify",
  "sec:exec": "sec-node exec",
};

const VALUE_OPTIONS = new Set([
  "--user",
  "--operation",
  "--args",
  "--query",
  "--public-key",
  "--out",
]);

/**
 * Returns non-flag positional CLI arguments in order.
 * @returns {string[]} Positional arguments with flags and option values removed.
 */
function getPositionalArgs() {
  const positionals = [];
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (VALUE_OPTIONS.has(arg)) {
      index += 1;
      continue;
    }
    if (arg.startsWith("--")) continue;
    positionals.push(arg);
  }
  return positionals;
}

/**
 * Reads a CLI option's following value.
 * @param {string} name Option name, including its leading dashes.
 * @returns {string|undefined} Option value, or `undefined` if absent.
 * @throws {Error} If the option is present without a value.
 */
function getOption(name) {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (!value || value.startsWith("--"))
    throw new Error(`Missing value for ${name}`);
  return value;
}

/**
 * Resolves and reads the trusted public key selected by CLI/configuration.
 * @param {object} config Project configuration.
 * @param {string} [explicitPath] Explicit PEM path or PEM content.
 * @returns {string|Buffer} Public-key PEM.
 * @throws {Error} If no configured key file can be found.
 */
function resolvePublicKey(config, explicitPath) {
  const configured =
    explicitPath ||
    process.env[config.signing?.publicKeyEnv || "SEC_SIGNING_PUBLIC_KEY"] ||
    config.signing?.publicKey ||
    "./keys/sec-public.pem";
  if (configured.includes("-----BEGIN PUBLIC KEY-----")) return configured;
  const resolved = path.resolve(root, configured);
  if (!fs.existsSync(resolved)) {
    throw new Error(
      "Trusted public key not found; run `sec-node init` or set SEC_SIGNING_PUBLIC_KEY",
    );
  }
  return fs.readFileSync(resolved);
}

/**
 * Loads the first supported SEC project config from the working directory.
 * @returns {Promise<object>} Default-exported project config.
 * @throws {Error} If neither config file exists.
 */
async function loadConfig() {
  const configPath = [
    path.resolve(root, "sec.config.mjs"),
    path.resolve(root, "sec.config.js"),
  ].find((candidate) => fs.existsSync(candidate));
  if (!configPath) {
    throw new Error(
      "sec.config.mjs or sec.config.js not found; run `sec-node init` first",
    );
  }
  return (await import(`${pathToFileURL(configPath).href}?t=${Date.now()}`))
    .default;
}

/**
 * Prompts for a non-secret terminal line.
 * @param {string} question Prompt text.
 * @returns {Promise<string>} User input without surrounding whitespace.
 * @throws {Error} If stdin is not an interactive terminal.
 */
async function promptLine(question) {
  if (!stdin.isTTY)
    throw new Error(
      "Credentials are required through environment variables or stdin",
    );
  const interface_ = readline.createInterface({ input: stdin, output: stdout });
  try {
    return (await interface_.question(question)).trim();
  } finally {
    interface_.close();
  }
}

/**
 * Reads a terminal secret without echoing input.
 * @param {string} question Prompt text.
 * @returns {Promise<string>} Entered secret.
 * @throws {Error} If raw terminal input is unavailable or the prompt is cancelled.
 */
async function promptSecret(question) {
  if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
    throw new Error(
      "Set SEC_PASSWORD or pass the secret through --password-stdin",
    );
  }
  return new Promise((resolve, reject) => {
    let password = "";
    stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    /** Restores terminal state and removes the input listener. @returns {void} */
    const cleanup = () => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdout.write("\n");
    };
    /**
     * Consumes raw terminal input until Enter, cancellation, or size limit.
     * @param {Buffer} chunk Raw terminal input.
     * @returns {void}
     */
    const onData = (chunk) => {
      for (const byte of chunk) {
        if (byte === 3) {
          cleanup();
          reject(new Error("Credential prompt cancelled"));
          return;
        }
        if (byte === 10 || byte === 13) {
          cleanup();
          resolve(password);
          return;
        }
        if (byte === 8 || byte === 127) {
          password = password.slice(0, -1);
        } else if (byte >= 32) {
          password += String.fromCharCode(byte);
        }
        if (password.length > 4096) {
          cleanup();
          reject(new Error("Password input is too large"));
          return;
        }
      }
    };
    stdin.on("data", onData);
  });
}

/**
 * Reads a newline-terminated secret from stdin without terminal echo.
 * @returns {Promise<string>} Secret with trailing line endings removed.
 * @throws {Error} If input exceeds the supported size limit.
 */
async function readStdinSecret() {
  let secret = "";
  for await (const chunk of stdin) {
    secret += chunk;
    if (secret.length > 4096) throw new Error("Password input is too large");
  }
  return secret.replace(/[\r\n]+$/, "");
}

/**
 * Obtains CLI username and password from options, environment, or prompts.
 * @returns {Promise<{ username: string, password: string }>} CLI credentials.
 * @throws {Error} If credentials are missing or non-interactive input is required.
 */
async function getCredentials() {
  const username =
    getOption("--user") ||
    process.env.SEC_USERNAME ||
    (await promptLine("SEC username: "));
  const password =
    process.env.SEC_PASSWORD ||
    (args.includes("--password-stdin")
      ? await readStdinSecret()
      : await promptSecret("SEC password: "));
  if (!username || !password)
    throw new Error("SEC username and password are required");
  return { username, password };
}

/**
 * Obtains the shared artifact encryption password.
 * @returns {Promise<string>} Artifact password.
 * @throws {Error} If the password is unavailable.
 */
async function getArtifactPassword() {
  const password =
    process.env.SEC_PASSWORD ||
    (args.includes("--password-stdin")
      ? await readStdinSecret()
      : await promptSecret("SEC artifact password: "));
  if (!password) throw new Error("SEC artifact password is required");
  return password;
}

/**
 * Selects source files for the current check/build command.
 * @param {object} config SEC project config.
 * @returns {string[]} Absolute paths to selected JavaScript sources.
 */
function getSourceFiles(config) {
  if (args.includes("--all") || command === "check") {
    return getSecSourceFiles(config, root);
  }
  const source = getPositionalArgs().find((arg) => arg.endsWith(".js"));
  return source ? [path.resolve(root, source)] : [];
}

/**
 * Initializes a project with missing SEC config, keys, source, and scripts.
 * @returns {Promise<void>}
 * @throws {Error} If an existing project file is malformed or initialization fails.
 */
async function initialize() {
  const configPath = path.resolve(root, "sec.config.mjs");
  const legacyConfigPath = path.resolve(root, "sec.config.js");
  const packagePath = path.resolve(root, "package.json");
  if (!fs.existsSync(packagePath)) {
    throw new Error(
      "package.json not found; run `npm init -y` before `sec-node init`",
    );
  }
  let projectPackage;
  try {
    projectPackage = JSON.parse(fs.readFileSync(packagePath, "utf8"));
  } catch {
    throw new Error(
      "Could not parse package.json; fix it before running `sec-node init`",
    );
  }
  if (
    !projectPackage ||
    typeof projectPackage !== "object" ||
    Array.isArray(projectPackage)
  ) {
    throw new Error("package.json must contain a JSON object");
  }
  if (
    projectPackage.scripts !== undefined &&
    (!projectPackage.scripts ||
      typeof projectPackage.scripts !== "object" ||
      Array.isArray(projectPackage.scripts))
  ) {
    throw new Error("package.json scripts must be an object");
  }
  const scripts = projectPackage.scripts || {};
  const addedScripts = Object.entries(defaultProjectScripts).filter(
    ([name]) => !Object.hasOwn(scripts, name),
  );
  if (!fs.existsSync(configPath) && !fs.existsSync(legacyConfigPath)) {
    fs.writeFileSync(configPath, defaultConfig, { flag: "wx" });
  }

  const config = await loadConfig();
  const sourceDirectory = path.resolve(
    root,
    config.source?.directory || "./source",
  );
  const privatePath = path.resolve(
    root,
    config.signing?.privateKey || "./keys/sec-private.pem",
  );
  const publicPath = path.resolve(
    root,
    config.signing?.publicKey || "./keys/sec-public.pem",
  );
  const keysDirectory = path.dirname(privatePath);
  fs.mkdirSync(sourceDirectory, { recursive: true });
  fs.mkdirSync(keysDirectory, { recursive: true });

  const gitignorePath = path.resolve(root, ".gitignore");
  const gitignore = fs.existsSync(gitignorePath)
    ? fs.readFileSync(gitignorePath, "utf8")
    : "";
  const ignoredPatterns = new Set(
    gitignore.split(/\r?\n/).map((line) => line.trim()),
  );
  if (
    !ignoredPatterns.has("/keys/") &&
    !ignoredPatterns.has("keys/") &&
    !ignoredPatterns.has("keys/*") &&
    !ignoredPatterns.has("keys/**")
  ) {
    const separator = gitignore && !gitignore.endsWith("\n") ? "\n" : "";
    fs.writeFileSync(gitignorePath, `${gitignore}${separator}/keys/\n`);
  }

  let createdKeys = false;
  const hasPrivateKey = fs.existsSync(privatePath);
  const hasPublicKey = fs.existsSync(publicPath);
  if (hasPrivateKey !== hasPublicKey) {
    throw new Error(
      "Incomplete development signing key pair in keys/; restore both files or remove the remaining file",
    );
  }
  if (!hasPrivateKey) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    let wrotePrivateKey = false;
    try {
      fs.writeFileSync(
        privatePath,
        privateKey.export({ type: "pkcs8", format: "pem" }),
        {
          flag: "wx",
          mode: 0o600,
        },
      );
      wrotePrivateKey = true;
      fs.chmodSync(privatePath, 0o600);
      fs.writeFileSync(
        publicPath,
        publicKey.export({ type: "spki", format: "pem" }),
        {
          flag: "wx",
          mode: 0o644,
        },
      );
    } catch (error) {
      if (wrotePrivateKey) fs.rmSync(privatePath, { force: true });
      throw error;
    }
    createdKeys = true;
  }

  const examplePath = path.join(sourceDirectory, "calculator.js");
  if (!fs.existsSync(examplePath)) {
    fs.writeFileSync(
      examplePath,
      `export async function add(a, b) {
  return Number(a) + Number(b);
}

export default { add };
`,
      { flag: "wx" },
    );
  }
  const sidecarPath = path.join(sourceDirectory, "calculator.sec.js");
  if (!fs.existsSync(sidecarPath)) {
    fs.writeFileSync(
      sidecarPath,
      `export default {
  version: "2.0",
  name: "calculator",
  users: { root: { permissions: ["add"] } }
};
`,
      { flag: "wx" },
    );
  }

  if (addedScripts.length) {
    projectPackage.scripts = { ...scripts };
    for (const [name, value] of addedScripts) {
      projectPackage.scripts[name] = value;
    }
    fs.writeFileSync(
      packagePath,
      `${JSON.stringify(projectPackage, null, 2)}\n`,
    );
  }
  console.log(
    `Initialized SEC project${createdKeys ? " with gitignored development keys" : ""}.`,
  );
}

/**
 * Recursively lists JavaScript and TypeScript project source files.
 * @param {string} directory Directory to scan.
 * @returns {string[]} Absolute file paths, excluding ignored directories.
 */
function scanProjectFiles(directory) {
  const files = [];
  const ignored = new Set([".git", "node_modules", "dist", "keys"]);
  if (!fs.existsSync(directory)) return files;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (ignored.has(entry.name)) continue;
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...scanProjectFiles(fullPath));
    else if (/\.(js|mjs|cjs|ts|tsx|jsx)$/.test(entry.name))
      files.push(fullPath);
  }
  return files;
}

/**
 * Checks project configuration, signing keys, policies, and artifact freshness.
 * @param {object} config SEC project config.
 * @returns {Promise<void>}
 * @throws {Error} If issues are found and JSON output is disabled.
 */
async function runDoctor(config) {
  const issues = [];
  let checks = 0;
  const nodeVersion = process.versions.node;
  const [nodeMajor, nodeMinor] = nodeVersion.split(".").map(Number);
  if (nodeMajor < 20 || (nodeMajor === 20 && nodeMinor < 6)) {
    issues.push(
      `Node.js ${nodeVersion} is unsupported; upgrade to Node.js 20.6 or newer`,
    );
  }

  try {
    const packageJson = JSON.parse(
      fs.readFileSync(path.resolve(root, "package.json"), "utf8"),
    );
    const usesEsmConfig = fs.existsSync(path.resolve(root, "sec.config.mjs"));
    if (packageJson.type !== "module" && !usesEsmConfig) {
      issues.push(
        'package.json is missing "type": "module"; set it or use an explicit .mjs configuration',
      );
    }
  } catch {
    issues.push("package.json is missing or invalid");
  }

  try {
    const { privatePath, publicPath } = resolveSigningKeyPaths(config, root);
    const privateKey = crypto.createPrivateKey(fs.readFileSync(privatePath));
    const publicKey = crypto.createPublicKey(fs.readFileSync(publicPath));
    const derivedPublicKey = crypto.createPublicKey(privateKey);
    if (
      !derivedPublicKey
        .export({ type: "spki", format: "der" })
        .equals(publicKey.export({ type: "spki", format: "der" }))
    ) {
      issues.push(
        "development signing public/private keys do not match; restore or regenerate the pair",
      );
    }
  } catch (error) {
    issues.push(`signing key configuration: ${error.message}`);
  }

  try {
    const checked = checkSecProject(config, root);
    checks = checked.length;
  } catch (error) {
    issues.push(error.message);
  }

  let scanDirectory = path.resolve(
    root,
    config.source?.directory || "./source",
  );
  for (const file of scanProjectFiles(scanDirectory)) {
    if (file.endsWith(".sec.js")) continue;
    const source = fs.readFileSync(file, "utf8");
    if (/["'`](?:[^"'`]*\/)?[^"'`]*\.sec\.js["'`]/.test(source)) {
      issues.push(
        `${path.relative(root, file)}: imports or references a .sec.js policy; sidecars are build inputs, not application modules`,
      );
    }
    if (
      /["'`](?:[^"'`]*\/)?[^"'`]*\.sec\.bin["'`]/.test(source) &&
      /(?:import\s*(?:\(|["'])|from\s*["']|require\s*\(|export\s+[^;]*from\s*["'])/.test(
        source,
      ) &&
      !/\b(?:sec|SEC)\.import\s*\(/.test(source)
    ) {
      issues.push(
        `${path.relative(root, file)}: references .sec.bin without a visible sec.import(...) call`,
      );
    }
  }

  let checkedFiles = [];
  try {
    checkedFiles = getSecSourceFiles(config, root);
  } catch {
    checkedFiles = [];
  }
  for (const file of checkedFiles) {
    const sidecar = file.replace(/\.js$/, ".sec.js");
    const artifact = file.replace(/\.js$/, ".sec.bin");
    if (!fs.existsSync(sidecar)) continue;
    if (fs.existsSync(artifact)) {
      if (
        fs.statSync(artifact).mtimeMs <
        Math.max(fs.statSync(file).mtimeMs, fs.statSync(sidecar).mtimeMs)
      ) {
        issues.push(
          `${path.relative(root, artifact)}: stale; rebuild after source or sidecar changes`,
        );
      }
    } else {
      issues.push(
        `${path.relative(root, artifact)}: missing; run sec-node build --all`,
      );
    }
  }

  if (!issues.length) {
    if (jsonOutput) {
      console.log(
        JSON.stringify(
          { ok: true, modulesChecked: checks, issues: [] },
          null,
          2,
        ),
      );
    } else {
      console.log(`SEC DOCTOR OK (${checks} module${checks === 1 ? "" : "s"})`);
    }
    return;
  }
  if (jsonOutput) {
    console.log(
      JSON.stringify(
        {
          ok: false,
          modulesChecked: checks,
          issues,
        },
        null,
        2,
      ),
    );
    process.exitCode = 1;
    return;
  }
  throw new Error(
    `SEC DOCTOR found ${issues.length} issue(s):\n- ${issues.join("\n- ")}`,
  );
}

/**
 * Performs the initial SEC build and watches source/configured key directories.
 * @param {object} config SEC project config.
 * @returns {Promise<void>} Resolves only if the watcher is stopped.
 * @throws {Error} If the password or signing keys are unavailable.
 */
async function runWatch(config) {
  if (!process.env.SEC_PASSWORD) {
    throw new Error(
      "SEC watch requires SEC_PASSWORD; set it to a secret before watching",
    );
  }
  const { privatePath, publicPath } = resolveSigningKeyPaths(config, root);
  const privateKeyPem = fs.readFileSync(privatePath, "utf8");
  const publicKeyPem = fs.readFileSync(publicPath, "utf8");
  let rebuilding = false;
  let scheduled;

  /** Rebuilds artifacts after a watched source or key change. @returns {Promise<void>} */
  const rebuild = async () => {
    if (rebuilding) return;
    rebuilding = true;
    try {
      const built = buildSecProject(config, {
        root,
        password: process.env.SEC_PASSWORD,
        privateKeyPem,
        publicKeyPem,
      });
      for (const item of built) {
        console.log(`CREATED ${path.relative(root, item.output)}`);
      }
    } catch (error) {
      console.error(`SEC WATCH BUILD FAILED: ${error.message}`);
    } finally {
      rebuilding = false;
    }
  };

  await rebuild();
  console.log("SEC WATCH watching source, sidecars, and signing keys");

  const directories = new Set([
    path.resolve(root, config.source?.directory || "./source"),
    path.dirname(privatePath),
  ]);
  for (const directory of directories) {
    if (!fs.existsSync(directory)) continue;
    fs.watch(directory, { recursive: true }, (_eventType, filename) => {
      if (!filename) return;
      if (filename.endsWith(".sec.bin")) return;
      if (!filename.endsWith(".js") && !filename.endsWith(".pem")) return;
      clearTimeout(scheduled);
      scheduled = setTimeout(rebuild, 100);
    });
  }

  await new Promise(() => {});
}

/**
 * Dispatches the selected CLI command and writes its result.
 * @returns {Promise<void>}
 * @throws {Error} If the command arguments or project inputs are invalid.
 */
async function main() {
  if (command === "init") {
    await initialize();
    return;
  }

  const config = await loadConfig();
  if (command === "check") {
    const files = getSourceFiles(config);
    if (!files.length) throw new Error("No source files found");
    const checked = [];
    for (const file of files) {
      const sidecar = file.replace(/\.js$/, ".sec.js");
      if (!fs.existsSync(sidecar)) {
        throw new Error(`Missing SEC sidecar: ${path.relative(root, sidecar)}`);
      }
      analyzeSecFile(
        fs.readFileSync(file, "utf8"),
        fs.readFileSync(sidecar, "utf8"),
        file,
      );
      checked.push(path.relative(root, file));
      if (!jsonOutput) console.log(`VALID ${path.relative(root, file)}`);
    }
    if (jsonOutput) console.log(JSON.stringify({ ok: true, checked }, null, 2));
    return;
  }

  if (command === "watch") {
    await runWatch(config);
    return;
  }

  if (command === "doctor") {
    await runDoctor(config);
    return;
  }

  if (command === "build") {
    const files = getSourceFiles(config);
    if (!files.length)
      throw new Error(
        "Usage: sec-node build source/file.js or sec-node build --all",
      );
    const { privatePath, publicPath } = resolveSigningKeyPaths(config, root);
    const outputDir = path.resolve(
      root,
      config.output?.directory || config.source?.directory || "./source",
    );
    fs.mkdirSync(outputDir, { recursive: true });
    if (
      args.includes("--password-stdin") &&
      files.length !== 1 &&
      !process.env.SEC_PASSWORD
    ) {
      throw new Error(
        "--password-stdin supports one source file; use SEC_PASSWORD for multiple files",
      );
    }
    const created = [];
    for (const file of files) {
      const sidecar = file.replace(/\.js$/, ".sec.js");
      if (!fs.existsSync(sidecar)) {
        throw new Error(`Missing SEC sidecar: ${path.relative(root, sidecar)}`);
      }
      const artifact = compileSecFile(
        fs.readFileSync(file, "utf8"),
        fs.readFileSync(sidecar, "utf8"),
        file,
        {
          password: await getArtifactPassword(),
          privateKeyPem: fs.readFileSync(privatePath, "utf8"),
          publicKeyPem: fs.readFileSync(publicPath, "utf8"),
          publisher: "development",
        },
      );
      const name = path.basename(file, path.extname(file));
      const output = path.join(outputDir, `${name}.sec.bin`);
      fs.writeFileSync(output, artifact, { mode: 0o644 });
      const relativeOutput = path.relative(root, output);
      created.push(relativeOutput);
      if (!jsonOutput) console.log(`CREATED ${relativeOutput}`);
    }
    if (jsonOutput) console.log(JSON.stringify({ ok: true, created }, null, 2));
    return;
  }

  if (command === "bundle") {
    const entry = getPositionalArgs().find((arg) => arg.endsWith(".js"));
    if (!entry) {
      throw new Error(
        "Usage: sec-node bundle source/entry.js [--out secure/package.sec]",
      );
    }
    const { privatePath, publicPath } = resolveSigningKeyPaths(config, root);
    const bundled = buildSecBundle(config, entry, {
      root,
      output: getOption("--out"),
      password: await getArtifactPassword(),
      privateKeyPem: fs.readFileSync(privatePath, "utf8"),
      publicKeyPem: fs.readFileSync(publicPath, "utf8"),
      publisher: "development",
    });
    const relativeOutput = path.relative(root, bundled.output);
    if (jsonOutput) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            entry: path.relative(root, bundled.entry),
            output: relativeOutput,
            modules: bundled.modules,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `CREATED ${relativeOutput} (${bundled.modules} modules; entry ${path.relative(root, bundled.entry)})`,
      );
    }
    return;
  }

  if (command === "parse" || command === "inspect") {
    const [file] = getPositionalArgs();
    if (!file) throw new Error("Usage: sec-node parse file.sec[.bin]");
    const source = fs.readFileSync(path.resolve(root, file));
    const artifact = parseSecArtifact(source);
    const summary = inspectSecArtifact(artifact);
    if (process.env.SEC_PASSWORD || args.includes("--password-stdin")) {
      const payload = decryptSecArtifact(artifact, await getArtifactPassword());
      summary.metadata = payload.metadata;
      summary.permissions = payload.policy.users;
      summary.operations = payload.exports;
    }
    console.log(
      JSON.stringify(
        jsonOutput ? { ok: true, artifact: summary } : summary,
        null,
        2,
      ),
    );
    return;
  }

  if (command === "verify") {
    const [file, keyPath] = getPositionalArgs();
    if (!file)
      throw new Error("Usage: sec-node verify file.sec[.bin] [public-key.pem]");
    const source = fs.readFileSync(path.resolve(root, file));
    verifySec(source, resolvePublicKey(config, keyPath));
    if (jsonOutput)
      console.log(
        JSON.stringify(
          { ok: true, verified: path.relative(root, path.resolve(root, file)) },
          null,
          2,
        ),
      );
    else console.log("VERIFIED");
    return;
  }

  if (command === "exec" || command === "run") {
    const [file] = getPositionalArgs();
    const operation = getOption("--operation");
    const argsText = getOption("--args") || getOption("--query");
    if (!file || !operation) {
      throw new Error(
        "Usage: sec-node exec file.sec[.bin] --operation name [--args JSON] [--user name]",
      );
    }
    const { username, password } = await getCredentials();
    let operationArgs = [];
    if (argsText) {
      const parsed = JSON.parse(argsText);
      operationArgs = Array.isArray(parsed) ? parsed : Object.values(parsed);
    }
    const result = await runSecOperation(
      fs.readFileSync(path.resolve(root, file)),
      {
        trustedPublicKeyPem: resolvePublicKey(
          config,
          getOption("--public-key"),
        ),
        username,
        password,
        authProvider: config.authProvider,
        operation,
        args: operationArgs,
        sourceDirectory: path.dirname(path.resolve(root, file)),
        artifactPath: path.resolve(root, file),
      },
    );
    console.log(
      JSON.stringify(
        jsonOutput ? { ok: true, operation, username, result } : result,
        null,
        2,
      ),
    );
    return;
  }

  throw new Error(
    "Unknown command. Use sec-node init, check, build, bundle, watch, doctor, parse, inspect, verify, exec, or run.",
  );
}

main().catch((error) => {
  if (jsonOutput) {
    console.error(
      JSON.stringify(
        {
          ok: false,
          error: {
            message: error.message,
            code: typeof error.code === "string" ? error.code : undefined,
          },
        },
        null,
        2,
      ),
    );
  } else {
    console.error(`SEC ERROR: ${error.message}`);
  }
  process.exitCode = 1;
});
