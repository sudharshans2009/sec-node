import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { inspectModule, rewriteModuleSource } from "../sec-common/module-linker.js";
import { createModuleFacadeSource } from "../sec-common/module-facade.js";
import {
  analyzeSecFile,
  encryptAndSign,
  canonicalSecJson,
} from "../sec-compiler/compiler.js";
import {
  parseSecArtifact,
  inspectSecArtifact,
} from "../sec-compiler/parser.js";

const PBKDF2_ITERATIONS_MIN = 600_000;
const PBKDF2_ITERATIONS_MAX = 2_000_000;

export { parseSecArtifact, inspectSecArtifact };

function encryptionParameters(encryption) {
  return {
    algorithm: encryption.algorithm,
    kdf: encryption.kdf,
    iterations: encryption.iterations,
    salt: encryption.salt,
    iv: encryption.iv,
  };
}

function signedEnvelope(artifact) {
  return {
    format: artifact.format,
    version: artifact.version,
    metadata: artifact.metadata,
    exports: artifact.exports,
    policy: artifact.policy,
    encryption: encryptionParameters(artifact.encryption),
    ciphertextHash: artifact.ciphertextHash,
  };
}

function additionalData(artifact) {
  return Buffer.from(canonicalSecJson({
    format: artifact.format,
    version: artifact.version,
    metadata: artifact.metadata,
    exports: artifact.exports,
    policy: artifact.policy,
    encryption: encryptionParameters(artifact.encryption),
  }));
}

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function verifySec(secFile, trustedPublicKeyPem) {
  const artifact = parseSecArtifact(secFile);
  if (artifact.version !== "2.0") throw new Error("SEC_LEGACY_RUNTIME_UNSUPPORTED");
  const signedPayload = canonicalSecJson(signedEnvelope(artifact));
  if (signedPayload !== artifact.manifest.signedPayload) {
    throw new Error("INTEGRITY_FAILED");
  }
  if (sha256(Buffer.from(artifact.encryption.ciphertext, "base64")) !==
      artifact.ciphertextHash) {
    throw new Error("INTEGRITY_FAILED");
  }
  if (sha256(signedPayload) !== artifact.manifest.integrity) {
    throw new Error("INTEGRITY_FAILED");
  }
  if (!trustedPublicKeyPem) throw new Error("TRUSTED_PUBLIC_KEY_REQUIRED");

  const valid = crypto.verify(
    null,
    Buffer.from(signedPayload, "utf8"),
    crypto.createPublicKey(trustedPublicKeyPem),
    Buffer.from(artifact.manifest.signature, "base64"),
  );
  if (!valid) throw new Error("INVALID_SIGNATURE");
  return artifact;
}

export function decryptSecArtifact(artifact, password) {
  if (artifact.version !== "2.0") throw new Error("SEC_LEGACY_RUNTIME_UNSUPPORTED");
  const encryption = artifact.encryption;
  if (typeof password !== "string" || !password ||
      encryption.iterations < PBKDF2_ITERATIONS_MIN ||
      encryption.iterations > PBKDF2_ITERATIONS_MAX) {
    throw new Error("SEC_PASSWORD_REQUIRED_OR_INVALID");
  }
  const salt = Buffer.from(encryption.salt, "base64");
  const iv = Buffer.from(encryption.iv, "base64");
  const ciphertext = Buffer.from(encryption.ciphertext, "base64");
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 17) {
    throw new Error("INVALID_ENCRYPTED_RESOURCE");
  }
  const key = crypto.pbkdf2Sync(password, salt, encryption.iterations, 32, "sha256");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(additionalData(artifact));
  decipher.setAuthTag(ciphertext.subarray(-16));
  let source;
  try {
    source = Buffer.concat([
      decipher.update(ciphertext.subarray(0, -16)),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    throw new Error("SEC_DECRYPTION_FAILED");
  }
  if (sha256(Buffer.from(source, "utf8")) !== artifact.metadata.sourceHash) {
    throw new Error("SEC_SOURCE_HASH_MISMATCH");
  }
  return {
    source,
    metadata: artifact.metadata,
    policy: artifact.policy,
    exports: artifact.exports,
  };
}

export function decryptSec(secFile, { trustedPublicKeyPem, password } = {}) {
  const artifact = verifySec(secFile, trustedPublicKeyPem);
  return decryptSecArtifact(artifact, password);
}

function trustedKeyFromOptions(options) {
  if (options.trustedPublicKeyPem) return options.trustedPublicKeyPem;
  const configured = process.env.SEC_SIGNING_PUBLIC_KEY;
  if (!configured) return undefined;
  if (configured.includes("-----BEGIN PUBLIC KEY-----")) return configured;
  return fs.readFileSync(path.resolve(configured));
}

function permissionAllows(policy, username, operation) {
  const permissions = policy.users[username];
  if (!Array.isArray(permissions)) throw new Error("SEC_USER_NOT_FOUND");
  if (!permissions.includes("*") && !permissions.includes(operation)) {
    throw new Error("SEC_PERMISSION_DENIED");
  }
}

function exportedMethod(moduleNamespace, name) {
  const defaultExport = moduleNamespace.default;
  const method = defaultExport && typeof defaultExport === "object"
    ? defaultExport[name]
    : undefined;
  const selected = typeof method === "function" ? method : moduleNamespace[name];
  if (typeof selected !== "function") throw new Error("SEC_EXPORT_NOT_CALLABLE");
  return selected;
}

async function prepareSecModule(secFile, options) {
  const artifact = verifySec(secFile, options.trustedPublicKeyPem);
  const { username, password, authProvider } = options;
  if (authProvider) {
    if (typeof authProvider.authenticate !== "function") {
      throw new TypeError("SEC_AUTH_PROVIDER_MUST_IMPLEMENT_AUTHENTICATE");
    }
    const authenticated = await authProvider.authenticate({
      username,
      password,
      artifact,
    });
    if (!authenticated) throw new Error("SEC_AUTHENTICATION_FAILED");
  }
  if (!artifact.policy.users[username]) throw new Error("SEC_USER_NOT_FOUND");
  const decrypted = decryptSecArtifact(artifact, password);
  return { artifact, decrypted };
}

function isRelativeSpecifier(specifier) {
  return specifier.startsWith(".") || specifier.startsWith("/") ||
    specifier.startsWith("file:");
}

function nodePathForSpecifier(specifier, logicalPath) {
  if (specifier.startsWith("file:")) return fileURLToPath(specifier);
  return path.resolve(path.dirname(logicalPath), specifier);
}

function createTemporaryModulePath(directory, graphId, moduleId, suffix) {
  return path.join(directory, `.sec-module-${process.pid}-${graphId}-${moduleId}-${suffix}.mjs`);
}

function sourceBaseName(source) {
  return path.basename(source.replaceAll("\\", "/"));
}

async function loadSecGraph(rootBinaryPath, options, rootPrepared) {
  const graphId = crypto.randomUUID();
  const records = new Map();
  const files = [];
  let nextModuleId = 0;

  const visit = async (binaryPath, prepared) => {
    const resolvedBinaryPath = path.resolve(binaryPath);
    const existing = records.get(resolvedBinaryPath);
    if (existing) return existing;

    const moduleId = nextModuleId++;
    const sourcePath = sourceBaseName(prepared.artifact.metadata.source);
    const logicalPath = path.resolve(path.dirname(resolvedBinaryPath), sourcePath);
    const moduleInfo = inspectModule(prepared.decrypted.source);
    const record = {
      binaryPath: resolvedBinaryPath,
      logicalPath,
      artifact: prepared.artifact,
      source: prepared.decrypted.source,
      moduleInfo,
      moduleId,
      resolvedSpecifiers: new Map(),
    };
    records.set(resolvedBinaryPath, record);

    for (const { specifier } of moduleInfo.imports) {
      if (!isRelativeSpecifier(specifier)) continue;
      const targetPath = nodePathForSpecifier(specifier, logicalPath);
      if (specifier.endsWith(".sec.bin")) {
        const dependencyPath = path.resolve(targetPath);
        const cached = records.get(dependencyPath);
        if (cached) {
          record.resolvedSpecifiers.set(specifier, cached);
          continue;
        }
        const dependency = await visit(
          dependencyPath,
          await prepareSecModule(fs.readFileSync(dependencyPath), options),
        );
        record.resolvedSpecifiers.set(specifier, dependency);
      } else if (specifier.endsWith(".js")) {
        const securePath = `${targetPath.slice(0, -3)}.sec.bin`;
        if (fs.existsSync(securePath)) {
          const cached = records.get(path.resolve(securePath));
          if (cached) {
            record.resolvedSpecifiers.set(specifier, cached);
            continue;
          }
          const dependency = await visit(
            securePath,
            await prepareSecModule(fs.readFileSync(securePath), options),
          );
          record.resolvedSpecifiers.set(specifier, dependency);
        } else if (fs.existsSync(targetPath)) {
          record.resolvedSpecifiers.set(specifier, pathToFileURL(targetPath).href);
        } else {
          throw new Error(`SEC_DEPENDENCY_NOT_FOUND: ${targetPath}`);
        }
      } else {
        record.resolvedSpecifiers.set(specifier, pathToFileURL(targetPath).href);
      }
    }

    return record;
  };

  const root = await visit(rootBinaryPath, rootPrepared);

  try {
    for (const record of records.values()) {
      const directory = path.dirname(record.binaryPath);
      record.modulePath = createTemporaryModulePath(directory, graphId, record.moduleId, "source");
      record.facadePath = createTemporaryModulePath(directory, graphId, record.moduleId, "facade");
    }

    for (const record of records.values()) {
      const rewrittenSource = rewriteModuleSource(record.source, record.moduleInfo, {
        logicalUrl: pathToFileURL(record.logicalPath).href,
        resolveSpecifier(specifier, dynamic) {
          if (dynamic) {
            if (!isRelativeSpecifier(specifier)) return specifier;
            const targetPath = nodePathForSpecifier(specifier, record.logicalPath);
            if (specifier.endsWith(".sec.bin") ||
                (specifier.endsWith(".js") &&
                  fs.existsSync(`${targetPath.slice(0, -3)}.sec.bin`))) {
              throw new Error("SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT");
            }
            return pathToFileURL(targetPath).href;
          }
          const resolved = record.resolvedSpecifiers.get(specifier);
          if (resolved && typeof resolved === "object") {
            return pathToFileURL(resolved.facadePath).href;
          }
          return resolved || specifier;
        },
      });
      fs.writeFileSync(record.modulePath, rewrittenSource, { flag: "wx", mode: 0o600 });
      files.push(record.modulePath);
      const facadeSource = createModuleFacadeSource(
        pathToFileURL(record.modulePath).href,
        record.moduleInfo,
        record.artifact.policy.users[options.username],
      );
      fs.writeFileSync(record.facadePath, facadeSource, { flag: "wx", mode: 0o600 });
      files.push(record.facadePath);
    }

    return await import(pathToFileURL(root.facadePath).href);
  } finally {
    for (const file of files) fs.rmSync(file, { force: true });
  }
}

export async function runSecOperation(secFile, {
  trustedPublicKeyPem,
  password,
  username,
  user = username,
  authProvider,
  operation,
  args = [],
  sourceDirectory = process.cwd(),
  artifactPath,
} = {}) {
  const { artifact, decrypted } = await prepareSecModule(secFile, {
    trustedPublicKeyPem,
    password,
    username: user,
    authProvider,
  });
  if (!artifact.exports.includes(operation)) throw new Error("SEC_OPERATION_NOT_FOUND");
  permissionAllows(artifact.policy, user, operation);
  if (!Array.isArray(args)) throw new TypeError("SEC_OPERATION_ARGUMENTS_MUST_BE_AN_ARRAY");
  const sourceName = path.parse(sourceBaseName(artifact.metadata.source)).name;
  const rootPath = artifactPath
    ? path.resolve(artifactPath)
    : path.resolve(sourceDirectory, `${sourceName}.sec.bin`);
  const moduleNamespace = await loadSecGraph(
    rootPath,
    { trustedPublicKeyPem, password, username: user, authProvider },
    { artifact, decrypted },
  );
  const result = await exportedMethod(moduleNamespace, operation)(...args);
  return result;
}

function defaultTrustedPublicKey() {
  const configured = process.env.SEC_SIGNING_PUBLIC_KEY;
  if (!configured) return undefined;
  if (configured.includes("-----BEGIN PUBLIC KEY-----")) return configured;
  return fs.readFileSync(path.resolve(configured));
}

function environmentDefaults() {
  return {
    username: process.env.SEC_USERNAME,
    password: process.env.SEC_PASSWORD,
    trustedPublicKeyPem: defaultTrustedPublicKey(),
  };
}

export function createSecRuntime(initialOptions = {}) {
  let configured = { ...initialOptions };
  let defaults = { ...environmentDefaults(), ...configured };
  const runtime = {
    init(options = {}) {
      configured = { ...configured, ...options };
      defaults = { ...environmentDefaults(), ...configured };
      return runtime;
    },
    import(filePath, overrides = {}) {
      const options = { ...defaults, ...overrides };
      const artifacts = options.artifacts || {};
      const resolvedFile = typeof filePath === "string" && Object.hasOwn(artifacts, filePath)
        ? artifacts[filePath]
        : filePath;
      const binaryPath = resolvedFile instanceof URL
        ? fileURLToPath(resolvedFile)
        : path.resolve(resolvedFile);
      const secFile = fs.readFileSync(binaryPath);
      let prepared;
      let moduleNamespace;
      const load = () => {
        prepared ||= prepareSecModule(secFile, options);
        return prepared;
      };

      return new Proxy(Object.create(null), {
        get(_target, property) {
          if (property === "then") return undefined;
          if (property === Symbol.toStringTag) return "SECModule";
          if (typeof property !== "string") return undefined;
          if (property === "ready") return () => load().then(() => undefined);
          return (...args) => load().then(async ({ artifact, decrypted }) => {
            if (!artifact.exports.includes(property)) {
              throw new Error("SEC_OPERATION_NOT_FOUND");
            }
            permissionAllows(artifact.policy, options.username, property);
            moduleNamespace ||= await loadSecGraph(
              binaryPath,
              options,
              { artifact, decrypted },
            );
            return exportedMethod(moduleNamespace, property)(...args);
          });
        },
      });
    },
  };
  return Object.freeze(runtime);
}

export function compileSecCode(source, sidecarSource, {
  sourcePath = "source.js",
  privateKeyPem,
  publicKeyPem,
  password,
} = {}) {
  return encryptAndSign(analyzeSecFile(source, sidecarSource, sourcePath), {
    password,
    privateKeyPem,
    publicKeyPem,
    publisher: "application",
  });
}

export function readSecFile(filePath) {
  const resolvedPath = filePath instanceof URL
    ? fileURLToPath(filePath)
    : path.resolve(filePath);
  return fs.readFileSync(resolvedPath);
}

const sec = createSecRuntime();
export default sec;
