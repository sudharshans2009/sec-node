/**
 * Node SEC artifact and operation runtime.
 * @module sec-management
 */

import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import {
  inspectModule,
  rewriteModuleSource,
} from "../sec-common/module-linker.js";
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

/**
 * Copies the signed subset of encryption metadata from an artifact.
 * @param {object} encryption Artifact encryption parameters.
 * @returns {object} Canonical encryption fields.
 */
function encryptionParameters(encryption) {
  return {
    algorithm: encryption.algorithm,
    kdf: encryption.kdf,
    iterations: encryption.iterations,
    salt: encryption.salt,
    iv: encryption.iv,
  };
}

/**
 * Builds the exact set of artifact fields covered by its signature.
 * @param {object} artifact Parsed SEC artifact.
 * @returns {object} Signed artifact envelope.
 */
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

/**
 * Encodes authenticated-encryption metadata as AES-GCM additional data.
 * @param {object} artifact Parsed SEC artifact.
 * @returns {Buffer} Canonical metadata bytes.
 */
function additionalData(artifact) {
  return Buffer.from(
    canonicalSecJson({
      format: artifact.format,
      version: artifact.version,
      metadata: artifact.metadata,
      exports: artifact.exports,
      policy: artifact.policy,
      encryption: encryptionParameters(artifact.encryption),
    }),
  );
}

/**
 * Computes a lowercase SHA-256 digest.
 * @param {string|Uint8Array} data Input data.
 * @returns {string} Hex-encoded digest.
 */
function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Verifies artifact hashes and its Ed25519 signature without decrypting source.
 * @param {Uint8Array} secFile Binary SEC2 artifact.
 * @param {string} trustedPublicKeyPem Trusted publisher public key in PEM format.
 * @returns {object} Parsed artifact after signature verification.
 * @throws {Error} If the artifact, integrity metadata, or signature is invalid.
 */
export function verifySec(secFile, trustedPublicKeyPem) {
  const artifact = parseSecArtifact(secFile);
  if (artifact.version !== "2.0")
    throw new Error("SEC_LEGACY_RUNTIME_UNSUPPORTED");
  const signedPayload = canonicalSecJson(signedEnvelope(artifact));
  if (signedPayload !== artifact.manifest.signedPayload) {
    throw new Error("INTEGRITY_FAILED");
  }
  if (
    sha256(Buffer.from(artifact.encryption.ciphertext, "base64")) !==
    artifact.ciphertextHash
  ) {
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

/**
 * Decrypts a verified artifact and checks its authenticated source hash.
 * @param {object} artifact Verified SEC artifact.
 * @param {string} password Shared artifact decryption password.
 * @returns {{ source: string, metadata: object, policy: object, exports: string[] }} Decrypted payload.
 * @throws {Error} If the password or encryption parameters are invalid.
 */
export function decryptSecArtifact(artifact, password) {
  if (artifact.version !== "2.0")
    throw new Error("SEC_LEGACY_RUNTIME_UNSUPPORTED");
  const encryption = artifact.encryption;
  if (
    typeof password !== "string" ||
    !password ||
    encryption.iterations < PBKDF2_ITERATIONS_MIN ||
    encryption.iterations > PBKDF2_ITERATIONS_MAX
  ) {
    throw new Error("SEC_PASSWORD_REQUIRED_OR_INVALID");
  }
  const salt = Buffer.from(encryption.salt, "base64");
  const iv = Buffer.from(encryption.iv, "base64");
  const ciphertext = Buffer.from(encryption.ciphertext, "base64");
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 17) {
    throw new Error("INVALID_ENCRYPTED_RESOURCE");
  }
  const key = crypto.pbkdf2Sync(
    password,
    salt,
    encryption.iterations,
    32,
    "sha256",
  );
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

/**
 * Verifies and decrypts an SEC artifact.
 * @param {Uint8Array} secFile Binary SEC2 artifact.
 * @param {{ trustedPublicKeyPem: string, password: string }} [options] Trusted key and artifact password.
 * @returns {{ source: string, metadata: object, policy: object, exports: string[] }} Decrypted source and signed metadata.
 * @throws {Error} If signature verification or decryption fails.
 */
export function decryptSec(secFile, { trustedPublicKeyPem, password } = {}) {
  const artifact = verifySec(secFile, trustedPublicKeyPem);
  return decryptSecArtifact(artifact, password);
}

/**
 * Ensures a user has permission to invoke an operation.
 * @param {{ users: Record<string, string[]> }} policy Artifact policy.
 * @param {string} username Policy identity.
 * @param {string} operation Exported operation name.
 * @returns {void}
 * @throws {Error} If the user is unknown or the operation is denied.
 */
function permissionAllows(policy, username, operation) {
  if (!Object.hasOwn(policy.users, username)) {
    throw new Error("SEC_USER_NOT_FOUND");
  }
  const permissions = policy.users[username];
  if (!Array.isArray(permissions)) throw new Error("SEC_USER_NOT_FOUND");
  if (!permissions.includes("*") && !permissions.includes(operation)) {
    throw new Error("SEC_PERMISSION_DENIED");
  }
}

/**
 * Finds a callable export, including methods on a default-exported object.
 * @param {object} moduleNamespace Imported ESM namespace.
 * @param {string} name Export name to resolve.
 * @returns {Function} Callable operation.
 * @throws {Error} If the selected export is not callable.
 */
function exportedMethod(moduleNamespace, name) {
  const defaultExport = moduleNamespace.default;
  const method =
    defaultExport && typeof defaultExport === "object"
      ? defaultExport[name]
      : undefined;
  const selected =
    typeof method === "function" ? method : moduleNamespace[name];
  if (typeof selected !== "function")
    throw new Error("SEC_EXPORT_NOT_CALLABLE");
  return selected;
}

/**
 * Verifies an artifact, authenticates its user, and decrypts its source.
 * @param {Uint8Array} secFile Binary artifact.
 * @param {object} options Runtime credentials, trusted key, and optional provider.
 * @returns {Promise<{ artifact: object, decrypted: object }>} Prepared module data.
 * @throws {Error} If verification, authentication, or user lookup fails.
 */
async function prepareSecModule(secFile, options) {
  const artifact = verifySec(secFile, options.trustedPublicKeyPem);
  const { username, password, authProvider } = options;
  if (!Object.hasOwn(artifact.policy.users, username)) {
    throw new Error("SEC_USER_NOT_FOUND");
  }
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
  const decrypted = decryptSecArtifact(artifact, password);
  return { artifact, decrypted };
}

/**
 * Determines whether an ESM specifier refers to a local resource.
 * @param {string} specifier ESM import specifier.
 * @returns {boolean} Whether it is relative, absolute, or a file URL.
 */
function isRelativeSpecifier(specifier) {
  return (
    specifier.startsWith(".") ||
    specifier.startsWith("/") ||
    specifier.startsWith("file:")
  );
}

/**
 * Resolves a local ESM specifier relative to its logical source file.
 * @param {string} specifier ESM import specifier.
 * @param {string} logicalPath Logical source file path.
 * @returns {string} Resolved filesystem path.
 */
function nodePathForSpecifier(specifier, logicalPath) {
  if (specifier.startsWith("file:")) return fileURLToPath(specifier);
  return path.resolve(path.dirname(logicalPath), specifier);
}

/**
 * Creates a unique temporary ESM source/facade path for a graph module.
 * @param {string} directory Directory beside the artifact.
 * @param {string} graphId Unique graph identifier.
 * @param {number} moduleId Graph-local module identifier.
 * @param {string} suffix Temporary module role.
 * @returns {string} Temporary `.mjs` path.
 */
function createTemporaryModulePath(directory, graphId, moduleId, suffix) {
  return path.join(
    directory,
    `.sec-module-${process.pid}-${graphId}-${moduleId}-${suffix}.mjs`,
  );
}

/**
 * Gets a normalized basename from an artifact's recorded source path.
 * @param {string} source Recorded source path.
 * @returns {string} Source basename.
 */
function sourceBaseName(source) {
  return path.basename(source.replaceAll("\\", "/"));
}

/**
 * Parses and validates an encrypted SEC bundle payload.
 * @param {string} source Decrypted artifact source.
 * @param {object} artifact Signed root artifact.
 * @param {string} username Active SEC identity.
 * @returns {{ entry: string, modules: Map<string, object> }|undefined} Bundle payload, if present.
 * @throws {Error} If a bundle payload is malformed, omits the active user, or disagrees with its signed entry.
 */
function parseSecBundle(source, artifact, username) {
  let bundle;
  try {
    bundle = JSON.parse(source);
  } catch {
    return undefined;
  }
  if (!bundle || typeof bundle !== "object" || bundle.format !== "SEC-BUNDLE") {
    return undefined;
  }
  if (
    bundle.version !== "1.0" ||
    typeof bundle.entry !== "string" ||
    !bundle.modules ||
    typeof bundle.modules !== "object" ||
    Array.isArray(bundle.modules)
  ) {
    throw new Error("SEC_BUNDLE_INVALID");
  }

  const modules = new Map();
  for (const [modulePath, module] of Object.entries(bundle.modules)) {
    const normalizedPath = path.posix.normalize(modulePath);
    if (
      !modulePath ||
      modulePath.includes("\\") ||
      path.posix.isAbsolute(modulePath) ||
      normalizedPath !== modulePath ||
      normalizedPath === "." ||
      normalizedPath === ".." ||
      normalizedPath.startsWith("../") ||
      !normalizedPath.endsWith(".js") ||
      !module ||
      typeof module !== "object" ||
      typeof module.source !== "string" ||
      !Array.isArray(module.exports) ||
      module.exports.some((name) => typeof name !== "string" || !name) ||
      module.policy?.version !== "2.0" ||
      typeof module.policy.name !== "string" ||
      !module.policy.name ||
      !module.policy.users ||
      typeof module.policy.users !== "object" ||
      Array.isArray(module.policy.users) ||
      Object.values(module.policy.users).some(
        (permissions) =>
          !Array.isArray(permissions) ||
          permissions.some(
            (permission) => typeof permission !== "string" || !permission,
          ),
      )
    ) {
      throw new Error("SEC_BUNDLE_INVALID");
    }
    if (!Object.hasOwn(module.policy.users, username)) {
      throw new Error("SEC_USER_NOT_FOUND");
    }
    modules.set(modulePath, module);
  }
  const entryModule = modules.get(bundle.entry);
  if (
    !entryModule ||
    canonicalSecJson(entryModule.exports) !==
      canonicalSecJson(artifact.exports) ||
    canonicalSecJson(entryModule.policy) !== canonicalSecJson(artifact.policy)
  ) {
    throw new Error("SEC_BUNDLE_INVALID");
  }
  return { entry: bundle.entry, modules };
}

/**
 * Loads a signed module dependency graph through temporary ESM facades.
 * @param {string} rootBinaryPath Root artifact path.
 * @param {object} options Shared runtime credentials and authentication provider.
 * @param {{ artifact: object, decrypted: object }} rootPrepared Prepared root module.
 * @returns {Promise<object>} Root imported ESM namespace.
 * @throws {Error} If a dependency is missing or unsupported.
 */
async function loadSecGraph(rootBinaryPath, options, rootPrepared) {
  const graphId = crypto.randomUUID();
  const records = new Map();
  const files = [];
  let nextModuleId = 0;
  const bundle = parseSecBundle(
    rootPrepared.decrypted.source,
    rootPrepared.artifact,
    options.username,
  );
  const bundleBaseDirectory = path.dirname(rootBinaryPath);
  const bundleModules = new Map(
    bundle
      ? [...bundle.modules].map(([modulePath, module]) => [
          path.resolve(bundleBaseDirectory, modulePath),
          { ...module, path: modulePath },
        ])
      : [],
  );
  if (bundle) {
    const entryPath = path.resolve(bundleBaseDirectory, bundle.entry);
    const entryModule = bundleModules.get(entryPath);
    rootPrepared = {
      ...rootPrepared,
      artifact: {
        ...rootPrepared.artifact,
        metadata: { ...rootPrepared.artifact.metadata, source: bundle.entry },
        exports: entryModule.exports,
        policy: entryModule.policy,
      },
      decrypted: { ...rootPrepared.decrypted, source: entryModule.source },
      bundlePath: entryPath,
    };
  }

  /**
   * Prepares an embedded module using the bundle's signed root envelope.
   * @param {string} modulePath Absolute virtual path for the module.
   * @returns {object} Prepared module record.
   */
  const prepareBundledModule = (modulePath) => {
    const module = bundleModules.get(modulePath);
    return {
      artifact: {
        ...rootPrepared.artifact,
        metadata: { ...rootPrepared.artifact.metadata, source: module.path },
        exports: module.exports,
        policy: module.policy,
      },
      decrypted: { ...rootPrepared.decrypted, source: module.source },
      bundlePath: modulePath,
    };
  };

  /**
   * Resolves and records one dependency recursively, reusing visited artifacts.
   * @param {string} binaryPath Artifact path to load.
   * @param {{ artifact: object, decrypted: object }} prepared Verified module data.
   * @returns {Promise<object>} Graph record for the artifact.
   */
  const visit = async (binaryPath, prepared) => {
    const resolvedBinaryPath = path.resolve(binaryPath);
    const recordKey = prepared.bundlePath
      ? `bundle:${prepared.bundlePath}`
      : resolvedBinaryPath;
    const existing = records.get(recordKey);
    if (existing) return existing;

    const moduleId = nextModuleId++;
    const sourcePath = sourceBaseName(prepared.artifact.metadata.source);
    const logicalPath =
      prepared.bundlePath ||
      path.resolve(path.dirname(resolvedBinaryPath), sourcePath);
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
    records.set(recordKey, record);

    for (const { specifier } of moduleInfo.imports) {
      if (!isRelativeSpecifier(specifier)) continue;
      const targetPath = nodePathForSpecifier(specifier, logicalPath);
      if (bundle) {
        if (specifier.endsWith(".sec.bin")) {
          throw new Error("SEC_BUNDLE_EXTERNAL_SEC_IMPORT_UNSUPPORTED");
        }
        if (specifier.endsWith(".js")) {
          const bundledPath = path.resolve(targetPath);
          if (!bundleModules.has(bundledPath)) {
            throw new Error(`SEC_BUNDLE_DEPENDENCY_NOT_FOUND: ${specifier}`);
          }
          record.resolvedSpecifiers.set(
            specifier,
            await visit(rootBinaryPath, prepareBundledModule(bundledPath)),
          );
        } else {
          record.resolvedSpecifiers.set(
            specifier,
            pathToFileURL(targetPath).href,
          );
        }
        continue;
      }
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
          record.resolvedSpecifiers.set(
            specifier,
            pathToFileURL(targetPath).href,
          );
        } else {
          throw new Error(`SEC_DEPENDENCY_NOT_FOUND: ${targetPath}`);
        }
      } else {
        record.resolvedSpecifiers.set(
          specifier,
          pathToFileURL(targetPath).href,
        );
      }
    }

    return record;
  };

  const root = await visit(rootBinaryPath, rootPrepared);

  try {
    for (const record of records.values()) {
      const directory = path.dirname(record.binaryPath);
      record.modulePath = createTemporaryModulePath(
        directory,
        graphId,
        record.moduleId,
        "source",
      );
      record.facadePath = createTemporaryModulePath(
        directory,
        graphId,
        record.moduleId,
        "facade",
      );
    }

    for (const record of records.values()) {
      const rewrittenSource = rewriteModuleSource(
        record.source,
        record.moduleInfo,
        {
          logicalUrl: pathToFileURL(record.logicalPath).href,
          /**
           * Rewrites dynamic import specifiers and rejects dynamic SEC dependencies.
           * @param {string} specifier Original specifier.
           * @param {boolean} dynamic Whether this is a dynamic import.
           * @returns {string} Resolved specifier.
           * @throws {Error} If a dynamic import targets an SEC artifact.
           */
          resolveSpecifier(specifier, dynamic) {
            if (dynamic) {
              if (!isRelativeSpecifier(specifier)) return specifier;
              const targetPath = nodePathForSpecifier(
                specifier,
                record.logicalPath,
              );
              if (
                specifier.endsWith(".sec.bin") ||
                (bundle
                  ? bundleModules.has(path.resolve(targetPath))
                  : specifier.endsWith(".js") &&
                    fs.existsSync(`${targetPath.slice(0, -3)}.sec.bin`))
              ) {
                throw new Error(
                  "SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT",
                );
              }
              return pathToFileURL(targetPath).href;
            }
            const resolved = record.resolvedSpecifiers.get(specifier);
            if (resolved && typeof resolved === "object") {
              return pathToFileURL(resolved.facadePath).href;
            }
            return resolved || specifier;
          },
        },
      );
      fs.writeFileSync(record.modulePath, rewrittenSource, {
        flag: "wx",
        mode: 0o600,
      });
      files.push(record.modulePath);
      const facadeSource = createModuleFacadeSource(
        pathToFileURL(record.modulePath).href,
        record.moduleInfo,
        record.artifact.policy.users[options.username],
      );
      fs.writeFileSync(record.facadePath, facadeSource, {
        flag: "wx",
        mode: 0o600,
      });
      files.push(record.facadePath);
    }

    return await import(pathToFileURL(root.facadePath).href);
  } finally {
    for (const file of files) fs.rmSync(file, { force: true });
  }
}

/**
 * Verifies, authorizes, loads, and invokes one exported operation.
 * @param {Uint8Array} secFile Binary SEC2 artifact.
 * @param {object} [options] Identity, credentials, operation, and graph paths.
 * @returns {Promise<unknown>} Result returned by the exported operation.
 * @throws {Error} If verification, authentication, authorization, or invocation fails.
 */
export async function runSecOperation(
  secFile,
  {
    trustedPublicKeyPem,
    password,
    username,
    user = username,
    authProvider,
    operation,
    args = [],
    sourceDirectory = process.cwd(),
    artifactPath,
  } = {},
) {
  const { artifact, decrypted } = await prepareSecModule(secFile, {
    trustedPublicKeyPem,
    password,
    username: user,
    authProvider,
  });
  if (!artifact.exports.includes(operation))
    throw new Error("SEC_OPERATION_NOT_FOUND");
  permissionAllows(artifact.policy, user, operation);
  if (!Array.isArray(args))
    throw new TypeError("SEC_OPERATION_ARGUMENTS_MUST_BE_AN_ARRAY");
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

/**
 * Loads the configured trusted public key from PEM text or a path.
 * @returns {string|Buffer|undefined} Trusted public-key PEM, if configured.
 * @throws {Error} If the configured path cannot be read.
 */
function defaultTrustedPublicKey() {
  const configured = process.env.SEC_SIGNING_PUBLIC_KEY;
  if (!configured) return undefined;
  if (configured.includes("-----BEGIN PUBLIC KEY-----")) return configured;
  return fs.readFileSync(path.resolve(configured));
}

/**
 * Reads SEC runtime defaults from the process environment.
 * @param {object} [overrides] Caller-supplied options that bypass corresponding env reads.
 * @returns {{ username: string|undefined, password: string|undefined, trustedPublicKeyPem: string|Buffer|undefined }}
 */
function environmentDefaults(overrides = {}) {
  return {
    username: process.env.SEC_USERNAME,
    password: process.env.SEC_PASSWORD,
    trustedPublicKeyPem: Object.hasOwn(overrides, "trustedPublicKeyPem")
      ? overrides.trustedPublicKeyPem
      : defaultTrustedPublicKey(),
  };
}

/**
 * Creates an isolated Node SEC runtime.
 * @param {object} [initialOptions] Initial credentials, key, artifacts, and provider.
 * @returns {{ init: (options?: object) => object, import: (filePath: string|URL, overrides?: object) => object }}
 */
export function createSecRuntime(initialOptions = {}) {
  let configured = { ...initialOptions };
  let defaults = { ...environmentDefaults(configured), ...configured };
  const runtime = {
    /**
     * Merges defaults for subsequent `import()` calls.
     * @param {object} [options] Runtime settings to merge.
     * @returns {object} This runtime.
     */
    init(options = {}) {
      configured = { ...configured, ...options };
      defaults = { ...environmentDefaults(configured), ...configured };
      return runtime;
    },
    /**
     * Creates an async callable facade for a SEC artifact.
     * @param {string|URL} filePath Artifact path or configured artifact name.
     * @param {object} [overrides] Per-artifact runtime settings.
     * @returns {object} Operation facade with a `ready()` method.
     */
    import(filePath, overrides = {}) {
      const options = { ...defaults, ...overrides };
      const artifacts = options.artifacts || {};
      const resolvedFile =
        typeof filePath === "string" && Object.hasOwn(artifacts, filePath)
          ? artifacts[filePath]
          : filePath;
      const binaryPath =
        resolvedFile instanceof URL
          ? fileURLToPath(resolvedFile)
          : path.resolve(resolvedFile);
      const secFile = fs.readFileSync(binaryPath);
      let prepared;
      let loadedModule;
      let modulePromise;
      /** @returns {Promise<{ artifact: object, decrypted: object }>} */
      const load = () => {
        prepared ||= prepareSecModule(secFile, options);
        return prepared;
      };
      const loadModule = () => {
        modulePromise ||= load().then(async (moduleData) => {
          const moduleNamespace = await loadSecGraph(
            binaryPath,
            options,
            moduleData,
          );
          loadedModule = { ...moduleData, moduleNamespace };
          return loadedModule;
        });
        return modulePromise;
      };
      const invoke = (moduleData, operation, args) => {
        if (!moduleData.artifact.exports.includes(operation)) {
          throw new Error("SEC_OPERATION_NOT_FOUND");
        }
        permissionAllows(
          moduleData.artifact.policy,
          options.username,
          operation,
        );
        return exportedMethod(moduleData.moduleNamespace, operation)(...args);
      };

      return new Proxy(Object.create(null), {
        /**
         * Resolves facade metadata or creates an authorized operation function.
         * @param {object} _target Proxy target.
         * @param {PropertyKey} property Requested property.
         * @returns {unknown} Facade metadata or an operation function.
         */
        get(_target, property) {
          if (property === "then") return undefined;
          if (property === Symbol.toStringTag) return "SECModule";
          if (typeof property !== "string") return undefined;
          if (property === "ready") {
            return () => loadModule().then(() => undefined);
          }
          /**
           * Loads the module and invokes the requested authorized operation.
           * @param {...unknown} args Operation arguments.
           * @returns {unknown} Operation result, or a Promise while loading.
           */
          return (...args) => {
            if (loadedModule) return invoke(loadedModule, property, args);
            return load().then(async (moduleData) => {
              if (!moduleData.artifact.exports.includes(property)) {
                throw new Error("SEC_OPERATION_NOT_FOUND");
              }
              permissionAllows(
                moduleData.artifact.policy,
                options.username,
                property,
              );
              return invoke(await loadModule(), property, args);
            });
          };
        },
      });
    },
  };
  return Object.freeze(runtime);
}

/**
 * Compiles source and policy text into a signed, encrypted SEC2 artifact.
 * @param {string} source JavaScript ESM source.
 * @param {string} sidecarSource Static SEC policy source.
 * @param {{ sourcePath?: string, privateKeyPem: string, publicKeyPem: string, password: string, publisher?: string }} [options] Source metadata and signing/encryption inputs.
 * @returns {Uint8Array} Complete SEC2 binary artifact.
 * @throws {Error} If analysis, encryption, or signing fails.
 */
export function compileSecCode(
  source,
  sidecarSource,
  {
    sourcePath = "source.js",
    privateKeyPem,
    publicKeyPem,
    password,
    publisher = "application",
  } = {},
) {
  return encryptAndSign(analyzeSecFile(source, sidecarSource, sourcePath), {
    password,
    privateKeyPem,
    publicKeyPem,
    publisher,
  });
}

/**
 * Reads a SEC artifact from a filesystem path or file URL.
 * @param {string|URL} filePath Artifact path or file URL.
 * @returns {Buffer} Artifact bytes.
 * @throws {Error} If the file cannot be read.
 */
export function readSecFile(filePath) {
  const resolvedPath =
    filePath instanceof URL ? fileURLToPath(filePath) : path.resolve(filePath);
  return fs.readFileSync(resolvedPath);
}

const sec = createSecRuntime();
export default sec;
