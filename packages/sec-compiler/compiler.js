/**
 * SEC source validation, artifact encryption, signing, and project builds.
 * @module sec-compiler/compiler
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalSecJson } from "../sec-common/canonical.js";
import {
  analyzeSecExports,
  parseSecPolicy,
  validateSecPolicy,
} from "./policy.js";

export { canonicalSecJson, parseSecPolicy };

const FORMAT = "SEC";
const VERSION = "2.0";
const MAGIC = Buffer.from("SEC2");
const PBKDF2_ITERATIONS = 600_000;

/**
 * Computes a lowercase SHA-256 digest.
 * @param {string|Uint8Array} data Input data.
 * @returns {string} Hex-encoded digest.
 */
function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Builds the exact set of artifact fields covered by the publisher signature.
 * @param {object} artifact Artifact fields.
 * @returns {object} Canonical-signature envelope.
 */
function signedEnvelope(artifact) {
  return {
    format: artifact.format,
    version: artifact.version,
    metadata: artifact.metadata,
    exports: artifact.exports,
    policy: artifact.policy,
    encryption: artifact.encryption,
    ciphertextHash: artifact.ciphertextHash,
  };
}

/**
 * Encodes authenticated-encryption metadata as AES-GCM additional data.
 * @param {object} artifact Artifact metadata and encryption parameters.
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
      encryption: artifact.encryption,
    }),
  );
}

/**
 * Parses and validates a normal ESM source file and its static SEC sidecar.
 * @param {string} source JavaScript ESM source.
 * @param {string} sidecarSource Static SEC policy source.
 * @param {string} [sourcePath="source.js"] Logical source path for metadata.
 * @returns {{ format: "SEC", version: "2.0", metadata: object, exports: string[], policy: object, source: string }}
 * @throws {TypeError|Error} If source or policy analysis fails.
 */
export function analyzeSecFile(
  source,
  sidecarSource,
  sourcePath = "source.js",
) {
  if (typeof source !== "string" || typeof sidecarSource !== "string") {
    throw new TypeError("SEC source and sidecar must be text");
  }
  const parsedPolicy = parseSecPolicy(sidecarSource);
  const exports = analyzeSecExports(source);
  if (!exports.length)
    throw new Error("SEC source must export at least one operation");
  validateSecPolicy(parsedPolicy, exports);

  const policy = {
    version: parsedPolicy.version,
    name: parsedPolicy.name,
    users: Object.fromEntries(
      Object.entries(parsedPolicy.users).map(([username, user]) => [
        username,
        user.permissions,
      ]),
    ),
  };
  const metadata = {
    name: parsedPolicy.name,
    resourceVersion: parsedPolicy.resourceVersion || "1.0.0",
    source: path.basename(sourcePath),
    sourceHash: sha256(Buffer.from(source, "utf8")),
  };
  return {
    format: FORMAT,
    version: VERSION,
    metadata,
    exports,
    policy,
    source,
  };
}

/** Alias for {@link analyzeSecFile}. */
export const compileSecSource = analyzeSecFile;

/**
 * Resolves build signing key paths from environment variables or project config.
 * @param {object} config SEC project configuration.
 * @param {string} [root=process.cwd()] Project root directory.
 * @returns {{ privatePath: string, publicPath: string }}
 * @throws {Error} If either signing key file is missing.
 */
export function resolveSigningKeyPaths(config, root = process.cwd()) {
  const privateValue =
    process.env[config.signing?.privateKeyEnv || "SEC_SIGNING_PRIVATE_KEY"];
  const publicValue =
    process.env[config.signing?.publicKeyEnv || "SEC_SIGNING_PUBLIC_KEY"];
  const privatePath = path.resolve(
    root,
    privateValue || config.signing?.privateKey || "./keys/sec-private.pem",
  );
  const publicPath = path.resolve(
    root,
    publicValue || config.signing?.publicKey || "./keys/sec-public.pem",
  );
  if (!fs.existsSync(privatePath) || !fs.existsSync(publicPath)) {
    throw new Error(
      "SEC signing keys not found; run `sec-node init` or configure key paths",
    );
  }
  return { privatePath, publicPath };
}

/**
 * Encrypts compiled source with AES-256-GCM and signs the canonical envelope.
 * @param {{ source: string, metadata: object, exports: string[], policy: object }} compiled
 * @param {{ password: string, privateKeyPem: string, publicKeyPem: string, publisher?: string }} [options]
 * @returns {Uint8Array} Complete SEC2 binary artifact.
 * @throws {Error|TypeError} If credentials or the matching Ed25519 signing keys are invalid.
 */
export function encryptAndSign(
  compiled,
  { password, privateKeyPem, publicKeyPem, publisher = "application" } = {},
) {
  if (typeof password !== "string" || !password) {
    throw new Error("SEC_PASSWORD is required to encrypt the artifact");
  }
  if (!privateKeyPem || !publicKeyPem) {
    throw new Error("Signing private and public keys are required");
  }

  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(publicKeyPem);
  if (
    privateKey.asymmetricKeyType !== "ed25519" ||
    publicKey.asymmetricKeyType !== "ed25519"
  ) {
    throw new Error("SEC signing keys must be Ed25519");
  }
  const derivedPublicKey = crypto.createPublicKey(privateKey);
  if (
    !derivedPublicKey
      .export({ type: "spki", format: "der" })
      .equals(publicKey.export({ type: "spki", format: "der" }))
  ) {
    throw new Error("SEC signing public and private keys do not match");
  }

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const encryption = {
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA-256",
    iterations: PBKDF2_ITERATIONS,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
  };
  const artifact = {
    format: FORMAT,
    version: VERSION,
    metadata: compiled.metadata,
    exports: compiled.exports,
    policy: compiled.policy,
    encryption,
  };
  const key = crypto.pbkdf2Sync(
    password,
    salt,
    PBKDF2_ITERATIONS,
    32,
    "sha256",
  );
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(additionalData(artifact));
  const ciphertext = Buffer.concat([
    cipher.update(compiled.source, "utf8"),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  artifact.ciphertextHash = sha256(ciphertext);

  const signedPayload = canonicalSecJson(signedEnvelope(artifact));
  const integrity = sha256(signedPayload);
  const signature = crypto
    .sign(null, Buffer.from(signedPayload), privateKey)
    .toString("base64");
  const header = {
    ...artifact,
    ciphertextHash: artifact.ciphertextHash,
    manifest: {
      algorithm: "SHA-256",
      signatureAlgorithm: "Ed25519",
      publisher,
      integrity,
      signedPayload,
      signature,
    },
  };
  const headerBytes = Buffer.from(JSON.stringify(header), "utf8");
  if (headerBytes.length > 1_000_000)
    throw new Error("SEC binary header is too large");
  const output = Buffer.allocUnsafe(8 + headerBytes.length + ciphertext.length);
  MAGIC.copy(output, 0);
  output.writeUInt32BE(headerBytes.length, 4);
  headerBytes.copy(output, 8);
  ciphertext.copy(output, 8 + headerBytes.length);
  return output;
}

/**
 * Analyzes, encrypts, and signs one source/sidecar pair.
 * @param {string} source JavaScript ESM source.
 * @param {string} sidecarSource Static SEC policy source.
 * @param {string} sourcePath Logical source path stored in artifact metadata.
 * @param {object} [options] Encryption and signing options.
 * @returns {Uint8Array} Complete SEC2 binary artifact.
 * @throws {Error} If source analysis, encryption, or signing fails.
 */
export function compileSecFile(source, sidecarSource, sourcePath, options) {
  return encryptAndSign(
    analyzeSecFile(source, sidecarSource, sourcePath),
    options,
  );
}

/**
 * Reads signing key files and emits an artifact labeled for development builds.
 * @param {object} compiled Analyzed source from {@link analyzeSecFile}.
 * @param {string} privatePath Ed25519 private-key PEM file path.
 * @param {string} publicPath Ed25519 public-key PEM file path.
 * @param {string} password Shared artifact encryption password.
 * @returns {Uint8Array} Complete SEC2 binary artifact.
 * @throws {Error} If a key file cannot be read or signing fails.
 */
export function signAndEmit(compiled, privatePath, publicPath, password) {
  return encryptAndSign(compiled, {
    password,
    privateKeyPem: fs.readFileSync(privatePath, "utf8"),
    publicKeyPem: fs.readFileSync(publicPath, "utf8"),
    publisher: "development",
  });
}

/**
 * Lists top-level JavaScript source files, excluding SEC sidecars.
 * @param {object} config Project configuration.
 * @param {string} [root=process.cwd()] Project root directory.
 * @returns {string[]} Absolute source file paths.
 * @throws {Error} If the configured source directory does not exist.
 */
export function getSecSourceFiles(config, root = process.cwd()) {
  const sourceDir = path.resolve(root, config.source?.directory || "./source");
  if (!fs.existsSync(sourceDir) || !fs.statSync(sourceDir).isDirectory()) {
    throw new Error(
      `SEC source directory not found: ${path.relative(root, sourceDir)}`,
    );
  }
  return fs
    .readdirSync(sourceDir)
    .filter((file) => file.endsWith(".js") && !file.endsWith(".sec.js"))
    .map((file) => path.join(sourceDir, file));
}

/**
 * Validates all configured source/sidecar pairs without producing artifacts.
 * @param {object} config SEC project configuration.
 * @param {string} [root=process.cwd()] Project root directory.
 * @returns {Array<{ file: string, sidecar: string, compiled: object }>} Validated inputs.
 * @throws {Error} If a source directory, sidecar, or SEC policy is invalid.
 */
export function checkSecProject(config, root = process.cwd()) {
  const files = getSecSourceFiles(config, root);
  if (!files.length) throw new Error("No source files found");
  const checked = [];
  for (const file of files) {
    const sidecar = file.replace(/\.js$/, ".sec.js");
    if (!fs.existsSync(sidecar)) {
      throw new Error(`Missing SEC sidecar: ${path.relative(root, sidecar)}`);
    }
    const compiled = analyzeSecFile(
      fs.readFileSync(file, "utf8"),
      fs.readFileSync(sidecar, "utf8"),
      file,
    );
    checked.push({ file, sidecar, compiled });
  }
  return checked;
}

/**
 * Validates and builds every configured SEC source artifact.
 * @param {object} config SEC project configuration.
 * @param {{ root?: string, password?: string, publisher?: string, privateKeyPem?: string, publicKeyPem?: string }} [options]
 * @returns {Array<{ file: string, sidecar: string, output: string }>}
 * @throws {Error} If validation or artifact generation fails.
 */
export function buildSecProject(
  config,
  {
    root = process.cwd(),
    password,
    publisher = "development",
    privateKeyPem,
    publicKeyPem,
  } = {},
) {
  if (typeof password !== "string" || !password) {
    throw new Error("SEC artifact password is required");
  }
  if (!privateKeyPem || !publicKeyPem) {
    throw new Error("SEC signing private and public keys are required");
  }
  const checked = checkSecProject(config, root);
  const outputDir = path.resolve(
    root,
    config.output?.directory || config.source?.directory || "./source",
  );
  fs.mkdirSync(outputDir, { recursive: true });
  return checked.map(({ file, sidecar }) => {
    const artifact = compileSecFile(
      fs.readFileSync(file, "utf8"),
      fs.readFileSync(sidecar, "utf8"),
      file,
      { password, privateKeyPem, publicKeyPem, publisher },
    );
    const name = path.basename(file, path.extname(file));
    const output = path.join(outputDir, `${name}.sec.bin`);
    fs.writeFileSync(output, artifact, { mode: 0o644 });
    return { file, sidecar, output };
  });
}
