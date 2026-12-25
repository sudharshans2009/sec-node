/**
 * Browser SEC artifact verification, decryption, and operation runtime.
 * @module sec-browser
 */

import { canonicalSecJson } from "../sec-common/canonical.js";
import { buildSecModuleGraph } from "./module-graph.js";
import { parseSecArtifact } from "../sec-compiler/parser.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const defaults = {};

/**
 * Decodes base64 text into bytes.
 * @param {string} value Base64-encoded data.
 * @returns {Uint8Array} Decoded bytes.
 */
function decodeBase64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

/**
 * Encodes UTF-8 text as base64.
 * @param {string} value UTF-8 string.
 * @returns {string} Base64-encoded text.
 */
function encodeBase64Utf8(value) {
  const bytes = encoder.encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Decodes a PEM SubjectPublicKeyInfo block.
 * @param {string} pem PEM-encoded public key.
 * @returns {Uint8Array} DER-encoded key bytes.
 */
function pemToBytes(pem) {
  const encoded = pem.replace(
    /-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g,
    "",
  );
  return decodeBase64(encoded);
}

/**
 * Computes a SHA-256 digest and returns it as lowercase hexadecimal.
 * @param {BufferSource} value Bytes to hash.
 * @returns {Promise<string>} Hex-encoded digest.
 */
async function digestHex(value) {
  const digest = await crypto.subtle.digest("SHA-256", value);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Returns the canonical bytes authenticated by AES-GCM.
 * @param {object} artifact Parsed SEC artifact.
 * @returns {Uint8Array} Additional authenticated data.
 */
function getAdditionalData(artifact) {
  return encoder.encode(
    canonicalSecJson({
      format: artifact.format,
      version: artifact.version,
      metadata: artifact.metadata,
      exports: artifact.exports,
      policy: artifact.policy,
      encryption: {
        algorithm: artifact.encryption.algorithm,
        kdf: artifact.encryption.kdf,
        iterations: artifact.encryption.iterations,
        salt: artifact.encryption.salt,
        iv: artifact.encryption.iv,
      },
    }),
  );
}

/**
 * Verifies the ciphertext, manifest, and publisher signature.
 * @param {object} artifact Parsed SEC artifact.
 * @param {string} publicKeyPem Trusted Ed25519 public key.
 * @returns {Promise<void>}
 * @throws {Error} If integrity or signature verification fails.
 */
async function verifyArtifact(artifact, publicKeyPem) {
  if (!publicKeyPem) throw new Error("A trusted SEC public key is required");
  if (
    (await digestHex(decodeBase64(artifact.encryption.ciphertext))) !==
    artifact.ciphertextHash
  ) {
    throw new Error("SEC artifact ciphertext integrity check failed");
  }
  const signedEnvelope = {
    format: artifact.format,
    version: artifact.version,
    metadata: artifact.metadata,
    exports: artifact.exports,
    policy: artifact.policy,
    encryption: {
      algorithm: artifact.encryption.algorithm,
      kdf: artifact.encryption.kdf,
      iterations: artifact.encryption.iterations,
      salt: artifact.encryption.salt,
      iv: artifact.encryption.iv,
    },
    ciphertextHash: artifact.ciphertextHash,
  };
  const signedPayload = canonicalSecJson(signedEnvelope);
  if (
    signedPayload !== artifact.manifest.signedPayload ||
    (await digestHex(encoder.encode(signedPayload))) !==
      artifact.manifest.integrity
  ) {
    throw new Error("SEC artifact manifest integrity check failed");
  }
  const key = await crypto.subtle.importKey(
    "spki",
    pemToBytes(publicKeyPem),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    "Ed25519",
    key,
    decodeBase64(artifact.manifest.signature),
    encoder.encode(signedPayload),
  );
  if (!valid) throw new Error("SEC artifact signature verification failed");
}

/**
 * Decrypts an already verified artifact and checks the source hash.
 * @param {object} artifact Verified SEC artifact.
 * @param {string} password Shared artifact password.
 * @returns {Promise<string>} Decrypted ESM source.
 * @throws {Error} If the password or encryption parameters are invalid.
 */
async function decryptArtifact(artifact, password) {
  if (!password) throw new Error("SEC artifact password is required");
  if (
    !Number.isInteger(artifact.encryption.iterations) ||
    artifact.encryption.iterations < 600_000 ||
    artifact.encryption.iterations > 2_000_000
  ) {
    throw new Error("SEC artifact KDF settings are outside allowed bounds");
  }
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: decodeBase64(artifact.encryption.salt),
      iterations: artifact.encryption.iterations,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: decodeBase64(artifact.encryption.iv),
      additionalData: getAdditionalData(artifact),
      tagLength: 128,
    },
    key,
    decodeBase64(artifact.encryption.ciphertext),
  );
  const source = decoder.decode(plaintext);
  if (
    (await digestHex(encoder.encode(source))) !== artifact.metadata.sourceHash
  ) {
    throw new Error("SEC source hash validation failed");
  }
  return source;
}

/**
 * Creates the permission-checked browser resource facade for one artifact.
 * @param {string|URL} url Artifact URL or configured artifact name.
 * @param {object} [options] Runtime settings for this resource.
 * @returns {object} Async callable operation facade.
 */
function createSecResource(url, options = {}) {
  const settings = { ...defaults, ...options };
  let artifactPromise;
  let modulePromise;
  const moduleBlobUrls = [];

  /** @param {URL} artifactUrl URL to validate. @returns {void} */
  const validateArtifactUrl = (artifactUrl) => {
    if (
      artifactUrl.protocol !== "https:" &&
      !(
        artifactUrl.protocol === "http:" &&
        ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
          artifactUrl.hostname,
        )
      )
    ) {
      throw new Error(
        "SEC browser artifacts must be served over HTTPS (HTTP is allowed on localhost)",
      );
    }
  };

  /**
   * Fetches, verifies, authenticates, and decrypts one artifact.
   * @param {URL} artifactUrl Artifact URL.
   * @param {boolean} [allowMissing=false] Return `null` for HTTP 404 when true.
   * @returns {Promise<{ artifact: object, artifactUrl: URL, source: string }|null>}
   */
  const fetchSecArtifact = async (artifactUrl, allowMissing = false) => {
    validateArtifactUrl(artifactUrl);
    const response = await fetch(artifactUrl, { credentials: "same-origin" });
    if (allowMissing && response.status === 404) return null;
    if (!response.ok)
      throw new Error(
        `SEC artifact request failed with HTTP ${response.status}`,
      );
    const artifact = parseSecArtifact(
      new Uint8Array(await response.arrayBuffer()),
    );
    await verifyArtifact(artifact, settings.trustedPublicKeyPem);
    if (!Object.hasOwn(artifact.policy.users, settings.username)) {
      throw new Error("SEC user not found");
    }
    if (settings.authProvider) {
      if (typeof settings.authProvider.authenticate !== "function") {
        throw new TypeError("SEC auth provider must implement authenticate");
      }
      const authenticated = await settings.authProvider.authenticate({
        username: settings.username,
        password: settings.password,
        artifact,
      });
      if (!authenticated) throw new Error("SEC authentication failed");
    }
    const source = await decryptArtifact(artifact, settings.password);
    return { artifact, artifactUrl, source };
  };

  /** @returns {Promise<{ artifact: object, artifactUrl: URL, source: string }>} */
  const loadArtifact = async () => {
    if (!artifactPromise) {
      artifactPromise = (async () => {
        const artifacts = settings.artifacts || {};
        const resolvedUrl =
          typeof url === "string" && Object.hasOwn(artifacts, url)
            ? artifacts[url]
            : url;
        const artifactUrl = new URL(
          resolvedUrl,
          globalThis.document?.baseURI || globalThis.location?.href,
        );
        return fetchSecArtifact(artifactUrl);
      })();
    }
    return artifactPromise;
  };

  /**
   * Creates and imports browser Blob modules for a verified SEC graph.
   * @param {{ artifact: object, artifactUrl: URL, source: string }} root Root graph module.
   * @returns {Promise<object>} Imported ESM namespace.
   */
  const loadBrowserGraph = async (root) => {
    const isNode = typeof process !== "undefined" && process.versions?.node;
    const createdUrls = [];
    try {
      const rootUrl = await buildSecModuleGraph(root, {
        fetchSecArtifact,
        username: settings.username,
        /** @param {string} source Module source for a Blob or data URL. @returns {string} */
        createModuleUrl(source) {
          if (isNode) {
            return `data:text/javascript;base64,${encodeBase64Utf8(source)}`;
          }
          const blobUrl = URL.createObjectURL(
            new Blob([source], { type: "text/javascript" }),
          );
          createdUrls.push(blobUrl);
          return blobUrl;
        },
      });
      const namespace = await import(rootUrl);
      if (createdUrls.length) {
        moduleBlobUrls.push(...createdUrls);
        /** Releases Blob URLs created for this graph. @returns {void} */
        const release = () => {
          for (const blobUrl of moduleBlobUrls.splice(0))
            URL.revokeObjectURL(blobUrl);
        };
        globalThis.addEventListener?.("pagehide", release, { once: true });
      }
      return namespace;
    } catch (error) {
      for (const blobUrl of createdUrls) URL.revokeObjectURL(blobUrl);
      throw error;
    }
  };

  /** @returns {Promise<object>} Loaded ESM module namespace. */
  const loadModule = async () => {
    if (!modulePromise) {
      modulePromise = (async () => {
        const root = await loadArtifact();
        return loadBrowserGraph(root);
      })();
    }
    return modulePromise;
  };

  const api = new Proxy(Object.create(null), {
    /**
     * Resolves resource methods and facade metadata.
     * @param {object} _target Proxy target.
     * @param {PropertyKey} operation Requested facade property.
     * @returns {unknown} Resource method or facade metadata.
     */
    get(_target, operation) {
      if (operation === "ready") return loadArtifact;
      if (operation === "then") return undefined;
      if (operation === "toJSON") return () => "[SEC Resource]";
      if (typeof operation !== "string") return undefined;
      /**
       * Checks the operation grant, loads the module, and invokes the export.
       * @param {...unknown} args Operation arguments.
       * @returns {Promise<unknown>} Operation result.
       */
      const invoke = async (...args) => {
        const { artifact } = await loadArtifact();
        const grants = artifact.policy.users?.[settings.username];
        const permissions = Array.isArray(grants) ? grants : [];
        if (!permissions.includes("*") && !permissions.includes(operation)) {
          throw new Error(
            `SEC permission denied for ${settings.username}: ${operation}`,
          );
        }
        const module = await loadModule();
        const method =
          typeof module[operation] === "function"
            ? module[operation]
            : typeof module.default?.[operation] === "function"
              ? module.default[operation]
              : undefined;
        if (!method) throw new Error(`SEC export not found: ${operation}`);
        return method(...args);
      };
      return invoke;
    },
  });
  return api;
}

/**
 * Creates a browser SEC runtime that applies defaults to subsequent imports.
 * @param {object} [initialOptions] Default credentials, key, artifacts, and provider.
 * @returns {{ init: (options?: object) => object, import: (url: string|URL, options?: object) => object }}
 */
export function createSecRuntime(initialOptions = {}) {
  Object.assign(defaults, initialOptions);
  return Object.freeze({
    /**
     * Merges default runtime options for subsequent imports.
     * @param {object} [options] Options to merge into runtime defaults.
     * @returns {object} This runtime.
     */
    init(options = {}) {
      Object.assign(defaults, options);
      return this;
    },
    /**
     * Creates a resource facade for a URL or artifact name.
     * @param {string|URL} url Artifact URL or configured artifact name.
     * @param {object} [options] Per-resource runtime options.
     * @returns {object} Async callable operation facade.
     */
    import(url, options = {}) {
      return createSecResource(url, options);
    },
  });
}

const sec = createSecRuntime();
export default sec;
