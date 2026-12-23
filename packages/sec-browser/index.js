import { canonicalSecJson } from "../sec-common/canonical.js";
import { inspectModule, rewriteModuleSource } from "../sec-common/module-linker.js";
import { buildSecModuleGraph } from "./module-graph.js";
import { parseSecArtifact } from "../sec-compiler/parser.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const defaults = {};

function decodeBase64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function pemToBytes(pem) {
  const encoded = pem
    .replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, "");
  return decodeBase64(encoded);
}

async function digestHex(value) {
  const digest = await crypto.subtle.digest("SHA-256", value);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getAdditionalData(artifact) {
  return encoder.encode(canonicalSecJson({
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
  }));
}

async function verifyArtifact(artifact, publicKeyPem) {
  if (!publicKeyPem) throw new Error("A trusted SEC public key is required");
  if (await digestHex(decodeBase64(artifact.encryption.ciphertext)) !== artifact.ciphertextHash) {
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
  if (signedPayload !== artifact.manifest.signedPayload ||
      await digestHex(encoder.encode(signedPayload)) !== artifact.manifest.integrity) {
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

async function decryptArtifact(artifact, password) {
  if (!password) throw new Error("SEC artifact password is required");
  if (!Number.isInteger(artifact.encryption.iterations) ||
      artifact.encryption.iterations < 100_000 ||
      artifact.encryption.iterations > 2_000_000) {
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
  if (await digestHex(encoder.encode(source)) !== artifact.metadata.sourceHash) {
    throw new Error("SEC source hash validation failed");
  }
  return source;
}

function createSecResource(url, options = {}) {
  const settings = { ...defaults, ...options };
  let artifactPromise;
  let modulePromise;
  const moduleBlobUrls = [];

  const validateArtifactUrl = (artifactUrl) => {
    if (artifactUrl.protocol !== "https:" &&
        !(artifactUrl.protocol === "http:" &&
          ["localhost", "127.0.0.1", "::1"].includes(artifactUrl.hostname))) {
      throw new Error("SEC browser artifacts must be served over HTTPS (HTTP is allowed on localhost)");
    }
  };

  const fetchSecArtifact = async (artifactUrl, allowMissing = false) => {
    validateArtifactUrl(artifactUrl);
    const response = await fetch(artifactUrl, { credentials: "same-origin" });
    if (allowMissing && response.status === 404) return null;
    if (!response.ok) throw new Error(`SEC artifact request failed with HTTP ${response.status}`);
    const artifact = parseSecArtifact(new Uint8Array(await response.arrayBuffer()));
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

  const loadArtifact = async () => {
    if (!artifactPromise) {
      artifactPromise = (async () => {
        const artifacts = settings.artifacts || {};
        const resolvedUrl = typeof url === "string" && Object.hasOwn(artifacts, url)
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

  const logicalSourceUrl = ({ artifact, artifactUrl }) => {
    const sourceName = artifact.metadata.source.split(/[\\/]/).at(-1);
    return new URL(sourceName, artifactUrl).href;
  };

  const loadBrowserGraph = async (root) => {
    const createdUrls = [];
    try {
      const rootUrl = await buildSecModuleGraph(root, {
        fetchSecArtifact,
        username: settings.username,
        createModuleUrl(source) {
          const blobUrl = URL.createObjectURL(
            new Blob([source], { type: "text/javascript" }),
          );
          createdUrls.push(blobUrl);
          return blobUrl;
        },
      });
      const namespace = await import(rootUrl);
      moduleBlobUrls.push(...createdUrls);
      const release = () => {
        for (const blobUrl of moduleBlobUrls.splice(0)) URL.revokeObjectURL(blobUrl);
      };
      globalThis.addEventListener?.("pagehide", release, { once: true });
      return namespace;
    } catch (error) {
      for (const blobUrl of createdUrls) URL.revokeObjectURL(blobUrl);
      throw error;
    }
  };

  const loadModule = async () => {
    if (!modulePromise) {
      modulePromise = (async () => {
        const root = await loadArtifact();
        if (typeof process !== "undefined" && process.versions?.node) {
          const moduleInfo = inspectModule(root.source);
          const rewritten = rewriteModuleSource(root.source, moduleInfo, {
            logicalUrl: logicalSourceUrl(root),
            resolveSpecifier(specifier) {
              if (specifier.startsWith("node:")) {
                throw new Error(`Node built-in module is unavailable in browsers: ${specifier}`);
              }
              if (!specifier.startsWith(".") && !specifier.startsWith("/")) {
                return specifier;
              }
              return new URL(specifier, logicalSourceUrl(root)).href;
            },
          });
          const encoded = btoa(unescape(encodeURIComponent(rewritten)));
          return import(`data:text/javascript;base64,${encoded}`);
        }
        return loadBrowserGraph(root);
      })();
    }
    return modulePromise;
  };

  const api = new Proxy(Object.create(null), {
    get(_target, operation) {
      if (operation === "ready") return loadArtifact;
      if (operation === "then") return undefined;
      if (operation === "toJSON") return () => "[SEC Resource]";
      if (typeof operation !== "string") return undefined;
      return async (...args) => {
        const { artifact } = await loadArtifact();
        const grants = artifact.policy.users?.[settings.username];
        const permissions = Array.isArray(grants) ? grants : grants?.permissions || [];
        if (!permissions.includes("*") && !permissions.includes(operation)) {
          throw new Error(`SEC permission denied for ${settings.username}: ${operation}`);
        }
        const module = await loadModule();
        const method = typeof module[operation] === "function"
          ? module[operation]
          : typeof module.default?.[operation] === "function"
            ? module.default[operation]
            : undefined;
        if (!method) throw new Error(`SEC export not found: ${operation}`);
        return method(...args);
      };
    },
  });
  return api;
}

export function createSecRuntime(initialOptions = {}) {
  Object.assign(defaults, initialOptions);
  return Object.freeze({
    init(options = {}) {
      Object.assign(defaults, options);
      return this;
    },
    import(url, options = {}) {
      return createSecResource(url, options);
    },
  });
}

const sec = createSecRuntime();
export default sec;
