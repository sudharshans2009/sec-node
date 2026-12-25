/**
 * SEC2 binary artifact parser and metadata inspector.
 * @module sec-compiler/parser
 */

const MAGIC = [0x53, 0x45, 0x43, 0x32];
const MAX_ARTIFACT_BYTES = 20_000_000;
const MAX_HEADER_BYTES = 1_000_000;

/**
 * Checks whether an input is a supported binary artifact buffer.
 * @param {unknown} value Value to check.
 * @returns {value is Uint8Array} Whether the value is binary data.
 */
function isBinaryArtifact(value) {
  return value instanceof Uint8Array;
}

/**
 * Parses the SEC2 header and attaches the binary ciphertext as base64.
 * @param {Uint8Array} bytes Complete SEC2 binary artifact.
 * @returns {object} Parsed artifact envelope.
 */
function parseBinaryArtifact(bytes) {
  if (bytes.length < 8 || MAGIC.some((byte, index) => bytes[index] !== byte)) {
    throw new Error("INVALID_RESOURCE");
  }
  const headerLength = new DataView(
    bytes.buffer,
    bytes.byteOffset,
    bytes.byteLength,
  ).getUint32(4, false);
  if (
    headerLength < 2 ||
    headerLength > MAX_HEADER_BYTES ||
    8 + headerLength >= bytes.length
  ) {
    throw new Error("INVALID_RESOURCE");
  }
  let artifact;
  try {
    artifact = JSON.parse(
      new TextDecoder().decode(bytes.subarray(8, 8 + headerLength)),
    );
  } catch {
    throw new Error("INVALID_RESOURCE");
  }
  if (
    !artifact ||
    typeof artifact !== "object" ||
    !artifact.encryption ||
    typeof artifact.encryption !== "object"
  ) {
    throw new Error("INVALID_RESOURCE");
  }
  artifact.encryption.ciphertext = toBase64(bytes.subarray(8 + headerLength));
  return artifact;
}

/**
 * Encodes bytes as base64 for the JSON-compatible artifact envelope.
 * @param {Uint8Array} bytes Bytes to encode.
 * @returns {string} Base64 text.
 */
function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Validates the required SEC2 envelope fields and algorithms.
 * @param {object} artifact Parsed artifact envelope.
 * @returns {void}
 * @throws {Error} If the envelope has an invalid shape or unsupported format.
 */
function validateBinaryArtifact(artifact) {
  const {
    encryption,
    manifest,
    metadata,
    policy,
    exports: moduleExports,
  } = artifact;
  if (
    artifact.format !== "SEC" ||
    artifact.version !== "2.0" ||
    encryption?.algorithm !== "AES-256-GCM" ||
    encryption?.kdf !== "PBKDF2-SHA-256" ||
    !Number.isInteger(encryption.iterations) ||
    typeof encryption.salt !== "string" ||
    typeof encryption.iv !== "string" ||
    typeof encryption.ciphertext !== "string" ||
    typeof artifact.ciphertextHash !== "string" ||
    !/^[a-f0-9]{64}$/.test(artifact.ciphertextHash) ||
    typeof metadata?.name !== "string" ||
    !metadata.name ||
    typeof metadata.resourceVersion !== "string" ||
    typeof metadata.source !== "string" ||
    !metadata.source ||
    !/^[a-f0-9]{64}$/.test(metadata.sourceHash) ||
    policy?.version !== "2.0" ||
    typeof policy.name !== "string" ||
    !policy.name ||
    !policy?.users ||
    typeof policy.users !== "object" ||
    Array.isArray(policy.users) ||
    !Array.isArray(moduleExports) ||
    !moduleExports.length ||
    moduleExports.some((name) => typeof name !== "string" || !name) ||
    Object.values(policy.users).some(
      (permissions) =>
        !Array.isArray(permissions) ||
        permissions.some(
          (permission) => typeof permission !== "string" || !permission,
        ),
    ) ||
    manifest?.algorithm !== "SHA-256" ||
    manifest?.signatureAlgorithm !== "Ed25519" ||
    typeof manifest.integrity !== "string" ||
    typeof manifest.signedPayload !== "string" ||
    typeof manifest.signature !== "string"
  ) {
    throw new Error("INVALID_RESOURCE");
  }
}

/**
 * Parses and validates a binary SEC2 artifact without decrypting its source.
 * @param {Uint8Array} secCode Binary SEC2 artifact.
 * @returns {import("../../types/parser.d.ts").ParsedSecArtifact} Parsed artifact.
 * @throws {Error} If the artifact is invalid or exceeds parser size limits.
 */
export function parseSecArtifact(secCode) {
  if (isBinaryArtifact(secCode)) {
    if (secCode.length > MAX_ARTIFACT_BYTES)
      throw new Error("RESOURCE_TOO_LARGE");
    const artifact = parseBinaryArtifact(secCode);
    validateBinaryArtifact(artifact);
    return artifact;
  }
  throw new TypeError("SEC artifact must be binary data");
}

/**
 * Returns safe-to-display metadata for a parsed SEC artifact.
 * @param {import("../../types/parser.d.ts").ParsedSecArtifact} artifact Parsed artifact.
 * @returns {import("../../types/index.d.ts").ArtifactInspection} Public artifact summary.
 */
export function inspectSecArtifact(artifact) {
  const encoded = artifact.encryption.ciphertext;
  return {
    format: artifact.format,
    version: artifact.version,
    encrypted: true,
    metadata: artifact.metadata || null,
    exports: artifact.exports || [],
    users: artifact.policy ? Object.keys(artifact.policy.users) : [],
    encryption: {
      algorithm: artifact.encryption.algorithm,
      kdf: artifact.encryption.kdf,
      iterations: artifact.encryption.iterations,
      ciphertextBytes: Math.max(
        0,
        Math.floor((encoded.length * 3) / 4) -
          (encoded.endsWith("==") ? 2 : encoded.endsWith("=") ? 1 : 0),
      ),
    },
    signature: {
      algorithm: artifact.manifest.signatureAlgorithm,
      integrity: artifact.manifest.integrity,
      publisher: artifact.manifest.publisher,
    },
  };
}
