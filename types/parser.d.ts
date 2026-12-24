/** Validated parsed SEC2 binary artifact. */
export interface ParsedSecArtifact {
  /** SEC artifact format identifier. */
  format: "SEC";
  /** SEC2 format version. */
  version: "2.0";
  /** Public source and module metadata. */
  metadata: Record<string, unknown>;
  /** Discovered callable operation names. */
  exports: string[];
  /** Signed user permission lists. */
  policy: { users: Record<string, string[]> };
  /** Encryption parameters and ciphertext. */
  encryption: Record<string, unknown>;
  /** SHA-256 digest of the ciphertext. */
  ciphertextHash: string;
  /** Publisher signature and integrity metadata. */
  manifest: Record<string, unknown>;
}

/** Parses and validates a binary SEC2 artifact without decrypting it. */
export function parseSecArtifact(secCode: Uint8Array): ParsedSecArtifact;
/** Returns safe-to-display public metadata for an artifact. */
export function inspectSecArtifact(
  artifact: ParsedSecArtifact,
): Record<string, unknown>;
