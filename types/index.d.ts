/** Context passed to an application's authentication provider. */
export interface AuthContext {
  /** User identity being authenticated. */
  username: string;
  /** SEC artifact password supplied for this load. */
  password: string;
  /** Parsed, signed artifact being accessed. */
  artifact: SecArtifact;
}

/** Application-provided identity verification hook. */
export interface AuthProvider {
  /**
   * Authenticates a user before an artifact is decrypted.
   * @param context Identity and artifact context.
   * @returns Whether authentication succeeded.
   */
  authenticate(context: AuthContext): boolean | Promise<boolean>;
}

/** Parsed SEC2 artifact envelope. */
export interface SecArtifact {
  /** SEC artifact format identifier. */
  format: "SEC";
  /** SEC artifact format version. */
  version: "2.0";
  /** Public artifact identity and source-integrity metadata. */
  metadata: {
    /** Logical module name from the sidecar. */
    name: string;
    /** Resource version from the sidecar, defaulting to `1.0.0`. */
    resourceVersion: string;
    /** Source basename used for relative dependency resolution. */
    source: string;
    /** SHA-256 digest of the plaintext source. */
    sourceHash: string;
  };
  /** Callable operations declared by the source module. */
  exports: string[];
  /** Signed per-user operation permissions. */
  policy: {
    /** Policy schema version. */
    version: "2.0";
    /** Logical module name. */
    name: string;
    /** Usernames mapped to permission lists. */
    users: Record<string, string[]>;
  };
  /** Public encryption algorithm and KDF parameters. */
  encryption: Record<string, unknown>;
  /** SHA-256 digest of the encrypted payload. */
  ciphertextHash: string;
  /** Signature and publisher metadata. */
  manifest: Record<string, unknown>;
}

/** Credentials and options accepted by Node and browser runtimes. */
export interface RuntimeOptions {
  /** Username whose signed policy permissions will be enforced. */
  username?: string;
  /** Shared artifact decryption password. */
  password?: string;
  /** Trusted publisher public key in PEM format. */
  trustedPublicKeyPem?: string;
  /** Names mapped to artifact paths or URLs. */
  artifacts?: Record<string, string | URL>;
  /** Optional application authentication provider. */
  authProvider?: AuthProvider;
}

/** Operation facade returned by `SecRuntime.import()`. */
export interface SecModule<ReadyResult = void> {
  /** Loads and prepares the artifact graph without invoking an operation. */
  ready(): Promise<ReadyResult>;
  /** An authorized operation; after `ready()`, its return matches the export. */
  [operation: string]: (...args: unknown[]) => unknown;
}

/** Isolated SEC runtime interface. */
export interface SecRuntime {
  /** Merges defaults applied to subsequent imports. */
  init(options?: RuntimeOptions): SecRuntime;
  /** Creates an operation facade for an artifact. */
  import(filePath: string | URL, overrides?: RuntimeOptions): SecModule<void>;
}

/** Options for direct execution of one exported operation. */
export interface OperationOptions extends RuntimeOptions {
  /** Optional identity alias; defaults to `username`. */
  username?: string;
  /** Identity used to select the policy entry. */
  user?: string;
  /** Exported operation name to invoke. */
  operation: string;
  /** Arguments passed to the operation. */
  args?: unknown[];
  /** Base directory for dependency resolution. */
  sourceDirectory?: string;
  /** Path of the root artifact for graph resolution. */
  artifactPath?: string;
}

/** Decrypted artifact payload returned by `decryptSec()`. */
export interface DecryptedSecArtifact {
  /** Decrypted JavaScript ESM source. */
  source: string;
  /** Public artifact metadata. */
  metadata: SecArtifact["metadata"];
  /** Per-user policy grants. */
  policy: SecArtifact["policy"];
  /** Exported operation names. */
  exports: string[];
}

/** Public metadata summary returned by `inspectSecArtifact()`. */
export interface ArtifactInspection {
  /** Artifact format identifier and version. */
  format: string;
  version: string;
  /** Always true for a valid SEC2 artifact. */
  encrypted: boolean;
  /** Public artifact metadata, when present. */
  metadata: SecArtifact["metadata"] | null;
  /** Callable operation names. */
  exports: string[];
  /** Usernames in the signed policy. */
  users: string[];
  /** Encryption algorithm, KDF, work factor, and ciphertext size. */
  encryption: {
    algorithm: string;
    kdf: string;
    iterations: number;
    ciphertextBytes: number;
  };
  /** Signature algorithm, integrity digest, and publisher label. */
  signature: {
    algorithm: string;
    integrity: string;
    publisher: string;
  };
}

/** Creates an isolated Node SEC runtime. */
export function createSecRuntime(initialOptions?: RuntimeOptions): SecRuntime;
/** Verifies the signature and integrity of a binary artifact. */
export function verifySec(
  secFile: Uint8Array,
  trustedPublicKeyPem: string,
): SecArtifact;
/** Reads artifact bytes from a filesystem path or file URL. */
export function readSecFile(filePath: string | URL): Uint8Array;
/** Parses a binary SEC2 artifact without decrypting it. */
export function parseSecArtifact(bytes: Uint8Array): SecArtifact;
/** Extracts display-safe metadata from a parsed artifact. */
export function inspectSecArtifact(artifact: SecArtifact): ArtifactInspection;
/** Verifies and decrypts an artifact. */
export function decryptSec(
  secFile: Uint8Array,
  options: RuntimeOptions,
): DecryptedSecArtifact;
/** Verifies, authorizes, loads, and invokes one operation. */
export function runSecOperation(
  secFile: Uint8Array,
  options: OperationOptions,
): Promise<unknown>;
export {
  analyzeSecFile,
  buildSecBundle,
  buildSecProject,
  checkSecProject,
  compileSecFile,
  compileSecSource,
  resolveSigningKeyPaths,
  signAndEmit,
} from "./compiler.js";

/** Compiles and signs source plus its static SEC policy sidecar. */
export function compileSecCode(
  source: string,
  sidecarSource: string,
  options: {
    sourcePath?: string;
    privateKeyPem: string;
    publicKeyPem: string;
    password: string;
    publisher?: string;
  },
): Uint8Array;

/** Default process-configured Node runtime. */
declare const sec: SecRuntime;
export default sec;
