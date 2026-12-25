/** Static source-sidecar policy shape accepted by the compiler. */
export interface SecPolicy {
  /** SEC policy schema version. */
  version: "2.0";
  /** Logical module name. */
  name: string;
  /** Optional policy resource version. */
  resourceVersion?: string;
  /** Usernames mapped to operation permission objects. */
  users: Record<string, { permissions: string[] }>;
}

/** Analyzed JavaScript source ready to encrypt and sign. */
export interface CompiledSecSource {
  /** Artifact format identifier and version. */
  format: "SEC";
  version: "2.0";
  /** Module identity, logical source path, and source hash. */
  metadata: {
    name: string;
    resourceVersion: string;
    source: string;
    sourceHash: string;
  };
  /** Operation names discovered in source. */
  exports: string[];
  /** Normalized static policy. */
  policy: {
    version: "2.0";
    name: string;
    users: Record<string, string[]>;
  };
  /** Original JavaScript ESM source to encrypt. */
  source: string;
}

/** Encryption and signing inputs for a SEC artifact. */
export interface CompileOptions {
  /** Shared source-encryption password. */
  password: string;
  /** Publisher Ed25519 private key in PEM format. */
  privateKeyPem: string;
  /** Matching publisher Ed25519 public key in PEM format. */
  publicKeyPem: string;
  /** Optional label recorded in the artifact manifest. */
  publisher?: string;
}

/** SEC project source, output, and signing-key configuration. */
export interface SecConfig {
  /** Directory containing JavaScript and sidecar inputs. */
  source?: { directory?: string };
  /** Directory where `.sec.bin` builds and default `.sec` bundles are written. */
  output?: { directory?: string };
  /** Key paths and environment variable names for signing. */
  signing?: {
    privateKey?: string;
    publicKey?: string;
    privateKeyEnv?: string;
    publicKeyEnv?: string;
  };
}

/** Parses source and its static policy sidecar and validates export permissions. */
export function analyzeSecFile(
  source: string,
  sidecarSource: string,
  sourcePath?: string,
): CompiledSecSource;
/** Alias for `analyzeSecFile()`. */
export function compileSecSource(
  source: string,
  sidecarSource: string,
  sourcePath?: string,
): CompiledSecSource;
/** Resolves configured private/public signing-key file paths. */
export function resolveSigningKeyPaths(
  config: SecConfig,
  root?: string,
): { privatePath: string; publicPath: string };
/** Encrypts analyzed source and signs its canonical SEC envelope. */
export function encryptAndSign(
  compiled: CompiledSecSource,
  options?: CompileOptions,
): Uint8Array;
/** Analyzes, encrypts, and signs one source/sidecar pair. */
export function compileSecFile(
  source: string,
  sidecarSource: string,
  sourcePath: string,
  options: CompileOptions,
): Uint8Array;
/** Reads key files and emits an artifact for development builds. */
export function signAndEmit(
  compiled: CompiledSecSource,
  privatePath: string,
  publicPath: string,
  password: string,
): Uint8Array;
/** Lists configured top-level JavaScript source files. */
export function getSecSourceFiles(config: SecConfig, root?: string): string[];
/** Validates all configured source and sidecar pairs. */
export function checkSecProject(
  config: SecConfig,
  root?: string,
): Array<{ file: string; sidecar: string; compiled: CompiledSecSource }>;
/** Validates and builds all configured SEC artifacts. */
export function buildSecProject(
  config: SecConfig,
  options?: {
    root?: string;
    password: string;
    publisher?: string;
    privateKeyPem: string;
    publicKeyPem: string;
  },
): Array<{ file: string; sidecar: string; output: string }>;
/** Builds every configured module into one portable signed bundle. */
export function buildSecBundle(
  config: SecConfig,
  entryFile: string,
  options?: {
    root?: string;
    output?: string;
    password: string;
    publisher?: string;
    privateKeyPem: string;
    publicKeyPem: string;
  },
): { entry: string; output: string; modules: number };
/** Parses a static policy sidecar without executing it. */
export function parseSecPolicy(source: string): SecPolicy;
/** Serializes JSON-compatible values with recursively sorted object keys. */
export function canonicalSecJson(value: unknown): string;
