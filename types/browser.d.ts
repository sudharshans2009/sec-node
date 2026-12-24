import type { RuntimeOptions, SecArtifact, SecModule } from "./index.js";

/** Browser runtime configuration. */
export interface BrowserRuntimeOptions extends RuntimeOptions {}

/** Root artifact data loaded by the browser runtime's `ready()` method. */
export interface BrowserReadyResult {
  /** Parsed, signature-verified artifact envelope. */
  artifact: SecArtifact;
  /** URL from which the artifact was fetched. */
  artifactUrl: URL;
  /** Decrypted JavaScript source; treat as plaintext-sensitive data. */
  source: string;
}

/** Browser SEC runtime API; instances share module-level defaults. */
export interface BrowserSecRuntime {
  /** Merges defaults applied to subsequent imports. */
  init(options?: BrowserRuntimeOptions): BrowserSecRuntime;
  /** Creates an async callable facade for an artifact URL or configured name. */
  import(
    url: string | URL,
    options?: BrowserRuntimeOptions,
  ): SecModule<BrowserReadyResult>;
}

/** Default browser runtime. */
declare const sec: BrowserSecRuntime;
export default sec;

/** Creates a browser SEC runtime using shared module-level defaults. */
export function createSecRuntime(
  initialOptions?: BrowserRuntimeOptions,
): BrowserSecRuntime;
