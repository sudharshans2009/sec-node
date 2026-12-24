import type { AuthProvider, RuntimeOptions, SecModule } from "./index.js";

/** Browser runtime configuration. */
export interface BrowserRuntimeOptions extends RuntimeOptions {}

/** Isolated browser SEC runtime API. */
export interface BrowserSecRuntime {
  /** Merges defaults applied to subsequent imports. */
  init(options?: BrowserRuntimeOptions): BrowserSecRuntime;
  /** Creates an async callable facade for an artifact URL or configured name. */
  import(url: string | URL, options?: BrowserRuntimeOptions): SecModule;
}

/** Creates an isolated browser SEC runtime. */
export function createSecRuntime(
  initialOptions?: BrowserRuntimeOptions,
): BrowserSecRuntime;
