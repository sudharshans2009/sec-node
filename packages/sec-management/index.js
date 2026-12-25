/** Node package entry point exposing compiler, artifact, and runtime APIs. */

/** Compiler analysis, signing, project validation, and build APIs. */
export {
  analyzeSecFile,
  compileSecFile,
  compileSecSource,
  checkSecProject,
  buildSecProject,
  buildSecBundle,
  resolveSigningKeyPaths,
  signAndEmit,
} from "../sec-compiler/compiler.js";
/** Node artifact verification, decryption, and runtime APIs. */
export {
  verifySec,
  readSecFile,
  compileSecCode,
  parseSecArtifact,
  inspectSecArtifact,
  decryptSec,
  runSecOperation,
  createSecRuntime,
} from "./management.js";
/** Environment-configured default Node runtime. */
export { default } from "./management.js";
