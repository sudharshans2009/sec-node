import type { ArtifactInspection, SecArtifact } from "./index.js";

/** Validated parsed SEC2 binary artifact. */
export type ParsedSecArtifact = SecArtifact;
export type { ArtifactInspection, SecArtifact };

/** Parses and validates a binary SEC2 artifact without decrypting it. */
export function parseSecArtifact(secCode: Uint8Array): SecArtifact;
/** Returns safe-to-display public metadata for an artifact. */
export function inspectSecArtifact(artifact: SecArtifact): ArtifactInspection;
