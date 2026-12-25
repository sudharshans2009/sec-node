# Security TODO

Actionable engineering checklist derived from the technical security analysis of `sec-node`.

> **Context:** `sec-node` already uses strong, standard cryptographic primitives (`AES-256-GCM`, `PBKDF2-HMAC-SHA-256` with 600,000 iterations, random 16-byte salt / 12-byte IV, AAD, `SHA-256` hashes, and `Ed25519` signatures) and static policy parsing. The items below focus on the architectural, lifecycle, runtime, and testing gaps required to harden the project beyond experimental/trusted-code distribution.

---

## Priority 1 — Execution Isolation (Highest)

_Addresses Finding 1 (No actual execution sandbox) and Finding 6 (Operation permissions are not a complete security boundary)._

- [ ] Design and prototype an optional isolated worker/process execution mode in `packages/sec-management/management.js` with least-privilege permissions (restricted filesystem, network, environment variables, and resource limits).
- [ ] Document clear deployment patterns using OS/container/process isolation for untrusted or third-party modules in `docs/SECURITY.md`.
- [ ] Explicitly evaluate and document side-effect risks from module initialization code (top-level statements executed on import before facade invocation) and imported dependencies in `packages/sec-common/module-facade.js` and `docs/SECURITY.md`.
- [ ] Consider a static warning or CLI `doctor` check in `packages/sec-compiler/cli.js` for risky top-level side effects or Node built-in imports (`node:fs`, `node:child_process`, `node:net`, etc.) when strict policies are requested.

---

## Priority 2 — Mandatory Authentication & Credential Hygiene (Highest)

_Addresses Finding 2 (Shared password authentication)._

- [ ] Add a strict/production runtime option (e.g., `requireAuthProvider: true`) in `packages/sec-management/management.js` and `packages/sec-browser/index.js` that rejects loads without a valid `authProvider.authenticate()` implementation.
- [ ] Add reference integration tests and an example demonstrating real server-verified identity derivation (instead of caller-supplied `username` values).
- [ ] Test all authentication failure paths in both Node and browser runtimes:
  - [ ] Unknown username (including prototype keys)
  - [ ] Denied operation
  - [ ] `authProvider.authenticate()` returning falsy
  - [ ] `authProvider.authenticate()` throwing/rejecting asynchronously
  - [ ] Missing or malformed `authProvider`
- [ ] Review credential handling guidance and CLI warnings to discourage sharing a single reusable artifact password across unrelated users, environments, or deployments.
- [ ] Explore per-recipient or envelope-encryption key wrapping (if multi-tenant distribution without a shared password becomes a goal) in a design doc before altering the SEC2 format.

---

## Priority 3 — Signing-Key Lifecycle & Trust Management (High)

_Addresses Finding 7 (Signing-key lifecycle needs improvement)._

- [ ] Design a multi-key trust store option (e.g., accepting multiple trusted Ed25519 public keys instead of a single `trustedPublicKeyPem` per graph) in `packages/sec-management/management.js` and `packages/sec-browser/index.js`.
- [ ] Evaluate adding a signer key identifier (`kid` / key fingerprint) to the `SEC2` manifest (update `packages/sec-compiler/compiler.js`, `packages/sec-compiler/parser.js`, both runtimes, `docs/FILE_FORMAT.md`, and tests together).
- [ ] Specify a revocation mechanism (e.g., revoking compromised key IDs or minimum allowed `resourceVersion`/manifest metadata).
- [ ] Document step-by-step key rotation, trust-store rollout, and emergency compromised-key response procedures in `docs/SECURITY.md`.
- [ ] Document managed/external signing workflow guidance (KMS/HSM/CI secret store integration without keeping long-lived private keys on developer or runtime hosts).

---

## Priority 4 — Eliminate or Isolate Temporary Disk Exposure (High)

_Addresses Finding 3 (Decrypted source is temporarily written to disk)._

- [ ] Investigate in-memory ESM loading alternatives to temporary `.mjs` files written beside artifacts in `packages/sec-management/management.js` (e.g., Node `module.registerHooks` / custom loader hooks or `vm` module APIs) and evaluate compatibility across supported Node.js versions (20.6+, 22, 24).
- [ ] If temporary files remain necessary for any Node version or compatibility mode:
  - [ ] Support configuring a dedicated, restricted temporary directory (e.g., tmpfs / ramdisk) rather than always writing beside artifacts.
  - [ ] Add crash-recovery / stale `.sec-module-*` cleanup safeguards (e.g., cleanup on startup/exit signals where possible).
  - [ ] Add tests verifying cleanup behavior on import errors, syntax errors, and concurrent loads.
  - [ ] Document operational risks (same-UID processes, backups, filesystem watchers, crash leftovers) clearly in `docs/SECURITY.md`.

---

## Priority 5 — Strict Dependency Protection (High)

_Addresses Finding 5 (Plain JavaScript dependency fallback)._

- [ ] Add a strict production mode option (e.g., `allowPlainFallback: false` / `strictArtifacts: true`) in both `packages/sec-management/management.js` and `packages/sec-browser/module-graph.js` that rejects plain `.js` dependency fallbacks when a corresponding `.sec.bin` is absent.
- [ ] Add CLI/config support (e.g., in `sec.config.mjs` and `sec-node doctor`) to warn or fail when a project mixes protected artifacts with unencrypted relative `.js` dependencies.
- [ ] Add tests confirming strict mode fails closed for both static and dynamic relative `.js` imports when `.sec.bin` is missing.
- [ ] Enforce dependency path boundary checks so relative/absolute/symlinked imports cannot escape the intended artifact root directory when strict mode is enabled.

---

## Priority 6 — Browser Confidentiality Boundaries (Architectural)

_Addresses Finding 4 (Browser-side confidentiality is limited)._

- [ ] Keep browser-side SEC clearly scoped to **integrity and protected distribution**, never secrecy from the recipient.
- [ ] Continue directing developers in `README.md`, `docs/USER_GUIDE.md`, and `docs/SECURITY.md` to keep proprietary algorithms, secrets, and privileged operations on the server.
- [ ] Add a `sec-node doctor` or documentation check warning against bundling server secrets or embedding static passwords in browser client apps (outside explicit demos).

---

## Priority 7 — Security Testing, Resource Limits & Deep Audit (Important)

_Addresses Section 4 (Development and testing maturity) and Section 9 (Deep security audit)._

### Line-by-line security audit

- [ ] `packages/sec-compiler/compiler.js`: Verify cryptographic parameter generation, key validation, AAD construction, canonicalization consistency, and bundle path checks.
- [ ] `packages/sec-compiler/parser.js`: Audit binary parsing, length bounds, JSON parsing, base64 handling, and schema validation for malformed inputs.
- [ ] `packages/sec-compiler/policy.js`: Audit static AST evaluation for prototype pollution (`__proto__`, `constructor`, `prototype`), unexpected AST node types, and export-to-permission matching edge cases.
- [ ] `packages/sec-common/module-facade.js`: Test whether permission enforcement can be bypassed via `Reflect`, prototype manipulation, `default` object access, re-exports, getters, or symbol properties.
- [ ] `packages/sec-common/module-linker.js`: Audit import/export/dynamic-import rewriting and `import.meta.url` rebasing for edge cases or escape vectors.
- [ ] `packages/sec-management/management.js`: Audit runtime config merging, auth/user/decrypt ordering, temporary file lifecycle, symlink traversal, and bundle validation.
- [ ] `packages/sec-browser/index.js` & `packages/sec-browser/module-graph.js`: Verify parity with Node security checks, URL origin restrictions, Blob URL cleanup, and CSP behavior.

### Adversarial & operational tests

- [ ] Add adversarial malformed-artifact tests (truncated headers, oversized payloads, invalid UTF-8/base64, tampered AAD fields, mismatched `ciphertextHash`/`sourceHash`, replayed/swapped headers, non-canonical JSON).
- [ ] Add authorization-bypass regression tests targeting `module-facade.js` (including default-object proxies, named/aliased exports, non-function exports, and re-exports).
- [ ] Add dependency-resolution boundary tests (path traversal `../`, symlinks, `file:` URLs, query/hash variants, mixed `.js`/`.sec.bin` graphs).
- [ ] Add concurrency and failure-cleanup tests (parallel `ready()`/calls, failed dependency imports, read-only artifact directories, stale temporary files).
- [ ] Add resource limits for dependency graph depth, total module count, and fetch/timeout sizes in both Node and browser loaders.
- [ ] Add real-browser end-to-end tests covering Web Crypto verification, `.sec.bin` graphs, `.sec` bundles, CSP with Blob modules, failed fetches, invalid signatures, and permission denials.
- [ ] Publish a browser compatibility matrix based on actually tested engines.

### Release & CI confidence

- [ ] Add a CI workflow (`.github/workflows/`) running `npm run check` across supported Node.js versions (20.6+, 22, 24) and building all examples with ephemeral signing keys.
- [ ] Compile a clean TypeScript consumer project against the declarations installed from the packed tarball during `npm run check:package`.
- [ ] Define a release checklist (supported Node versions, changelog, package contents, tarball verification, and tagged reproducible builds).
