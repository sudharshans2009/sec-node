# Security Hardening TODO

Actionable engineering checklist derived from the technical security and source-code analyses of `sec-node`.

> **Context:** `sec-node` already uses strong, standard cryptographic primitives (`AES-256-GCM`, `PBKDF2-HMAC-SHA-256` with 600,000 iterations, random 16-byte salt / 12-byte IV, AAD, `SHA-256` hashes, and `Ed25519` signatures), canonical signed metadata verified before decryption, binary format size limits, static policy parsing, and explicit sandbox documentation. Both Node and browser runtimes enforce the `600,000–2,000,000` PBKDF2 iteration range during decryption (the binary parser itself checks structure only).
>
> The items below synthesize the architectural and source-code security reviews into a phased remediation checklist.

---

## Priority 1 — Phase 1: Immediate Security Hardening (Highest)

_Addresses execution isolation, credential exposure, event-loop blocking, temporary disk exposure, plaintext fallback, and authorization-boundary clarity._

### Remove artifact password from `authProvider` context

- [ ] Stop passing the shared artifact decryption `password` to `authProvider.authenticate()` in both `packages/sec-management/management.js` (`prepareSecModule`) and `packages/sec-browser/index.js` (`fetchSecArtifact`). _(Note: breaking change for providers reading `context.password`; coordinate with `types/index.d.ts`, docs, and tests.)_
- [ ] Pass a restricted, frozen/immutable authentication context (e.g., `{ username, artifact: { metadata, policy } }`) instead of the mutable internal `artifact` object so providers cannot tamper with verified state or accidentally log extra fields.

### Mandatory authentication & credential hygiene

- [ ] Add a strict/production runtime option (e.g., `requireAuthProvider: true`) in `packages/sec-management/management.js` and `packages/sec-browser/index.js` that rejects loads without a valid `authProvider.authenticate()` implementation.
- [ ] Add reference integration tests and an example demonstrating real server-verified identity derivation (instead of caller-supplied `username` values).
- [ ] Test all authentication failure paths in both Node and browser runtimes:
  - [ ] Unknown username (including prototype keys)
  - [ ] Denied operation
  - [ ] `authProvider.authenticate()` returning falsy
  - [ ] `authProvider.authenticate()` throwing/rejecting asynchronously
  - [ ] Missing or malformed `authProvider`
- [ ] Review credential handling guidance and CLI warnings to discourage sharing a single reusable artifact password across unrelated users, environments, or deployments.

### Strict dependency protection (disable plaintext fallback)

- [ ] Add an explicit strict-security option (e.g., `sec.init({ strict: true })`) in both `packages/sec-management/management.js` and `packages/sec-browser/module-graph.js` that:
  - [ ] Requires every relative dependency to have a valid signed SEC artifact.
  - [ ] Fails closed on missing `.sec.bin` artifacts (disables plain `.js` fallback).
  - [ ] Reports the exact dependency path/specifier that failed.
- [ ] Add CLI/config support (e.g., in `sec.config.mjs` and `sec-node doctor`) to warn or fail when a project mixes protected artifacts with unencrypted relative `.js` dependencies.
- [ ] Add tests confirming strict mode fails closed for both static and dynamic relative `.js` imports when `.sec.bin` is missing.
- [ ] Enforce dependency path boundary checks so relative, absolute, or symlinked imports cannot escape the intended artifact root directory when strict mode is enabled.

### Asynchronous PBKDF2 & DoS/concurrency hardening

- [ ] Replace synchronous `crypto.pbkdf2Sync` in the Node runtime (`packages/sec-management/management.js`, `decryptSecArtifact`) with async `crypto.pbkdf2` so 600,000–2,000,000 iteration derivations do not block the event loop. _(Preserve backwards compatibility if `decryptSec` must remain synchronous by introducing an async helper for `prepareSecModule` or bumping major version.)_
- [ ] Evaluate worker-thread offloading for CPU-heavy decryption/verification under concurrent server load.
- [ ] Add concurrency/rate-limiting guidance (and optional hook/bounds) around repeated authentication and decryption requests in both Node and browser runtimes.

### Eliminate or isolate temporary plaintext source files

- [ ] Investigate in-memory ESM loading alternatives to temporary `.mjs` files written beside artifacts in `packages/sec-management/management.js` (e.g., Node `module.registerHooks` / custom loader hooks or `vm` module APIs) and evaluate compatibility across supported Node.js versions (20.6+, 22, 24).
- [ ] While temporary files remain used:
  - [ ] Stop placing decrypted source beside distributable artifacts; support a dedicated, private runtime temporary directory (e.g., tmpfs / ramdisk) with restrictive directory permissions (`0700`).
  - [ ] Add startup cleanup for abandoned `.sec-module-*` files left behind by crashes/`SIGKILL` (where `finally` never runs).
  - [ ] Add tests verifying cleanup behavior on import errors, syntax errors, and concurrent loads.
  - [ ] Document host disk-encryption, backup-exclusion, same-UID process, and filesystem-watcher risks clearly in `docs/SECURITY.md`.

### Execution isolation

- [ ] Design and prototype an optional isolated worker/process execution mode in `packages/sec-management/management.js` with least-privilege permissions (restricted filesystem, network, environment variables, and resource limits).
- [ ] Document clear deployment patterns using OS/container/process isolation for untrusted or third-party modules in `docs/SECURITY.md`.
- [ ] Consider a static warning or CLI `doctor` check in `packages/sec-compiler/cli.js` for risky top-level side effects or Node built-in imports (`node:fs`, `node:child_process`, `node:net`, etc.) when strict policies are requested.

---

## Priority 2 — Phase 2: Enterprise Security & Key Architecture (High)

_Addresses shared-password/key-lifecycle limitations, nested permission boundaries, and metadata leakage._

### Per-module encryption & key management

- [ ] Design per-module encryption keys with a key-wrapping mechanism so compromising one credential does not expose an entire dependency graph.
- [ ] Support independent key rotation and module-level access revocation without re-encrypting unrelated artifacts.
- [ ] Add artifact expiration and minimum-version / rollback-control metadata policies (update `compiler.js`, `parser.js`, both runtimes, `docs/FILE_FORMAT.md`, and tests together).

### Signing-key lifecycle & trust management

- [ ] Design a multi-key trust store option (e.g., accepting multiple trusted Ed25519 public keys instead of a single `trustedPublicKeyPem` per graph) in `packages/sec-management/management.js` and `packages/sec-browser/index.js`.
- [ ] Evaluate adding a signer key identifier (`kid` / key fingerprint) to the `SEC2` manifest (update `packages/sec-compiler/compiler.js`, `packages/sec-compiler/parser.js`, both runtimes, `docs/FILE_FORMAT.md`, and tests together).
- [ ] Specify a revocation mechanism (e.g., revoking compromised key IDs or enforcing minimum allowed `resourceVersion`/manifest metadata).
- [ ] Document step-by-step key rotation, trust-store rollout, and emergency compromised-key response procedures in `docs/SECURITY.md`.
- [ ] Document managed/external signing workflow guidance (KMS/HSM/CI secret store integration without keeping long-lived private keys on developer or runtime hosts).

### Permission facade & nested authorization policies

- [ ] Define explicitly whether authorization applies to module exports, default-object methods, or returned capabilities, and document those boundaries clearly in `docs/API.md` and `docs/SECURITY.md`.
- [ ] Evaluate optional nested-operation policies for objects containing nested functions and functions returned by permitted operations in `packages/sec-common/module-facade.js`.
- [ ] Document and test side-effect risks from module-local helpers, top-level initialization code executed on import, and imported dependencies.
- [ ] Add tests specifically covering returned functions, objects with nested methods, and direct access patterns against `module-facade.js`.

### Metadata confidentiality (`sourceHash`)

- [ ] Document clearly that the unsalted SHA-256 `sourceHash` in visible artifact metadata allows confirming guesses against candidate source files.
- [ ] Evaluate replacing `sourceHash` with a keyed digest (e.g., HMAC using the derived encryption key or moving source integrity solely inside the encrypted/authenticated payload) if source identification is sensitive in future SEC format versions.

### Browser confidentiality boundaries

- [ ] Keep browser-side SEC clearly scoped to **integrity and protected distribution**, never secrecy from the recipient.
- [ ] Continue directing developers in `README.md`, `docs/USER_GUIDE.md`, and `docs/SECURITY.md` to keep proprietary algorithms, secrets, and privileged operations on the server.
- [ ] Add a `sec-node doctor` or documentation check warning against bundling server secrets or embedding static passwords in browser client apps (outside explicit demos).

---

## Priority 3 — Phase 3: Production Readiness, Testing & Deep Audit (Important)

_Addresses production readiness, independent verification, fuzzing, and line-by-line auditing._

### Line-by-line security audit

- [ ] `packages/sec-compiler/compiler.js`: Verify cryptographic parameter generation, key validation, AAD construction, canonicalization consistency, and bundle path checks.
- [ ] `packages/sec-compiler/parser.js`: Audit binary parsing, length bounds, JSON parsing, base64 handling, and schema validation for malformed inputs (and consider whether optional parser-level KDF bounds make sense for early rejection before decryption).
- [ ] `packages/sec-compiler/policy.js`: Audit static AST evaluation for prototype pollution (`__proto__`, `constructor`, `prototype`), unexpected AST node types, and export-to-permission matching edge cases.
- [ ] `packages/sec-common/module-facade.js`: Test whether permission enforcement can be bypassed via `Reflect`, prototype manipulation, `default` object access, re-exports, getters, returned objects/functions, or symbol properties.
- [ ] `packages/sec-common/module-linker.js`: Audit import/export/dynamic-import rewriting and `import.meta.url` rebasing for edge cases or escape vectors.
- [ ] `packages/sec-management/management.js`: Audit runtime config merging, auth/user/decrypt ordering, temporary file lifecycle, symlink traversal, and bundle validation.
- [ ] `packages/sec-browser/index.js` & `packages/sec-browser/module-graph.js`: Verify parity with Node security checks, URL origin restrictions, Blob URL cleanup, and CSP behavior.

### Adversarial, fuzzing & operational tests

- [ ] Add fuzz testing for the binary SEC2 parser (`packages/sec-compiler/parser.js`) and `SEC-BUNDLE` loader.
- [ ] Add adversarial malformed-artifact tests (truncated headers, oversized payloads, invalid UTF-8/base64, tampered AAD fields, mismatched `ciphertextHash`/`sourceHash`, replayed/swapped headers, non-canonical JSON).
- [ ] Add authorization-bypass regression tests targeting `module-facade.js` (including default-object proxies, nested/returned functions, named/aliased exports, non-function exports, and re-exports).
- [ ] Add dependency-resolution boundary tests (path traversal `../`, symlinks, `file:` URLs, query/hash variants, mixed `.js`/`.sec.bin` graphs).
- [ ] Add concurrency, performance, and failure-cleanup tests (parallel `ready()`/calls, event-loop responsiveness under async vs sync PBKDF2, failed dependency imports, read-only artifact directories, stale temporary files).
- [ ] Add resource limits for dependency graph depth, total module count, and fetch/timeout sizes in both Node and browser loaders.
- [ ] Add real-browser end-to-end tests covering Web Crypto verification, `.sec.bin` graphs, `.sec` bundles, CSP with Blob modules, failed fetches, invalid signatures, and permission denials.
- [ ] Publish a browser compatibility matrix based on actually tested engines.

### Independent review, supply chain & release confidence

- [ ] Schedule an independent cryptographic review before claiming production-grade security.
- [ ] Run automated dependency security audits (e.g., `npm audit` / lockfile integrity checks) in CI.
- [ ] Add performance and concurrency benchmarks for representative single- and multi-module builds and loads.
- [ ] Add a CI workflow (`.github/workflows/`) running `npm run check` across supported Node.js versions (20.6+, 22, 24) and building all examples with ephemeral signing keys.
- [ ] Compile a clean TypeScript consumer project against the declarations installed from the packed tarball during `npm run check:package`.
- [ ] Define a release checklist and reproducible build verification (supported Node versions, changelog, package contents, tarball verification, and tagged builds).
