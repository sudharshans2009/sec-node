# Project roadmap

## Goal

Make `sec-node` a reliable way to distribute and run trusted JavaScript modules
with signed artifacts and per-operation policy, while being explicit that SEC is
not a sandbox and does not provide real user authentication.

## Current baseline

- Stable package entry points, TypeScript declarations, and JSDoc for package
  APIs.
- Compiler signing rejects non-Ed25519 and mismatched key pairs.
- `npm run check` covers linting, formatting, tests, SEC validation, and a
  packed-package consumer smoke test.
- CI tests supported Node.js versions and builds the multiuser, TypeScript, and
  Vite examples with ephemeral signing keys.
- Documentation describes the security boundaries and production architecture.

### Capabilities available today

| Area            | Available behavior                                                                                           | Important boundary                                                                        |
| --------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| Authoring       | Ordinary ESM `.js` source plus a sibling static `.sec.js` policy.                                            | Sidecars contain data only; they are not executed.                                        |
| Compilation     | Static export/policy validation, AES-256-GCM encryption, PBKDF2-SHA-256 key derivation, and Ed25519 signing. | Builds require a matching Ed25519 pair and shared artifact password.                      |
| Node runtime    | Signature verification, decryption, graph loading, optional auth hook, and operation facade.                 | Runs with the host process's permissions and writes temporary ESM files beside artifacts. |
| Browser runtime | HTTPS fetch, Web Crypto verification/decryption, Blob-based ESM graph loading.                               | Browser code/passwords are visible to recipients; cycles are unsupported.                 |
| CLI             | Init, check, build, parse, verify, exec, watch, doctor, and JSON output for supported commands.              | `parse` inspects structure; it does not authenticate the signature.                       |
| Integrations    | Single/multi-file, multiuser, TypeScript, and Vite examples.                                                 | Demo credentials and keys are not production credentials.                                 |

This table records the current product surface, not a guarantee that every
browser, compiler, or deployment environment has been tested.

## Priorities

### 1. Release and compatibility confidence

**Outcome:** A consumer can install the exact tarball intended for release and
use its documented runtime, CLI, and type surfaces without depending on the
repository checkout.

- Compile a small TypeScript consumer against the declarations installed from
  the packed tarball, not only the repository-local package.
- Verify every documented package export and CLI entry point from a clean
  consumer project.
- Exercise the package from the minimum supported Node.js version as well as
  current supported releases.
- Define the release checklist: supported Node versions, changelog, package
  contents, and verification of the published tarball.
- Decide which API behaviors are stable within the `1.x` line and document
  intentional breaking changes before publishing a major version.

**Done when:** CI validates runtime imports and declaration usage from the
packed package, and a release can be reproduced from a tagged source revision.

### 2. Production identity and key lifecycle

**Outcome:** Application teams can connect SEC policy decisions to their
existing authentication system and manage publisher trust across releases.

- Add integration guidance and tests showing that applications authenticate
  users first, then derive SEC runtime identity from trusted server-side
  context.
- Test unknown users, denied operations, authentication failures, and provider
  exceptions for both Node and browser entry points.
- Specify key rotation, trust-store updates, and compromised-key response.
- Review whether signer identifiers or revocation metadata are needed before
  changing the SEC artifact format.
- Document that runtime options currently accept one trusted public key per
  graph and define a migration plan for artifacts signed with older keys.

**Done when:** integration examples derive SEC identity from authenticated
server context rather than caller-supplied usernames, and operators have a
documented rotation procedure that preserves verification of intentionally
supported artifacts.

### 3. Browser runtime confidence

**Outcome:** Browser compatibility claims are based on real supported engines
and deployment conditions rather than only mocked APIs or build success.

- Add real-browser end-to-end coverage for Web Crypto verification, encrypted
  module loading, dependency graphs, and permission failures.
- Test the documented deployment constraints: HTTPS, public artifacts and
  public keys, and the required Content Security Policy for Blob modules.
- Include a missing dependency fallback, invalid signature, failed fetch, and
  permission denial in browser checks.
- Publish a browser support matrix based on tested engines.

**Done when:** CI exercises the browser runtime in at least one supported
browser, and deployment guidance matches observed behavior.

### 4. Operational limits and diagnostics

**Outcome:** Inputs that are too large, too complex, or inaccessible fail
predictably, and operators can diagnose the failure without exposing secrets.

- Review limits for artifact size, dependency graph depth/count, and network
  loading so hostile or accidental inputs fail with actionable errors.
- Document expected password/key management responsibilities and operational
  failure modes.
- Test read-only artifact directories, missing dependency artifacts, stale
  timestamps, and malformed input in addition to happy-path runs.
- Add performance measurements for representative single- and multi-module
  builds before changing cryptographic or graph-loading defaults.

**Done when:** limits are explicit, failures are tested, and performance
trade-offs are recorded before defaults change.

## Delivery principles

- Keep source/sidecar behavior and SEC2 format changes explicit. Format
  modifications require parser, Node runtime, browser runtime, format docs, and
  compatibility tests to change together.
- Preserve fail-closed behavior: a present but invalid `.sec.bin` must never
  silently fall back to plaintext.
- Keep private signing keys and artifact passwords out of source control,
  published tarballs, browser assets, and logs.
- Add only claims and browser/runtime support that CI or documented manual
  validation can reproduce.
- Treat example credentials, local development keys, and test artifacts as
  disposable.

## Adoption checklist

Before recommending SEC for a production integration, confirm that the team:

1. Understands the [security model](./docs/SECURITY.md) and does not expect a
   sandbox or browser secrecy.
2. Has an independent authentication system and derives runtime identity from
   trusted context.
3. Has a protected Ed25519 signing workflow and a separately distributed
   public key.
4. Has a password storage/delivery and recovery process.
5. Ships the complete artifact dependency graph and preserves relative paths.
6. Can satisfy Node's temporary-file write requirement or the browser's HTTPS,
   Web Crypto, and CSP requirements.
7. Runs the documented checks and has tested rollback and key rotation.

If any item is unresolved, use SEC only for a non-production demonstration
until the relevant trust boundary is addressed.

## How to use this roadmap

The priorities are ordered by risk and adoption value, not by calendar date.
They are proposals and can change as user needs, compatibility data, and
security reviews provide evidence. Each implementation should define its own
scope, migration behavior, tests, and documentation updates before work begins.

For current usage and deployment guidance, see the
[user guide](./docs/USER_GUIDE.md), [API reference](./docs/API.md), and
[troubleshooting guide](./docs/TROUBLESHOOTING.md).

## Non-goals

- Sandboxing arbitrary or untrusted JavaScript.
- Hiding code or secrets from users who receive browser-delivered artifacts.
- Treating usernames or a shared artifact password as user authentication.

These boundaries are part of the product contract, not future features.
