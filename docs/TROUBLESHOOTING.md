---
layout: default
title: Troubleshooting
nav_order: 8
---

# Troubleshooting

Start with the exact error text, run commands from the project root, and use
`sec-node doctor` to check project configuration and artifact freshness. For
automation, `sec-node doctor --json` returns an `ok` flag and an `issues` list.

## Setup and configuration

### `sec.config.mjs or sec.config.js not found`

Run `npx sec-node init` in a directory containing `package.json`, or create a
config file manually. The generated config is ESM and can be named
`sec.config.mjs` even if the application itself remains CommonJS.

### Node version or ESM errors

Use Node.js 20.6 or newer. SEC source files are parsed as ESM; new projects
should set `"type": "module"`. Keep the project mode unchanged if migrating a
CommonJS application is not appropriate; use `.mjs` for SEC config and load
`sec-node` with dynamic `import()`.

### `No source files found` or source directory not found

Check `source.directory` and run from the configured project root. The
compiler's `check` and `build --all` discover top-level `.js` files only.
Nested modules need their own build workflow or must be part of the configured
flat source directory.

## Source and policy

### `Missing SEC sidecar`

Every compiled `name.js` needs a sibling `name.sec.js`. Do not import the
sidecar from application source; it is static build input.

### `SEC sidecar must default-export a static object`

Keep the sidecar to one `export default { ... }` declaration. Remove additional
statements, function calls, computed properties, or other executable
expressions.

### `SEC policy requires ...` or `Unknown SEC export permission`

Use `version: "2.0"`, a non-empty `name`, at least one user, and at least one
non-empty permission per user. Permissions should exactly match callable
exports or be `"*"`. Check spelling and case. The compiler cannot make a
non-callable value into an operation; only invoke exported functions.

### A changed source still runs old code

Rebuild after changing source, sidecar, signing key, or config:

```sh
npm run sec:check
SEC_PASSWORD=... npm run sec:build
```

Run `sec-node doctor` to find missing or stale artifacts. Its freshness check
uses file modification times; if artifacts are copied between systems, rebuild
or verify the copied artifact against the intended source revision.

## Build credentials and signing

### Password prompt fails in CI or a non-interactive shell

Inject `SEC_PASSWORD` from a secret manager. For a single build, pipe a
newline-terminated password into `sec-node build source/name.js
--password-stdin`. `--password-stdin` does not supply the CLI username for
`exec`; provide `SEC_USERNAME` or `--user`.

For `build --all`, set `SEC_PASSWORD`; stdin mode is limited to a single
artifact to avoid reusing one stream as multiple prompts.

### `SEC signing keys not found`

Check that both key files exist and that `sec.config.mjs` paths are relative to
the project root. Generated development keys are under `keys/`; production
builds should set `SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY` to
managed file paths.

### `SEC signing keys must be Ed25519`

The compiler only accepts Ed25519 private and public keys. Convert neither
algorithm nor key type implicitly; generate/provision an Ed25519 pair.

### `SEC signing public and private keys do not match`

The configured public key must be derived from the configured private key.
Restore the matching pair or update both configured paths together.

## Verify, decrypt, and authorize

### `TRUSTED_PUBLIC_KEY_REQUIRED` or `Trusted public key not found`

Provide the publisher public key to the runtime or CLI. For runtime APIs use
`trustedPublicKeyPem`; for CLI verification use the optional key path or
`SEC_SIGNING_PUBLIC_KEY`. Distribute the public key through a channel
independent of the artifact.

### `INVALID_SIGNATURE` or `INTEGRITY_FAILED`

The artifact may have been modified, truncated, signed by another key, or
paired with the wrong trusted public key. Rebuild from trusted source or
restore the correct artifact/key pair. Do not bypass signature verification.

`parse` only inspects structure; it is not a substitute for `verify`.

### `SEC_DECRYPTION_FAILED` or `SEC_PASSWORD_REQUIRED_OR_INVALID`

Confirm that the build and runtime use the same artifact password. A password
mistake and a tampered encrypted payload can both prevent successful
decryption. Do not put passwords in CLI arguments or commit them to source.

### `SEC_USER_NOT_FOUND`, `SEC_AUTHENTICATION_FAILED`, or `SEC_PERMISSION_DENIED`

- Confirm the username exists in each artifact's `users` policy.
- Confirm every artifact in the dependency graph grants that identity as
  needed.
- Check that the requested operation is granted exactly, or use `"*"` only
  when every callable export should be allowed.
- If configured, confirm `authProvider.authenticate()` returns a truthy result.

The username selects a policy entry; it does not authenticate a person.

### `SEC_OPERATION_NOT_FOUND` or export is not callable

Check the operation spelling and source exports. A name may pass static policy
validation but still be non-callable at runtime. Export a function or a
function-valued property on the default-exported object.

## Dependencies and runtime loading

### `SEC_DEPENDENCY_NOT_FOUND`

Keep relative dependencies in the layout expected by the artifact's recorded
source name. For `./math.js`, place `math.sec.bin` beside the artifact to load
the protected dependency, or place `math.js` there for plain-JavaScript
fallback. A present but invalid `.sec.bin` is an error, not a fallback.

### `SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT`

Node does not support a dynamic import that resolves to a SEC artifact. Load
the target with a separate `sec.import()` call. Dynamic imports of plain
JavaScript remain ordinary Node ESM imports.

### `SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED`

The browser runtime currently requires an acyclic SEC dependency graph. Break
the cycle by extracting shared code into a lower-level module or use the Node
runtime where cyclic SEC graphs are supported.

### `SEC_BUNDLE_INVALID`, `SEC_BUNDLE_DEPENDENCY_NOT_FOUND`, or `SEC_BUNDLE_EXTERNAL_SEC_IMPORT_UNSUPPORTED`

- `SEC_BUNDLE_INVALID`: the encrypted `SEC-BUNDLE` payload is malformed, uses
  an invalid relative path, or disagrees with the outer signed entry's exports
  or policy. Rebuild the bundle with `sec-node bundle`.
- `SEC_BUNDLE_DEPENDENCY_NOT_FOUND`: a module inside the bundle imports a
  relative `.js` file that was not included in the configured source directory.
  Include that module and its sidecar, then rebuild.
- `SEC_BUNDLE_EXTERNAL_SEC_IMPORT_UNSUPPORTED`: a module inside the bundle
  imports an external `.sec.bin` artifact. Keep all bundled dependencies as
  configured `.js` sources inside the bundle.

### Node reports `EACCES` or `EROFS` while loading an artifact

The Node runtime writes temporary mode-`0600` ESM files beside artifacts so
Node can load the graph. Grant the process permission to create and remove
files in those directories, or deploy artifacts into a writable runtime
location.

### Browser fetch, Web Crypto, or CSP errors

- Serve artifacts over HTTPS; HTTP is accepted only on loopback for development.
- Confirm the URL is reachable and returns the binary artifact, not an HTML
  fallback page.
- Use a browser with the required Web Crypto and Blob-module support.
- Test the page's CSP for the Blob module loading required by SEC; do not relax
  unrelated script restrictions.
- Remember that browser artifacts, public keys, passwords, and decrypted
  source are visible to the person using the page.

## Package and TypeScript integration

### `ERR_PACKAGE_PATH_NOT_EXPORTED`

Use one of the documented package exports, such as `sec-node`,
`sec-node/browser`, `sec-node/compiler`, `sec-node/parser`, or
`sec-node/runtime`. Do not import package-internal filesystem paths.

### TypeScript cannot resolve declarations

Install the published package or configure the local package dependency, then
use the documented package entry. For `.ts` source protected by SEC, compile it
to ESM `.js` first and keep each `.sec.js` sidecar beside the emitted file.
SEC analyzes emitted JavaScript, not TypeScript syntax.

For unresolved issues, include the Node version, command, redacted config,
sanitized error, and whether the issue reproduces with the smallest example.
Never include private keys, artifact passwords, or production artifacts in a
bug report.
