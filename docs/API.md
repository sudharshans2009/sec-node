---
layout: default
title: API & CLI Reference
nav_order: 4
---

# API and CLI reference

## Package exports

| Import                | Entry point                         | Environment                                       |
| --------------------- | ----------------------------------- | ------------------------------------------------- |
| `sec-node`            | `packages/sec-management/index.js`  | Node; package resolution may select browser entry |
| `sec-node/browser`    | `packages/sec-browser/index.js`     | Browser                                           |
| `sec-node/compiler`   | `packages/sec-compiler/compiler.js` | Build/programmatic analysis                       |
| `sec-node/parser`     | `packages/sec-compiler/parser.js`   | Parse and inspect binary data                     |
| `sec-node/management` | `packages/sec-management/index.js`  | Explicit Node entry                               |
| `sec-node/runtime`    | `packages/sec-management/index.js`  | Explicit Node entry                               |
| `sec-node/cli`        | `packages/sec-compiler/cli.js`      | CLI implementation; use the executable            |

Use an explicit `sec-node/browser` import in browser code when package resolution
should not depend on bundler conditions.

The package root has a conditional browser entry, but explicitly importing
`sec-node/browser` makes the intended environment clear. Importing
`sec-node/cli` executes the CLI dispatcher; use `sec-node`, `sec`, or
`npx sec-node` from a shell instead.

### TypeScript declarations

The root entry is typed by `types/index.d.ts`; the browser entry has
`types/browser.d.ts`; and compiler/parser subpaths have `types/compiler.d.ts`
and `types/parser.d.ts`. The Node `ready()` method resolves to `void`.
Browser `ready()` resolves to a `BrowserReadyResult` containing the parsed
artifact, artifact URL, and decrypted source. Treat that source as plaintext.

## Node runtime

```js
import fs from "node:fs";
import sec from "sec-node";

sec.init({
  username: "root",
  password: process.env.SEC_PASSWORD,
  artifacts: {
    calculator: new URL("./source/calculator.sec.bin", import.meta.url),
  },
  trustedPublicKeyPem: fs.readFileSync(
    new URL("./keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
});

const api = sec.import("calculator");
await api.ready();
const result = await api.add(2, 3);
```

To distribute a project's configured modules as one portable SEC artifact,
run `sec-node bundle source/entry.js --out secure/package.sec`. Copy the
resulting `.sec` file to the consuming project's `secure/` directory and pass
its path to `sec.import()` in Node, or map its served URL through
`sec-node/browser` in a browser app. Its internal static relative imports and
module policies are included in the bundle.

### `createSecRuntime(initialOptions?)`

Creates an isolated Node runtime. Useful in tests or applications that load modules
under multiple identities.

```js
import { createSecRuntime } from "sec-node/runtime";

const alice = createSecRuntime({
  username: "alice",
  password: process.env.SEC_PASSWORD,
  trustedPublicKeyPem,
}).import("./module.sec.bin");
```

### `runtime.init(options)`

Updates runtime defaults. It merges the supplied values with environment defaults
and previous configuration.

Environment defaults read:

- `SEC_USERNAME`
- `SEC_PASSWORD`
- `SEC_SIGNING_PUBLIC_KEY`

`SEC_SIGNING_PUBLIC_KEY` may be PEM text or a filesystem path. Runtime
`SEC_USERNAME` and `SEC_PASSWORD` values are defaults, not authentication.
Values passed to `init()` override environment defaults.

### `runtime.import(filePath, overrides?)`

Returns an operation Proxy immediately. `filePath` accepts a Node `URL` or
path. A string matching a key in `options.artifacts` resolves through that map.
Overrides can include `username`, `password`, `trustedPublicKeyPem`,
`authProvider`, and `artifacts`.

Node reads the root artifact bytes when `import()` is called. Signature
verification, authentication, decryption, and ESM graph loading are deferred
until `ready()` or an operation call. A facade keeps the loaded artifact/module
namespace; create a new facade to load a newly written artifact.

The Proxy supports:

- `operation(...args)`: authorize and invoke an exported function. Before the
  graph is loaded, this returns a Promise; after `ready()`, its return value
  matches the export (a direct value for a synchronous export or a Promise for
  an asynchronous one).
- `ready()`: verify, decrypt, and load the module graph without invoking an
  operation
- invoking an unknown operation rejects with `SEC_OPERATION_NOT_FOUND`

Calling `ready()` once during application setup lets later operation calls
behave like ordinary calls to the ESM exports. It does not check a particular
operation's permission; permission checks still happen on each call.

### Authentication provider

```js
sec.init({
  username,
  password,
  trustedPublicKeyPem,
  authProvider: {
    async authenticate({ username, password, artifact }) {
      return await realAuthenticationProvider.verify({ username, password });
    },
  },
});
```

The provider receives the parsed artifact. `authenticate()` must exist if an
`authProvider` object is present and must return a truthy result. It is an
optional application hook, not a built-in credential database. Its `password`
argument is the shared SEC artifact password. Authenticate users independently
and derive `username` from trusted server-side identity.

## Browser runtime

```js
import sec from "sec-node/browser";

const api = sec.import("calculator", {
  username: "root",
  password: userSuppliedPassword,
  trustedPublicKeyPem,
  artifacts: {
    calculator: "/secure/calculator.sec.bin",
  },
});

await api.ready();
const result = await api.add(2, 3);
```

The browser runtime:

- Requires Web Crypto and Blob module support.
- Fetches with `credentials: "same-origin"`.
- Allows `https:` and loopback `http:` for development.
- Loads `.sec.bin` modules and self-contained `.sec` bundles as opaque assets.
- Revokes created Blob URLs on `pagehide`.
- Rewrites literal dynamic import dependencies during graph discovery.

Browser `ready()` loads and verifies the root artifact but decryption is also
performed during loading. It resolves to `{ artifact, artifactUrl, source }`;
`source` is decrypted plaintext and should not be logged or returned to
untrusted callers. The browser TypeScript entry exposes this result as
`BrowserReadyResult`. Fetch and verification are deferred until `ready()` or an
operation call and are cached by that resource facade.

Browser runtime instances currently share module-level defaults. Initialize
those defaults once and use per-import options when resources need different
credentials or identities.

## Compiler and parser functions

### `analyzeSecFile(source, sidecarSource, sourcePath?)`

Parses and validates static policy/source. Returns `{ format, version, metadata,
exports, policy, source }`.

### `compileSecFile(source, sidecarSource, sourcePath, options)`

Analyzes and encrypts one source file.

Options:

- `password`
- `privateKeyPem`
- `publicKeyPem`
- `publisher`

### `compileSecCode(source, sidecarSource, options)`

Programmatic Node API equivalent of `compileSecFile()`. Options include
`sourcePath`, `password`, `privateKeyPem`, `publicKeyPem`, and `publisher`.

### `encryptAndSign(compiled, options)`

Encrypts an analyzed source and signs it as a SEC2 artifact. The signing keys
must be a matching Ed25519 pair. This lower-level function is useful when
source analysis and artifact creation are separate build stages.

### `resolveSigningKeyPaths(config, root?)`

Resolves private/public key paths from environment variables or config:

1. Environment variable named by `config.signing.privateKeyEnv/publicKeyEnv`
2. `config.signing.privateKey/publicKey`
3. `./keys/sec-private.pem` / `./keys/sec-public.pem`

The CLI reads the resolved files. Programmatic compilation functions accept
PEM contents directly.

### Project helpers

- `getSecSourceFiles(config, root?)` returns top-level `.js` source files from
  the configured source directory, excluding `.sec.js`.
- `compileSecSource` is an alias for `analyzeSecFile`.
- `checkSecProject(config, root?)` validates every discovered source/sidecar
  pair and returns analyzed representations.
- `buildSecProject(config, options?)` validates and builds all configured
  artifacts. Options include `root`, `password`, `publisher`,
  `privateKeyPem`, and `publicKeyPem`.
- `buildSecBundle(config, entryFile, options?)` builds every configured module
  into one portable signed `.sec` bundle. Options include `root`, `output`,
  `password`, `publisher`, `privateKeyPem`, and `publicKeyPem`.
- `signAndEmit(compiled, privatePath, publicPath, password)` reads key files
  and signs analyzed source for development builds.
- `parseSecPolicy(source)` parses and validates static sidecar data without
  evaluating it.
- `canonicalSecJson(value)` serializes JSON-compatible values with recursively
  sorted object keys for signing.

### `parseSecArtifact(bytes)`

Returns a structured SEC2 artifact object without decrypting or executing source.
Throws `INVALID_RESOURCE`, `RESOURCE_TOO_LARGE`, or `TypeError` for malformed input.
This is structural validation only; use `verifySec()` before trusting publisher
metadata or policy.

### `inspectSecArtifact(artifact)`

Returns a public metadata summary containing format, version, export names,
users, ciphertext size, encryption parameters, and signature metadata.

### `verifySec(bytes, trustedPublicKeyPem)`

Verifies hashes and Ed25519 signature, but does not decrypt source.
The public key must come from a trusted distribution channel independent of the
artifact.

### `decryptSec(bytes, options)`

Calls verification and decryption. Returns `{ source, metadata, policy, exports }`.
Treat the returned source as sensitive plaintext; do not log or expose it to
untrusted callers.

### `runSecOperation(bytes, options)`

Verifies, optionally authenticates, authorizes, loads the module graph, and calls
one operation.

Required options include `trustedPublicKeyPem`, `password`, `username`/`user`,
and `operation`. `args` must be an array. `artifactPath` or `sourceDirectory`
controls source layout for graph resolution.

### `readSecFile(filePath)`

Reads a filesystem path or `file:` URL and returns artifact bytes as a
`Buffer`/`Uint8Array`.

## CLI

The executable is available as both `sec-node` and `sec`. From a project with
`sec.config.mjs` or `sec.config.js`, run:

```text
sec-node init
sec-node check
sec-node build source/file.js
sec-node build --all
sec-node bundle source/entry.js [--out secure/package.sec]
sec-node parse file.sec[.bin]
sec-node verify file.sec[.bin] [public-key.pem]
sec-node exec file.sec[.bin] --operation name [--args JSON] [--user name]
sec-node watch
sec-node doctor
```

`sec` is an alias for `sec-node`, `inspect` is an alias for `parse`, and `run`
is an alias for `exec`.

| Command                                  | Purpose                                                                                |
| ---------------------------------------- | -------------------------------------------------------------------------------------- |
| `init`                                   | Add missing project config, starter source/sidecar, development keys, and npm scripts. |
| `check`                                  | Validate configured source/sidecar pairs without building artifacts.                   |
| `build file.js`                          | Build one source file.                                                                 |
| `build --all`                            | Build top-level sources in `source.directory`.                                         |
| `bundle entry.js [--out file.sec]`       | Bundle all configured sources and policies into one portable `.sec` artifact.          |
| `parse file.sec[.bin]` (`inspect`)       | Inspect structure/public metadata; does not verify the signature.                      |
| `verify file.sec[.bin] [public-key.pem]` | Verify integrity and signature without decrypting.                                     |
| `exec file.sec[.bin] ...` (`run`)        | Verify, optionally authenticate, authorize, load, and invoke an operation.             |
| `watch`                                  | Build once and rebuild when sources, sidecars, or signing PEM files change.            |
| `doctor`                                 | Check project config, keys, source/policy validity, and artifact freshness.            |

The CLI resolves config and relative key paths from the current working
directory; run it from the project root.

### `init`

Requires `package.json`. It:

- creates `sec.config.mjs` unless a config already exists
- creates a starter `source/calculator.js` and sidecar
- creates Ed25519 keys in `keys/`
- adds `/keys/` to `.gitignore`
- adds missing standard npm scripts
- preserves existing source, sidecars, config, keys, scripts, and package mode

### `check`

Discovers every `<name>.js` in the configured source directory except `*.sec.js`,
requires a sibling sidecar, and validates policy/export consistency.

### `build`

Requires signing private/public key pair. With `--all`, builds every source file
discovered in the source directory. Otherwise pass one source path. Output uses
`<basename>.sec.bin` in the configured output directory.

### `parse`

Displays public artifact metadata. If `SEC_PASSWORD` or `--password-stdin` is
present, it decrypts and adds metadata, permissions, and operations to the
summary. It does not verify the signature, even when decrypting.

### `verify`

Uses an explicit public key argument, `SEC_SIGNING_PUBLIC_KEY`, or configured
public key.

### `exec`

Verifies, decrypts, authorizes, imports, and calls an operation. `--args` accepts
a JSON array or object; object values are converted to an argument array.
`--query` is an alias for `--args`; `--public-key` overrides the configured key
for that invocation.

### `watch`

```sh
SEC_PASSWORD=... sec-node watch
```

Runs an initial compiler-neutral SEC build, then watches source, sidecars, and
signing PEM files. Rebuilt `.sec.bin` files are ignored. Missing startup
configuration (`SEC_PASSWORD` or signing keys) exits with an error; rebuild
failures are logged to stderr while watch mode continues running rather than
falling back to plaintext.

### `doctor`

```sh
sec-node doctor
```

Checks source/sidecar validity, artifact presence and freshness, and scans
`source.directory` for direct `.sec.js` policy references and direct `.sec.bin`
references that bypass `sec.import(...)`.

It also checks the Node.js minimum, project ESM/config setup, and signing-key
pair consistency. Its source scan is heuristic, not a complete static analyzer.

### JSON output

`check`, `build`, `bundle`, `parse` (`inspect`), `verify`, `exec` (`run`), and
`doctor` accept `--json`. Successful commands return `ok: true`; failures return
`ok: false` and an error message. Success fields vary by command (`checked`,
`created`, `entry`/`output`/`modules`, `artifact`, `verified`, `result`, or
doctor details). `init` and `watch` do not use the same JSON response contract.

For example:

```sh
npx sec-node check --json
npx sec-node doctor --json
```

Successful JSON is written to stdout; command failures are written to stderr.
Treat the response fields as command-specific and check `ok` before using them.

### Secret input

- `SEC_PASSWORD`: artifact password for build, bundle, watch, parse, or exec;
  also the default for Node runtime instances.
- `--password-stdin`: reads stdin once, stripped of trailing CR/LF; supports
  one artifact when building.
- Interactive TTY: hidden password prompt
- `SEC_USERNAME`: exec username and Node runtime default identity
- `SEC_SIGNING_PRIVATE_KEY`: build/bundle/watch private key file path
- `SEC_SIGNING_PUBLIC_KEY`: verify/exec/runtime public key path or PEM

For `exec`, `--password-stdin` supplies the artifact password only; provide the
policy identity with `--user` or `SEC_USERNAME`.

For the CLI, `SEC_SIGNING_PRIVATE_KEY` is a key **file path**; programmatic
compiler functions accept PEM strings. `SEC_SIGNING_PUBLIC_KEY` accepts a path
or PEM text in CLI verification and Node runtime defaults.

The CLI reads custom environment variable names from
`signing.privateKeyEnv` and `signing.publicKeyEnv` in the project config. The
default generated config uses the names above.

For detailed error explanations and recovery steps, see
[Troubleshooting](./TROUBLESHOOTING.md).
