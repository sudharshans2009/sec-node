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

Use an explicit `sec-node/browser` import in browser code when package resolution
should not depend on bundler conditions.

## Node runtime

```js
import fs from "node:fs";
import sec from "sec-node";

sec.init({
  username: "root",
  password: process.env.SEC_PASSWORD,
  artifacts: {
    calculator: "./source/calculator.sec.bin",
  },
  trustedPublicKeyPem: fs.readFileSync("./keys/sec-public.pem", "utf8"),
});

const api = sec.import("calculator");
const result = await api.add(2, 3);
```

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

`SEC_SIGNING_PUBLIC_KEY` may be a PEM string or a filesystem path.

### `runtime.import(filePath, overrides?)`

Returns an operation Proxy immediately. `filePath` accepts a Node `URL` or path.
Overridden options include `username`, `password`, `trustedPublicKeyPem`, and
`authProvider`.

The Proxy supports:

- `operation(...args)`: load/authorize/invoke an exported function and return a Promise
- `ready()`: prepare the artifact and graph without invoking a function
- property access for unknown operations, which fails with `SEC_OPERATION_NOT_FOUND`

Methods return a Promise even when the source export is synchronous.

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
`authProvider` object is present and must return a truthy result. It is an optional
application authentication hook, not a built-in credential database.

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
- Revokes created Blob URLs on `pagehide`.
- Rewrites literal dynamic import dependencies during graph discovery.

Browser `ready()` loads and verifies the root artifact but decryption is also
performed during loading.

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

### `resolveSigningKeyPaths(config, root?)`

Resolves private/public key paths from environment variables or config:

1. Environment variable named by `config.signing.privateKeyEnv/publicKeyEnv`
2. `config.signing.privateKey/publicKey`
3. `./keys/sec-private.pem` / `./keys/sec-public.pem`

### `parseSecArtifact(bytes)`

Returns a structured SEC2 artifact object without decrypting or executing source.
Throws `INVALID_RESOURCE`, `RESOURCE_TOO_LARGE`, or `TypeError` for malformed input.

### `inspectSecArtifact(artifact)`

Returns a public metadata summary containing format, version, export names,
users, ciphertext size, encryption parameters, and signature metadata.

### `verifySec(bytes, trustedPublicKeyPem)`

Verifies hashes and Ed25519 signature, but does not decrypt source.

### `decryptSec(bytes, options)`

Calls verification and decryption. Returns `{ source, metadata, policy, exports }`.

### `runSecOperation(bytes, options)`

Verifies, optionally authenticates, authorizes, loads the module graph, and calls
one operation.

Required options include `trustedPublicKeyPem`, `password`, `username`/`user`,
and `operation`. `args` must be an array. `artifactPath` or `sourceDirectory`
controls source layout for graph resolution.

## CLI

```text
sec-node init
sec-node check
sec-node build source/file.js
sec-node build --all
sec-node parse file.sec.bin [--password-stdin]
sec-node verify file.sec.bin [public-key.pem]
sec-node exec file.sec.bin --operation name [--args JSON] [--user name]
```

`sec` is an alias for `sec-node`.

All data-producing commands accept `--json` for stable automation output. Successful
JSON responses include `ok: true`; failures include `ok: false` and an `error.message`.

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
present, it decrypts and adds metadata, permissions, and operations to the summary.

### `verify`

Uses an explicit public key argument, `SEC_SIGNING_PUBLIC_KEY`, or configured
public key.

### `exec`

Verifies, decrypts, authorizes, imports, and calls an operation. `--args` accepts
a JSON array or object; object values are converted to an argument array.

### `watch`

```sh
SEC_PASSWORD=... sec-node watch
```

Runs an initial compiler-neutral SEC build, then watches source, sidecars, and
signing PEM files. Rebuilt `.sec.bin` files are ignored. Watch mode exits or
reports an actionable build error instead of falling back to plaintext.

### `doctor`

```sh
sec-node doctor
```

Checks source/sidecar validity, artifact presence and freshness, direct
`.sec.js` policy references, and direct `.sec.bin` references that bypass
`sec.import(...)`.

### Secret input

- `SEC_PASSWORD`: password for build, parse, or exec
- `--password-stdin`: reads stdin once, stripped of trailing CR/LF
- Interactive TTY: hidden password prompt
- `SEC_USERNAME`: exec username
- `SEC_SIGNING_PRIVATE_KEY`: build private key path or PEM
- `SEC_SIGNING_PUBLIC_KEY`: verify/runtime public key path or PEM
