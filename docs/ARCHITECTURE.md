# Architecture

## Execution pipeline

```text
calculator.js             calculator.sec.js
       |                         |
       +-------- Acorn parse ----+
                     |
             analyzeSecFile()
                     |
             validate exports
                     |
      AES-256-GCM encrypt source
                     |
       Ed25519 sign canonical metadata
                     |
              calculator.sec.bin
                     |
         +-----------+-----------+
         |                       |
      Node runtime          Browser runtime
  verify -> decrypt ->       fetch -> verify
  graph -> temporary .mjs    -> decrypt -> Blob
```

## Source and policy

The source is ordinary ESM. The sidecar is a sibling file whose only top-level
statement must be `export default { ... }`. The sidecar is parsed with Acorn and
converted to literal data; it is never imported or evaluated.

The policy contains:

- `version`: must be `"2.0"`
- `name`: non-empty module name
- `resourceVersion`: optional resource label, default `"1.0.0"`
- `users`: a non-empty username-to-permissions map

Permissions should be `"*"` or match a callable operation name exposed by the
source. Named exports and top-level properties of a default-exported object are
recognized. At runtime the facade checks the selected operation name exactly;
use exact operation names rather than relying on a prefix to grant nested
methods.

## Build pipeline

1. `analyzeSecFile()` parses and validates source and policy.
2. `analyzeSecExports()` obtains named exports and default-object properties.
3. `validateSecPolicy()` rejects unknown or empty permissions.
4. `encryptAndSign()` generates a random salt and IV, derives the AES key with
   PBKDF2-SHA-256, and encrypts UTF-8 source with AES-256-GCM.
5. The signed canonical envelope contains format, version, metadata, exports,
   policy, encryption parameters, and ciphertext hash.
6. The `.sec.bin` file is written with a `SEC2` magic, a big-endian header length,
   a JSON header, and ciphertext plus GCM tag.

## Node runtime

The Node entry is `packages/sec-management/index.js`. It:

1. Parses the binary artifact.
2. Verifies the canonical payload hash, ciphertext hash, and Ed25519 signature.
3. Optionally calls `authProvider.authenticate()`.
4. Checks that the user exists and has operation permission.
5. Derives the AES key and decrypts source.
6. Traverses and rewrites the relative ESM import graph.
7. Writes each secured source and facade to mode-`0600` temporary `.mjs` files
   beside its artifact.
8. Imports the graph and invokes the requested export.
9. Removes temporary source/facade files after loading.

The public API returns a Proxy rather than a native ESM namespace. Property access
creates an async callable operation; native `import("file.sec.bin")` is unsupported.
Because temporary modules are created beside artifacts, the Node process needs
write and delete permissions in those directories.

## Browser runtime

The browser entry is `packages/sec-browser/index.js`. It fetches an artifact and:

1. Checks HTTPS, or localhost HTTP for development.
2. Parses and verifies the binary.
3. Checks the username and optional authentication provider.
4. Uses Web Crypto to derive/decrypt the source.
5. Builds an acyclic module graph.
6. Creates Blob URLs for rewritten source and permission facades.
7. Imports the graph through the browser module loader.

Literal dynamic imports are discovered while building the graph. Node dynamic
imports that target SEC artifacts are rejected; use separate `sec.import()` calls.
Browser cycles are rejected with `SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED`.

## Module graph resolution

For a relative `.js` import in a decrypted source module:

1. Rebase the import from the recorded source name beside the artifact.
2. If `<target>.sec.bin` exists, verify/decrypt/link that artifact.
3. Otherwise, if `<target>.js` exists, load it as plain JavaScript.
4. If neither is usable, report `SEC_DEPENDENCY_NOT_FOUND`.
5. Never fall back to plain source when a present `<target>.sec.bin` is invalid.

Each artifact in a graph has its own policy. The graph shares the same username,
password, trusted public key, and optional authentication provider.

`import.meta.url` is rewritten to the logical source file name beside the artifact.
This preserves relative layout after moving the artifact as part of a matching source
layout, but it is not the build machine's absolute path.

## Permission facade

The module facade wraps named exports and callable properties on a
default-exported object. It checks `*` or the exact operation name immediately
before invocation. Module-local helpers are not separate SEC operations unless
they are exported through a facade.
