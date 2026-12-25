---
layout: default
title: User Guide
nav_order: 2
---

# SEC user guide

This guide follows a project from setup through build and runtime use. For
function signatures, see the [API reference](./API.md); for trust assumptions,
read the [security guide](./SECURITY.md) before using SEC with production data.

## What SEC does

SEC compiles ordinary JavaScript ESM source together with a static policy
sidecar into an encrypted, signed `.sec.bin` artifact. A runtime verifies the
publisher signature, checks the selected policy identity and operation,
decrypts the source, and loads it as a module.

| Term              | Meaning                                                                            |
| ----------------- | ---------------------------------------------------------------------------------- |
| Source            | Ordinary `.js` ESM code, such as `calculator.js`.                                  |
| Sidecar           | A sibling `.sec.js` file declaring users and operation grants.                     |
| Artifact          | The compiled `.sec.bin` file distributed to a runtime.                             |
| Signing key       | An Ed25519 private/public key pair identifying the publisher.                      |
| Artifact password | A shared secret used to derive the encryption key. It is not a user password.      |
| SEC username      | A name selecting a grant list in the artifact policy. It is not proof of identity. |
| Operation         | A callable source export exposed through the SEC runtime facade.                   |

SEC protects artifacts in storage and distribution. It does not sandbox
JavaScript, authenticate users by itself, or hide browser-delivered source from
the person receiving it.

## Requirements and project mode

- Node.js 20.6 or newer for the compiler, CLI, and Node runtime.
- An ESM source module. New projects should use `"type": "module"` in
  `package.json`.
- A matching Ed25519 signing key pair for builds.
- A non-empty artifact password for encryption and runtime decryption.

For existing CommonJS applications, `sec-node init` does not change
`package.json` or convert the application. The SEC source and config remain ESM;
use a `.mjs` config and load the package with `await import("sec-node")` where
needed.

## Create a project

For a new project:

```sh
npm init -y
npm pkg set type=module
npm install sec-node
npx sec-node init
```

For an existing project, install the package and initialize it:

```sh
npm install sec-node
npx sec-node init
```

Initialization adds missing SEC npm scripts, a config, a starter source and
sidecar, and local development signing keys under `keys/`. It adds `/keys/` to
`.gitignore`; the private key is written with user-only permissions. It does
not replace existing source, sidecars, config, keys, or scripts, and it is safe
to run again. Review its output and `git diff` before building.

The generated project is similar to:

```text
package.json
sec.config.mjs
keys/
  sec-private.pem       # local development only; never commit
  sec-public.pem
source/
  calculator.js
  calculator.sec.js
```

## Author source and policy

Keep executable code in a normal ESM module:

```js
export async function add(left, right) {
  return Number(left) + Number(right);
}

export default { add };
```

Declare permissions in the sibling `calculator.sec.js`:

```js
export default {
  version: "2.0",
  name: "calculator",
  resourceVersion: "1.0.0",
  users: {
    viewer: { permissions: ["add"] },
    administrator: { permissions: ["*"] },
  },
};
```

The sidecar must contain exactly one top-level `export default` of a static
object. Its values may be literal values, arrays, and objects. Function calls,
identifiers used as computed values, computed keys, methods, and other
executable expressions are rejected; the sidecar is parsed and never evaluated.

Required policy fields:

- `version`: exactly `"2.0"`.
- `name`: a non-empty module name.
- `users`: a non-empty object mapping usernames to grant objects.
- Each grant object must have a non-empty `permissions` array of non-empty
  strings.
- `resourceVersion` is optional; when absent or empty it defaults to `"1.0.0"`.
  The value is recorded as artifact metadata.

Use exact operation names in permission lists, or `"*"` to grant every
callable operation exported by that artifact. Each artifact in a dependency
graph has its own policy. The same runtime username and artifact password are
used across the graph. A grant controls calls through the SEC facade; it does
not restrict other JavaScript capabilities.

Export names are checked at compile time, but a matching name is not proof that
the value is callable. If an export is not a function, invoking it fails at
runtime. Prefer explicitly named functions or function properties on a
default-exported object for SEC operations.

## Configure source discovery and builds

The generated `sec.config.mjs` defines the source/output directories and key
paths:

```js
export default {
  source: { directory: "./source" },
  output: { directory: "./source" },
  signing: {
    privateKey: "./keys/sec-private.pem",
    publicKey: "./keys/sec-public.pem",
    privateKeyEnv: "SEC_SIGNING_PRIVATE_KEY",
    publicKeyEnv: "SEC_SIGNING_PUBLIC_KEY",
  },
};
```

Config paths are resolved from the project working directory. Run CLI commands
from the project root. The CLI loads `sec.config.mjs` first and supports
`sec.config.js` for existing projects.

The configured source directory is scanned **one level deep** for `.js` files;
`.sec.js` files are sidecars, not independent sources. Each source must have a
same-directory sidecar. `build --all` writes `<basename>.sec.bin` files to the
configured output directory. Keep each artifact beside its source/dependencies,
or copy the corresponding dependency layout alongside the artifact.

TypeScript must be transpiled to ordinary JavaScript before SEC compilation:

```sh
npx tsc
npx sec-node check
npx sec-node build --all
```

See the [TypeScript integration example](https://github.com/sudharshans2009/sec-node/blob/main/examples/typescript-demo/README.md)
for sidecar copying and a complete build pipeline.

## Build, verify, and inspect

Typical commands:

```sh
npm run sec:check
SEC_PASSWORD='load-from-your-secret-manager' npm run sec:build
npx sec-node parse source/calculator.sec.bin
npx sec-node verify source/calculator.sec.bin keys/sec-public.pem
```

`check` parses source and policy and validates permission/export names without
creating artifacts. `build` encrypts and signs the selected sources. CLI builds
prompt for the artifact password without echoing it; `SEC_PASSWORD` is
convenient for CI when injected by a secret manager. For one artifact, use
`--password-stdin` to read a newline-terminated password without echoing it.
Avoid passwords in command-line arguments, which may be visible to other
processes or logs.

The CLI requires a matching Ed25519 private/public key pair. Environment
variables named by `signing.privateKeyEnv` and `signing.publicKeyEnv` override
the config paths. For the generated config these are
`SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY`; the build variables
refer to key **file paths**. The public key may also be supplied as PEM text to
runtime APIs and the CLI verification command.

### Environment variables

| Variable                  | Used by                                                  | Meaning                                                                                                   |
| ------------------------- | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `SEC_PASSWORD`            | CLI build/bundle/watch/parse/exec; Node runtime defaults | Shared artifact password. Inject it at runtime; do not store it in project config.                        |
| `SEC_USERNAME`            | CLI exec; Node runtime defaults                          | Policy username; not proof of identity.                                                                   |
| `SEC_SIGNING_PRIVATE_KEY` | CLI build/bundle/watch by default                        | Path to the private Ed25519 key file. Keep the key out of source control and runtime hosts when possible. |
| `SEC_SIGNING_PUBLIC_KEY`  | CLI verify/exec; Node runtime default                    | Public-key path or PEM text for verification.                                                             |

The CLI can use different environment variable names through
`signing.privateKeyEnv` and `signing.publicKeyEnv`. Runtime APIs receive the
public key as `trustedPublicKeyPem`; browser code must be configured directly
and must not receive a private key.

`parse` is a structural inspection command, not a trust decision. It displays
public metadata without validating the publisher signature. Supplying a
password lets it decrypt for a more detailed summary, but use `verify` to
authenticate the artifact with a trusted public key. `exec` performs
verification, optional authentication, decryption, authorization, graph
loading, and invocation.

The `--json` option is supported by `check`, `build`, `bundle`, `parse`
(`inspect`), `verify`, `exec` (`run`), and `doctor`. Successful commands return
`ok: true`; failures include `ok: false` and an error message. `init` and
`watch` are interactive/streaming commands and do not provide the same JSON
response contract.

For a single portable artifact containing every configured source/sidecar pair,
use `sec-node bundle source/entry.js --out secure/package.sec`. See
[Portable single-file bundles](./COMPILER.md#portable-single-file-bundles).

For the full command syntax and options, see the [CLI reference](./API.md#cli).

## Use the Node runtime

The default Node export is a process-configured runtime:

```js
import fs from "node:fs";
import sec from "sec-node";

sec.init({
  username: process.env.SEC_USERNAME,
  password: process.env.SEC_PASSWORD,
  trustedPublicKeyPem: fs.readFileSync(
    new URL("./keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
  artifacts: {
    calculator: new URL("./source/calculator.sec.bin", import.meta.url),
  },
});

const calculator = sec.import("calculator");
await calculator.ready();
console.log(await calculator.add(2, 3));
```

`sec.import(nameOrPath, overrides?)` returns a callable facade immediately.
Names are resolved through `options.artifacts`; otherwise the argument is a
filesystem path or `file:` URL. `ready()` verifies, decrypts, and loads the
module graph without calling an operation. After `ready()` resolves, calling a
synchronous export returns its value directly, while an asynchronous export
returns its promise. Without a prior `ready()`, the first operation call returns
a promise while the runtime loads the graph.

Use `createSecRuntime()` when application code needs isolated runtime defaults,
for example when independent server contexts must not share configuration.
The default `sec` object is a shared singleton; call `init()` once during
application setup and use per-import overrides for request-specific values.

Node writes temporary mode-`0600` ESM source/facade files beside artifacts so
Node's module loader can import them, then removes them after loading. The
runtime process therefore needs permission to create and remove files in each
artifact directory. Do not mount those directories read-only unless the runtime
is changed to use another supported loading mechanism.

## Authentication and identity

An artifact password decrypts source; it does not authenticate a person. A
username chooses an entry in the signed policy; it does not prove that the
caller is that user.

For a server, authenticate the request first using the application's identity
provider. Derive `username` from that trusted server-side identity, then pass
the identity to SEC. An optional `authProvider.authenticate({ username,
password, artifact })` hook can reject access before decryption; it must return
a truthy value. The `password` in this hook is the SEC artifact password, not
an independent user password. The hook does not replace server authentication
or the artifact's policy check. For `.sec.bin` graphs, the hook is called for
the root and each verified SEC dependency, with that artifact in the context.
For a single-file `.sec` bundle, the hook is called once for the signed root
bundle artifact; every embedded module's policy is still checked for the active
username.

Never let an untrusted browser/client choose a privileged SEC username. Do not
use SEC's in-process checks as a replacement for API authorization or OS
isolation.

## Use the browser runtime

Import the explicit browser entry and serve artifacts over HTTPS:

```js
import sec from "sec-node/browser";

const calculator = sec.import("/sec/calculator.sec.bin", {
  username: "viewer",
  password: userEnteredPassword,
  trustedPublicKeyPem,
});

await calculator.ready();
console.log(await calculator.add(2, 3));
```

Relative artifact URLs resolve against the document base URL. The browser
runtime requires Web Crypto, `fetch`, Blob modules, a trusted public key, and an
artifact password. It fetches artifacts with same-origin credentials, supports
HTTPS and loopback HTTP for local development, and revokes generated Blob URLs
on `pagehide`.

Browser `ready()` resolves to a record containing the parsed artifact, its URL,
and decrypted source. The source is plaintext; do not log it or return it to an
untrusted caller. The browser declaration exposes this shape as
`BrowserReadyResult`.

Browser users can inspect the delivered password and decrypted source and can
bypass client-side permission checks. Use this runtime only for code and data
appropriate to the page's user. The
[Vite example](https://github.com/sudharshans2009/sec-node/blob/main/examples/vite-demo/README.md) demonstrates static artifact
serving and production build integration; test the deployment's CSP with Blob
modules enabled only as narrowly as needed.

Browser runtime instances currently share module-level defaults. Initialize
defaults once and prefer per-import options when concurrent pages/components
need different identities or credentials.

## Multi-module behavior

Write normal relative imports in source:

```js
import { multiply } from "./math.js";
```

For a relative `.js` dependency, the runtime prefers a sibling
`math.sec.bin` if it exists. If it does not exist, the runtime loads `math.js`
as ordinary JavaScript. A present but invalid, undecryptable, unauthorized, or
untrusted `.sec.bin` is a hard error; the runtime never falls back to plaintext
in that case.

Each secure dependency is independently verified and authorizes operations
using its own policy. The graph shares the same artifact password, trusted
publisher public key, username, and optional authentication provider. Plain
JavaScript dependencies do not receive SEC permission checks.

Node supports static relative imports, named re-exports, and cyclic SEC graphs.
Node dynamic imports that resolve to a secure artifact are rejected with
`SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT`; use separate `sec.import()`
calls for programmatic composition. The browser discovers literal dynamic
imports during graph construction and supports acyclic graphs only. Browser
cycles fail with `SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED`. Non-literal dynamic
imports cannot be discovered as secure dependencies.

Browser modules cannot import Node built-ins such as `node:fs`. Bare package
specifiers in browser source are left for the browser's normal module resolver;
provide an import map or a resolvable URL and test it in the deployed page.
SEC does not bundle package dependencies from encrypted source.

`import.meta.url` is rebased to the logical source filename beside the artifact.
Preserve the relative layout of artifacts and their dependencies when moving a
build between directories or machines. `.sec.bin` is not a native ESM module;
load it with the SEC runtime, not `import` or a bundler's JavaScript loader.

## Common questions

### Does SEC hide code in a browser?

No. The browser receives the artifact, public key, and password, and decrypts
the source locally. Use the browser runtime only for code and data appropriate
for the page's user.

### Can SEC authenticate a username?

No. The username only selects a grant list. Authenticate with the application's
identity provider and derive the SEC username from trusted server-side context.

### Can I import `.sec.bin` with native ESM?

No. `.sec.bin` is a binary artifact. Use `sec.import()` or the browser runtime;
use `sec-node parse` only for structural inspection.

### What happens when a secure dependency artifact is missing?

For an import written as `./dependency.js`, the runtime uses
`dependency.sec.bin` when present, otherwise it uses `dependency.js`. A present
but invalid secure artifact is a hard error. Do not rely on plaintext fallback
for sensitive code.

### Can I pass TypeScript directly to the SEC compiler?

No. Transpile TypeScript to ESM JavaScript first, then copy the corresponding
static sidecar beside each emitted `.js` file and run SEC check/build.

### Can I use SEC to safely run third-party plugins?

No. SEC does not isolate code. Use OS/process/container isolation and a
least-privilege design when executing code that is not fully trusted.

## Compiler integrations and examples

- [Calculator demo](https://github.com/sudharshans2009/sec-node/blob/main/examples/calculator-demo/README.md): standalone Node
  operation and browser UI.
- [Multi-file calculator](https://github.com/sudharshans2009/sec-node/blob/main/examples/multi-sec-demo/README.md): three-artifact
  dependency chain and missing-artifact plaintext fallback.
- [Multiuser example](https://github.com/sudharshans2009/sec-node/blob/main/examples/multiuser-demo/README.md): separate operation
  grants for viewer, editor, and administrator.
- [TypeScript example](https://github.com/sudharshans2009/sec-node/blob/main/examples/typescript-demo/README.md): TypeScript
  transpilation followed by sidecar placement and SEC compilation.
- [Vite example](https://github.com/sudharshans2009/sec-node/blob/main/examples/vite-demo/README.md): browser artifacts served as
  opaque static files.

External compilers should run SEC validation/build after source transpilation
and copy `.sec.bin` files unchanged to runtime output. Do not feed `.sec.bin` to
a JavaScript bundler as source. See
[compiler integration guidance](./COMPILER.md#arbitrary-compiler-integration).

## Where to go next

- [API reference](./API.md) — exports, options, and CLI commands.
- [Compiler workflow](./COMPILER.md) — config, builds, watch mode, and toolchains.
- [Security model](./SECURITY.md) — threat boundaries and production architecture.
- [Artifact format](./FILE_FORMAT.md) — binary layout and signed fields.
- [Troubleshooting](./TROUBLESHOOTING.md) — common errors and recovery steps.
