# Compiler workflow

## Authoring inputs

For each module, keep executable code as ordinary ESM and put authorization policy in a sibling sidecar:

- `calc.js`: normal JavaScript exports
- `calc.sec.js`: a default-exported static object containing `version`, `name`, optional `resourceVersion`, and `users`

For example:

```js
export default {
  version: "2.0",
  name: "calculator",
  users: {
    root: { permissions: ["add", "subtract"] },
  },
};
```

The compiler parses both files with Acorn, discovers named/default-object exports, and rejects permissions that do not match an export. The sidecar only accepts literal values, arrays, and objects; the compiler never executes it.

The generated configuration uses `./source` for inputs and outputs. The CLI
scans that directory one level deep for `.js` sources, excludes `.sec.js`
sidecars, and requires a sibling sidecar for every source it compiles. Keep
source/dependency relationships in the same relative layout as the emitted
artifacts. A `build path/to/file.js` command can select one file; `build --all`
uses the configured source directory.

## Build and inspect

```sh
# New project only
npm init -y
npm pkg set type=module

npm install sec-node
npx sec-node init
npm run sec:check
npm run sec:build
npx sec-node parse examples/calculator-demo/src/calculator.sec.bin
npx sec-node verify examples/calculator-demo/src/calculator.sec.bin /path/to/sec-public.pem
npx sec-node exec examples/calculator-demo/src/calculator.sec.bin \
  --operation add --user root --args '[12,3]'
```

For a new project, initialize npm and set ESM mode before installing `sec-node`; existing projects can install it directly. `sec-node init` creates missing source/sidecar files, a `sec.config.mjs`, missing npm scripts, and a local Ed25519 key pair in the ignored `keys/` directory. It does not overwrite existing project files or store the artifact password. Re-running initialization is safe. Existing `sec.config.js` files remain supported.

The generated key pair is intended only for development. In production, set `SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY` to externally managed key file paths; these variables override the local config paths. `sec-node build` reads `file.js` and `file.sec.js`, then writes `file.sec.bin` to the configured output directory. Keeping the artifact beside its source preserves relative ESM import resolution. The CLI asks for the shared artifact password once per artifact; for unattended builds use `SEC_PASSWORD` from a secret manager or `--password-stdin`.

Config and key paths are resolved from the CLI's current working directory, so
run these commands from the project root. The CLI prefers `sec.config.mjs` and
supports `sec.config.js` for existing projects. `SEC_SIGNING_PRIVATE_KEY` and
`SEC_SIGNING_PUBLIC_KEY` override the configured build key paths. The private
and public keys must be a matching Ed25519 pair. Do not commit the private key
or pass it through command-line arguments.

When `--password-stdin` is used, stdin is read once and trailing line endings
are removed. This supports a single artifact per command. For `build --all`,
set `SEC_PASSWORD` so the same build secret can be supplied for each artifact.

## Multiple SEC modules

Keep related source files and artifacts in the same relative layout. A normal relative import such as `import { multiply } from "./calc-util.js"` resolves from the logical source file beside its artifact. If `calc-util.sec.bin` exists, SEC verifies and decrypts it using the graph's shared password and trusted signing key; if it is absent, SEC loads `calc-util.js` as ordinary JavaScript. An existing SEC artifact that fails verification, authorization, or decryption is an error and never falls back to plaintext.

Each SEC dependency has its own user list and operation permissions. Its exported callable operations are checked when invoked. Node supports static SEC imports, re-exports, and cyclic graphs. The browser runtime supports static and literal dynamic imports for acyclic graphs; it rejects a detected cycle with `SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED`. Node literal dynamic imports of SEC artifacts are rejected with `SEC_DYNAMIC_IMPORT_UNSUPPORTED_USE_SEC_IMPORT`; use separate `sec.import()` calls for dynamic/programmatic composition. Browser literal dynamic dependencies are discovered and fetched when the root graph is loaded, though their module evaluation remains dynamic.

`import.meta.url` is the recorded source filename rebased beside the current artifact, not the original build-machine path or Node's temporary module path. Moving artifacts together with their dependency layout therefore preserves relative URL semantics. The explicit `sec.import()` API remains an asynchronous callable-method facade rather than a native ESM namespace, and native `import` cannot load `.sec.bin` directly.

Build signing requires a matching Ed25519 private/public key pair; the compiler
rejects other key algorithms before encrypting the source. Verification and
runtime use require a trusted public key. The CLI accepts a public-key path or
PEM text; Node can read a path or PEM text, while the browser runtime receives
PEM text through `trustedPublicKeyPem`. Do not distribute the signing private
key. The compiled artifact contains a signed header with public metadata and
encrypted source bytes.

## API

Use the Node API from `sec-node`:

```js
import fs from "node:fs";
import sec from "sec-node";

sec.init({
  username: process.env.SEC_USERNAME,
  password: process.env.SEC_PASSWORD,
  artifacts: {
    calc: "./artifacts/calc.sec.bin",
  },
  trustedPublicKeyPem: fs.readFileSync(
    new URL("./keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
});
const api = sec.import("calc");
const sum = await api.add(2, 3);
```

`sec.init()` sets defaults; `sec.import(file, overrides)` returns a method facade immediately, and methods return promises. The browser entry is `sec-node/browser`; it fetches `.sec.bin` over HTTPS and requires Web Crypto and a trusted public PEM key.

For build integrations, import `compileSecFile`, `analyzeSecFile`, and `resolveSigningKeyPaths` from `sec-node/compiler`. `compileSecCode(source, sidecar, options)` is available through the management entry for programmatic compilation.

## Arbitrary compiler integration

SEC is compiler-neutral. The external compiler should process application source
normally and treat `.sec.bin` as an opaque binary asset. It should not parse
`.sec.js` or import `.sec.bin` as JavaScript.

Use this sequence in every build:

```sh
sec-node check
sec-node build --all
<your existing compiler command>
```

For npm-based projects:

```json
{
  "scripts": {
    "build:sec": "sec-node check && sec-node build --all",
    "build": "npm run build:sec && your-compiler build",
    "dev:sec": "sec-node watch"
  }
}
```

Set `SEC_PASSWORD` from a secret manager before building or watching. Set
`SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY` for production keys.

### Compiler rules

- Exclude `*.sec.js` from JavaScript/TypeScript entry discovery.
- Copy `*.sec.bin` unchanged to its public/output directory.
- Do not transpile, bundle, hash, or inline `.sec.bin` as JavaScript.
- Load it at runtime with `sec.import()` in Node or `sec-node/browser` in a browser.
- Re-run SEC build after source, sidecar, signing key, or config changes.
- Never place the signing private key or artifact password in compiler output.

### Watch mode

```sh
SEC_PASSWORD="$SEC_PASSWORD" sec-node watch
```

Watch mode performs an initial build and rebuilds when `.js`, `.sec.js`, or
signing PEM files change. It ignores rebuilt `.sec.bin` files to avoid loops.

### Diagnostics

```sh
sec-node doctor
```

The doctor checks the minimum Node version, project ESM/config setup, signing
key pair consistency, source/sidecar validity, and artifact presence/freshness.
It also scans project JavaScript/TypeScript for common misuse:

- source imports or references a `.sec.js` policy
- code references `.sec.bin` without a visible `sec.import(...)`
- missing or stale `.sec.bin` artifacts
- invalid source/sidecar policy combinations

Use `sec-node doctor --json` for machine-readable output. The doctor is a
heuristic diagnostic, not a complete static analyzer: it cannot prove that all
runtime imports are secure or that the application authenticates users.

`check`, `build`, `parse`, `verify`, `exec`, and `doctor` support `--json`;
`init` and `watch` do not use the same result format. The JSON error response
includes `ok: false` and an error message.

See the [end-to-end user guide](./USER_GUIDE.md) and
[troubleshooting guide](./TROUBLESHOOTING.md) for the complete build, runtime,
and recovery workflows.
