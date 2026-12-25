# sec-node: Security Enabled Code for Node

`sec-node` is an ESM compiler and runtime for building signed, password-encrypted
JavaScript modules. It keeps normal application source in `.js` files, authorizes
named exports through a sibling `.sec.js` policy, and packages the module as a
`.sec.bin` artifact.

SEC is designed for integrity and confidentiality in distribution, plus operation-level
policy in trusted Node or browser applications. It is **not** a JavaScript sandbox.

Documentation:

- [Documentation index](./DOCS.md)
- [End-to-end user guide](./docs/USER_GUIDE.md)
- [Troubleshooting](./docs/TROUBLESHOOTING.md)
- [Project roadmap](./ROADMAP.md)
- [Architecture](./docs/ARCHITECTURE.md)
- [Compiler workflow and project configuration](./docs/COMPILER.md)
- [Package API and CLI reference](./docs/API.md)
- [Binary artifact format](./docs/FILE_FORMAT.md)
- [Security model and limitations](./docs/SECURITY.md)
- [Development and testing](./docs/DEVELOPMENT.md)

## Package contents

| Area                       | Responsibility                                                                                  |
| -------------------------- | ----------------------------------------------------------------------------------------------- |
| `packages/sec-compiler/`   | Static policy/source analysis, SEC2 serialization, Ed25519 signing, encryption, parser, and CLI |
| `packages/sec-common/`     | Canonical JSON, Acorn module inspection/rewriting, and runtime permission facades               |
| `packages/sec-management/` | Node verification, decryption, graph loading, authentication hooks, and public API              |
| `packages/sec-browser/`    | Browser fetch, Web Crypto verification/decryption, Blob module linking, and public API          |
| `examples/`                | Node, browser, multiuser, multi-module, TypeScript, and Vite demonstrations                     |
| `tests/`                   | Compiler, parser, CLI, Node, browser, graph, and example tests                                  |

## Requirements

- Node.js 20.6 or newer
- ESM project mode (`"type": "module"` for new projects)
- Ed25519 signing keys for builds
- An artifact password for builds and runtime decryption

## Source and sidecar

Write normal JavaScript in `calculator.js`:

```js
export async function add(a, b) {
  return Number(a) + Number(b);
}
```

Declare permissions separately in `calculator.sec.js`:

```js
export default {
  version: "2.0",
  name: "calculator",
  users: {
    root: { permissions: ["add"] },
  },
};
```

The sidecar must default-export a static object. Function calls, computed values, and other executable policy expressions are rejected. The compiler checks that every permission matches a named or default-object export.

## Install and test

Requires Node.js 20.6 or newer.

```sh
# New project only
npm init -y
npm pkg set type=module

# New or existing project
npm install sec-node
npx sec-node init
npm run sec:check
npm run sec:build
```

`sec-node init` creates a starter source/sidecar pair, `sec.config.mjs`, missing SEC npm scripts, and an Ed25519 development key pair under `keys/`. The private key is restricted to the current user, and `keys/` is added to `.gitignore`. Initialization is safe to repeat and preserves existing files and npm scripts. Existing `sec.config.js` files are supported and are not replaced.

The generated signing key pair is for local development. For production, provide externally managed key file paths using `SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY`; never commit the private key. The artifact password is requested at build time and is not saved in project files.

SEC source and config use ESM. New projects should set `"type": "module"` as shown above. Existing CommonJS projects do not have their `package.json` mode changed; load SEC with `await import("sec-node")` or migrate the project deliberately.

For development in this repository, run `npm ci` and `npm run check`. The
complete check includes linting, formatting, tests, source/sidecar validation,
and a clean packed-package consumer smoke test. `npm publish` runs this
validation through `prepublishOnly`.

This package is distributed under the [MIT License](./LICENSE).

## Compile an artifact

For local development, `sec-node init` generates signing keys and the CLI prompts for the shared artifact password without echoing it. For production, keep signing keys in a trusted secret store and set their paths explicitly:

```sh
export SEC_SIGNING_PRIVATE_KEY=/secure/path/sec-private.pem
export SEC_SIGNING_PUBLIC_KEY=/secure/path/sec-public.pem
npm run sec:build
```

The example's `sec.config.js` reads the source/sidecar pair from `examples/calculator-demo/src/` and directs output to that same directory as `calculator.sec.bin`. Keeping the artifact beside its source preserves relative ESM import resolution. Build all configured sources with `npx sec-node build --all`; validate their source/sidecar pairs with `npx sec-node check`.

To distribute all configured project modules as one portable SEC artifact,
select the public entry module and output path:

```sh
SEC_PASSWORD="$SEC_PASSWORD" npx sec-node bundle \
  source/calculator.js --out secure/calculator.sec
```

Copy `calculator.sec` to another project's `secure/` folder and load it with
`sec.import("./secure/calculator.sec")` in Node, or with
`sec-node/browser` in a browser app. After `await calculator.ready()`, its
entry exports are available like other SEC modules. Internal static relative
JavaScript imports and each module's permissions are bundled with it.

### Multiple SEC modules

Write ordinary relative imports in source, for example `import { multiply } from "./calc-util.js"`. When the graph loads, SEC checks for `calc-util.sec.bin` beside the logical source path first; if that artifact is absent, it uses `calc-util.js`. A present but invalid, unauthorized, or undecryptable `.sec.bin` is a hard error, not a plaintext fallback. All SEC artifacts in the graph use the same password and trusted public key, while each artifact keeps its own user and operation policy.

Node supports static SEC imports and named re-exports, including cycles. The browser supports acyclic SEC graphs and reports `SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED` for cycles. Browser literal dynamic dependencies are fetched when the root graph is loaded; Node dynamic imports of SEC files should use explicit `sec.import()` composition instead. `import.meta.url` points to the source filename rebased beside the artifact, so moving the artifact and matching dependency layout preserves relative paths. In Node, call `await api.ready()` once to load the graph; afterward, synchronous exports return synchronously and asynchronous exports return promises, like ordinary ESM functions. SEC artifacts, including `.sec` bundles and `.sec.bin` modules, are not native JavaScript import formats.

## Use from Node.js

Run the packaged calculator example with the demo user's password:

```sh
SEC_PASSWORD=demo-password node examples/calculator-demo/node.js
```

It uses `root` / `demo-password` and the standalone `calculator.sec.bin` artifact.
These are public demo credentials, not suitable for real authentication. Set
`SEC_PASSWORD` and run `npm start` from
[examples/calculator-demo](./examples/calculator-demo/README.md).

```js
import fs from "node:fs";
import sec from "sec-node";

sec.init({
  username: process.env.SEC_USERNAME,
  password: process.env.SEC_PASSWORD,
  artifacts: {
    calculator: "./calculator.sec.bin",
  },
  trustedPublicKeyPem: fs.readFileSync(
    new URL("./keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
});

const calculator = sec.import("calculator");
await calculator.ready();
console.log(await calculator.add(2, 3));
```

`sec.init()` sets defaults; a particular import can override them:

```js
const calculator = sec.import("calculator", {
  username: "root",
  password: process.env.SEC_PASSWORD,
});
```

The Node runtime reads credentials from `SEC_USERNAME`, `SEC_PASSWORD`, and `SEC_SIGNING_PUBLIC_KEY` when present. The password encrypts/decrypts the artifact; the username selects the artifact's permission list. Neither is, by itself, real user authentication. Applications that need authentication should provide an `authProvider` with an `authenticate()` method.

## Use in a browser

The browser entry uses Web Crypto and fetches the binary artifact over HTTPS (localhost HTTP is permitted for development):

```js
import sec from "sec-node/browser";

const calculator = sec.import("calculator", {
  username: "root",
  password: userEnteredPassword,
  trustedPublicKeyPem,
  artifacts: {
    calculator: "/calculator.sec.bin",
  },
});
await calculator.ready();
console.log(await calculator.add(2, 3));
```

Browser APIs cannot load `sec://` URLs; serve the artifact at an HTTPS URL. Browser code runs with the page's privileges, and a password delivered to a client is visible to that client. Use browser execution only for code and data appropriate for the page.

## CLI

```sh
npx sec-node init
npm run sec:check
npm run sec:build
npx sec-node bundle source/calculator.js --out secure/calculator.sec
npx sec-node watch
npx sec-node doctor
npx sec-node parse examples/calculator-demo/src/calculator.sec.bin
npx sec-node verify examples/calculator-demo/src/calculator.sec.bin /path/to/sec-public.pem
npx sec-node exec examples/calculator-demo/src/calculator.sec.bin \
  --operation add --user root --args '[12,3]'
```

`inspect` is an alias for `parse`, and `run` is an alias for `exec`.

Use `--password-stdin` to read the artifact password from stdin without echoing it. `SEC_PASSWORD` can provide the password from a secret manager. Avoid command-line password arguments. `sec-node exec` checks the signature, decrypts the source, enforces the declared export permission, imports the ESM module, and calls the selected export.

## Calculator demo

The browser demo is served only on loopback:

```sh
npm run example:browser
```

Open `http://127.0.0.1:4173/examples/calculator-demo/`. Its `root` / `demo-password`
credential is intentionally public demo logic, not authentication.

Explore the [multiuser](./examples/multiuser-demo/README.md),
[multi-module](./examples/multi-sec-demo/README.md),
[TypeScript](./examples/typescript-demo/README.md), and
[Vite](./examples/vite-demo/README.md) integrations, or start with the
[end-to-end user guide](./docs/USER_GUIDE.md).

## Security boundary

Artifacts use AES-256-GCM with a PBKDF2-HMAC-SHA-256 derived key (600,000 iterations), a random salt and IV, and an Ed25519 signature. Trust the public signing key out-of-band. Source confidentiality depends on keeping the shared password secret.

SEC is not a JavaScript sandbox. Node execution runs trusted code with the current process's operating-system permissions. Browser execution runs with the containing page's privileges. Only compile and execute code from publishers you trust.

The password is a shared artifact key, not a user credential, and browser users
can inspect or bypass client-side checks. Use real server-side authentication,
signed artifacts, trusted public-key distribution, and least-privilege execution
for production systems. See [the security model](./docs/SECURITY.md#recommended-production-architecture)
for the recommended trust boundaries.

See [DOCS.md](./DOCS.md) for documentation links, [docs/COMPILER.md](./docs/COMPILER.md), [docs/FILE_FORMAT.md](./docs/FILE_FORMAT.md), and [docs/SECURITY.md](./docs/SECURITY.md).
