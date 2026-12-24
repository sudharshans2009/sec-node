# Development and testing

## Install

```sh
npm ci
npm test
npm run sec:check
```

The repository is already ESM (`"type": "module"`).

## Test suite

```sh
npm test
```

Node's built-in test runner executes `tests/*.test.js`:

- `compiler.test.js`: static policy parsing and export validation
- `parser.test.js`: SEC2 parsing and non-evaluating inspection
- `node-api.test.js`: crypto, authentication, graph loading, permissions, and URL rebasing
- `browser-runtime.test.js`: browser graph/fallback/cycle behavior
- `cli.test.js`: initialization, key handling, secret input, verify/build/exec
- `calculator.test.js`: plain calculator demo behavior
- `node-example.test.js`: packaged Node demo execution

The default test runner may create temporary directories outside the repository
and removes them after each test.

## Validation

```sh
npm run validate
```

This runs tests and `sec:check`. `npm run sec:check` validates the example source
and sidecar configured by `sec.config.js`.

`npm publish` also runs `npm run validate` through `prepublishOnly`.

## API documentation

Functions in `packages/` use JSDoc comments to describe behavior, parameters,
return values, and important errors. Keep the corresponding public declarations
in `types/` documented as well; those declarations provide TypeScript editor
hover text. Update both implementation and declaration docs when changing a
public API.

## Browser demo

```sh
npm run example:browser
```

The loopback-only server serves:

- `http://127.0.0.1:4173/examples/calculator-demo/`
- The calculator `.sec.bin`
- The demo trusted public key
- Required browser SEC modules

The standalone calculator demo uses public demo credentials `root` /
`demo-password`. These do not represent real authentication.

## Production key workflow

Development initialization creates a throwaway Ed25519 pair. For releases:

1. Generate or obtain private/public Ed25519 PEM files in a managed environment.
2. Keep the private key outside source control.
3. Set `SEC_SIGNING_PRIVATE_KEY` and `SEC_SIGNING_PUBLIC_KEY` for build/verify.
4. Build from a known source revision.
5. Distribute the public key to runtimes through a trusted channel.
6. Supply the shared decryption password through a secret manager or stdin.
7. Record and test key rotation alongside artifact distribution.

## Adding compiler behavior

Changes to policy or source analysis should land in:

- `packages/sec-compiler/policy.js`
- `packages/sec-compiler/compiler.js`
- `packages/sec-common/module-linker.js`

Keep sidecar parsing static. Do not import or `eval()` policy source.

## Adding a runtime behavior

Node behavior belongs in `packages/sec-management/management.js`. Browser behavior
belongs in `packages/sec-browser/index.js` and `packages/sec-browser/module-graph.js`.
Common graph rewriting belongs in `packages/sec-common/module-linker.js`.

Keep Node and browser cryptographic envelope rules identical. If format fields change,
update parser validation, both runtimes, `FILE_FORMAT.md`, and tests together.
