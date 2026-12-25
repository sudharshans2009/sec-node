# SEC documentation

SEC is an importable JavaScript package and CLI for compiling ordinary ESM source with a separate static security policy. The build output is a signed, encrypted `.sec.bin` module artifact or a portable single-file `.sec` bundle.

## Project layout

- `packages/sec-compiler/`: sidecar/source analysis, binary parser, encryption, signing, and CLI
- `packages/sec-common/`: canonical JSON, Acorn module inspection/rewriting, and runtime permission facades
- `packages/sec-management/`: Node.js `sec.init()` and `sec.import()` runtime, verification, decryption, and execution
- `packages/sec-browser/`: browser fetch, Web Crypto verification/decryption, and ESM runtime
- `types/`: public TypeScript declarations for package entry points
- `examples/`: Node, browser, multi-module, multiuser, TypeScript, and Vite integrations
- `docs/`: user guide, API/CLI reference, security, format, development, and troubleshooting
- `tests/`: focused compiler, parser, runtime, CLI, browser, and calculator tests

## Start here

- [Project overview and quick start](./README.md)
- [End-to-end user guide](./docs/USER_GUIDE.md)
- [Troubleshooting](./docs/TROUBLESHOOTING.md)
- [Architecture and code map](./docs/ARCHITECTURE.md)
- [Compiler workflow and configuration](./docs/COMPILER.md)
- [Package API and CLI reference](./docs/API.md)
- [Binary artifact format](./docs/FILE_FORMAT.md)
- [Security properties and limitations](./docs/SECURITY.md)
- [Development, testing, and publishing](./docs/DEVELOPMENT.md)
- [Project roadmap](./ROADMAP.md)

## Examples

- [Calculator demo index](./examples/README.md)
- [Browser and Node calculator](./examples/calculator-demo/README.md)
- [Multi-module SEC calculator](./examples/multi-sec-demo/README.md)
- [Multiuser permission policy](./examples/multiuser-demo/README.md)
- [TypeScript build integration](./examples/typescript-demo/README.md)
- [Vite browser integration](./examples/vite-demo/README.md)

For a new ESM project, run `npm init -y`, `npm pkg set type=module`, `npm install sec-node`, then `npx sec-node init`. In an existing project, install `sec-node` and run `npx sec-node init`. Initialization scaffolds missing source/sidecar/config files, ignored development signing keys, and missing npm scripts without changing an existing project's module mode.

The `.sec.js` sidecar is parsed as static data; it is never imported or evaluated. The username selects policy permissions and does not independently authenticate a person. See the security guide before using SEC with untrusted code or browser-delivered secrets.

For multi-file projects, ordinary relative `.js` imports prefer a sibling `.sec.bin` when present and otherwise resolve to the original JavaScript file. Alternatively, `sec-node bundle` packages all configured modules and policies into one portable `.sec` bundle. Graph credentials are shared, policies remain per artifact/module, and a present-but-invalid SEC dependency fails closed. Node supports cyclic graphs; browser graphs must be acyclic. See [the compiler workflow](./docs/COMPILER.md#multiple-sec-modules) for exact resolution and `import.meta.url` behavior.
