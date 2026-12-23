# Examples

## Calculator demo

See [calculator-demo](./calculator-demo/README.md) for the browser UI and
standalone single-file Node example.

The calculator has its own package, configuration, build scripts, and start
command. Both calculator examples use the repository-root signing keys:

```sh
cd examples/calculator-demo
npm run sec:init
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

## Multi-file SEC calculator

[multi-sec-demo](./multi-sec-demo/) shows a calculator split between a public API module and an arithmetic utility module. The source imports `./calculator-utils.js`; at runtime SEC uses the sibling `calculator-utils.sec.bin` when present, preserving the relative module layout.

From the example directory:

```sh
cd examples/multi-sec-demo
node ../../packages/sec-compiler/cli.js init
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

`init` generates local signing keys in the ignored `keys/` directory. The same password is used to compile and run every artifact in the module graph. The example uses a throwaway demo password; do not use it for real projects.