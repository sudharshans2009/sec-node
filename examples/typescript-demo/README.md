# TypeScript compiler integration

This example runs `tsc` before SEC. TypeScript emits ordinary ESM JavaScript to
`dist/secure`; the build then copies the hand-authored `.sec.js` sidecars beside
that emitted code and compiles the resulting JavaScript/sidecar pairs. The SEC
runtime loads the `calculator.sec.bin` artifact and follows its secured import
to `math.sec.bin`.

## Install, build, and run

Install this example's dependencies in this directory:

```sh
npm install
SEC_PASSWORD=demo-password npm run build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

Expected output:

```text
calculate(12, 3) = 15
```

The compiler configuration uses the repository's ignored development signing
keys. This example is for local integration testing only; use externally managed
keys and a secret manager in production.

For an installed application, replace the repository-relative `sec-node`
dependency and development key paths with the published package and paths
provided by your build secret store. Run the SEC build after TypeScript
transpilation, and publish only the artifacts and runtime files needed by the
application.

The SEC input is emitted JavaScript, not TypeScript. Keep each static sidecar
next to its corresponding emitted `.js` file; `scripts/copy-sidecars.js` shows
that step explicitly. Build JavaScript first, then validate and build SEC
artifacts.
