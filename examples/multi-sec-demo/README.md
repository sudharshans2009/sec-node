# Multi-file SEC calculator

This example has two independently secured ESM modules:

- `src/calculator.js` exposes the calculator API.
- `src/calculator-utils.js` implements the arithmetic.

Both modules have their own `.sec.js` policy sidecar. The API module imports `./calculator-utils.js`; SEC resolves that path to `calculator-utils.sec.bin` when the artifact exists, and otherwise uses the plain `.js` file. Keep the artifacts and source layout together when moving the example.

## Build and run

From this directory, validate the source/policies, build both artifacts with the
repository-root signing keys, then run the calculator:

```sh
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

Both examples use `../../keys/sec-private.pem` to sign and
`../../keys/sec-public.pem` to verify. The password is shared by the module graph.
Each artifact still enforces its own user and operation permissions. Compiled
`.sec.bin` files are ignored by Git. This is a local demo only; use externally
managed signing keys and real credentials in production.
