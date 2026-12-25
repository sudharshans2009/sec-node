# Multi-file SEC calculator

This example has a three-module, transitive SEC dependency chain:

- `src/calculator.js` exposes the calculator API.
- `src/calculator-utils.js` implements arithmetic and imports numeric validation.
- `src/calculator-values.js` validates values at the end of the dependency chain.

Every module has its own `.sec.js` policy sidecar. The graph is
`calculator.js -> calculator-utils.js -> calculator-values.js`; each relative
import resolves to a sibling `.sec.bin` when present. Keep artifacts and source
layout together when moving the example.

## Build and run

From this directory, validate the source/policies, build all three artifacts with the
repository-root signing keys, then run the calculator:

```sh
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

Expected outputs include `add(12, 3) = 15` and `divide(12, 3) = 4`. Try
`SEC_USERNAME=root SEC_PASSWORD=demo-password npm start` after removing only
`src/calculator-values.sec.bin` to exercise the plain-JavaScript fallback for
that missing dependency, then rebuild all artifacts to restore the fully secured
chain.

This example uses `../../keys/sec-private.pem` to sign and
`../../keys/sec-public.pem` to verify. The password is shared by the module graph.
Each artifact still enforces its own user and operation permissions. Pre-built
demo `.sec.bin` files are checked into the repository for convenience; rebuild
them after modifying source or sidecars. This is a local demo only; use
externally managed signing keys and real credentials in production.
