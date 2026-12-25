# Examples

See the [user guide](../docs/USER_GUIDE.md) for the common build/runtime model
and [security guide](../docs/SECURITY.md) before adapting demo credentials or
keys for an application. Every key/password in these examples is disposable.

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

## Chained multi-file SEC calculator

[multi-sec-demo](./multi-sec-demo/) shows a calculator split across a public API,
arithmetic utilities, and numeric validation module. This gives a three-artifact
transitive dependency chain.

From the example directory:

```sh
cd examples/multi-sec-demo
node ../../packages/sec-compiler/cli.js init
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

The example uses the repository-root signing keys. The same password is used to
compile and run every artifact in the module graph. The example uses a throwaway
demo password; do not use it for real projects.

## Multiuser operation policy

[multiuser-demo](./multiuser-demo/README.md) compiles one artifact with separate
`viewer`, `editor`, and `admin` operation grants, then runs each identity through
separate Node runtimes. This demonstrates policy selection, not user
authentication; the example supplies each identity directly.

## Compiler integrations

- [TypeScript integration](./typescript-demo/README.md) compiles `.ts` sources
  with `tsc`, copies static SEC sidecars beside emitted JavaScript, bundles the
  configured modules into one `.sec` file, and executes it in Node.
- [Vite integration](./vite-demo/README.md) builds a browser app and serves
  a single `.sec` bundle as an opaque file through Vite's `public/` directory.

Each compiler integration has its own `package.json` and lockfile. Run
`npm install` inside the relevant example folder; compiler dependencies are not
added to the repository root.
