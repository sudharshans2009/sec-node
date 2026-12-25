# Vite browser integration

This example builds the calculator and arithmetic modules into one signed SEC
bundle in `public/sec/calculator.sec`. Vite copies the bundle as an opaque
static asset; it only bundles the ordinary browser app and
`sec-node/browser`, not the `.sec` payload. The browser runtime fetches the
single bundle, verifies its signature, and executes the embedded module graph.

## Install, build, and serve

Install Vite and the local package dependency in this example directory:

```sh
npm install
SEC_PASSWORD=demo-password npm run build
npm run dev
```

Open the URL printed by Vite (usually `http://127.0.0.1:5173/`) and click
**Calculate 12 + 3**. The expected result is `12 + 3 = 15`. The demo password
and root policy are public example values, not authentication or production
secrets.

Use `npm run preview` after `npm run build` to serve the production bundle. The
development signing public key is copied into `public/` for the demo; never copy
a private key or production secret into a browser application's public assets.
Use HTTPS outside localhost.

For a production build, install the published `sec-node` package, inject signing
key paths and the artifact password from your CI secret manager, and run the SEC
build before `vite build`. SEC artifacts and the verification public key are
publicly downloadable in this browser example. Anyone receiving the page can
inspect the password and decrypted code, so this flow provides integrity and
protected distribution—not browser-side secrecy or authentication. Keep
privileged data and operations behind a real server-side authentication boundary.
The runtime creates Blob modules; configure and test your production Content
Security Policy to permit the required Blob module loading without enabling
unrelated unsafe script sources.
