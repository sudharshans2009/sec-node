# Security properties and limits

## Artifact protection

- Source bytes are encrypted with AES-256-GCM. A key is derived from the shared password using PBKDF2-HMAC-SHA-256 (600,000 iterations), with a fresh 16-byte salt and 12-byte IV for each compilation.
- The binary header contains the sidecar policy, export names, source hash, encryption parameters, publisher label, and Ed25519 signature. These fields are visible; source code remains encrypted.
- The Ed25519 signature covers the canonical metadata and ciphertext hash. Runtimes verify it against a trusted public key supplied out of band before decrypting or importing code.
- The static sidecar is parsed, not executed. Permission names are validated against the source module's exports.

## Credentials and authorization

The password is a shared artifact decryption key, not a per-user password database. Anyone who obtains it can decrypt the artifact. The username selects an allowlist from the signed sidecar; it is not proof of identity. For server applications, provide an `authProvider.authenticate()` implementation connected to a real authentication system. Do not treat local CLI username selection or a client-side login form as authentication.

Never put production passwords in source, shell arguments, URLs, logs, or browser-delivered code. Use a secret manager or hidden CLI prompt/standard input. Do not commit signing private keys. Rotate keys through a controlled release process and distribute the trusted public key through a trusted channel.

## Execution is not sandboxed

SEC is not an isolation boundary. Node modules run in the current process with that process's operating-system permissions. The runtime temporarily writes decrypted source to a mode-`0600` sibling file so Node can import it as ESM, then removes the file. Browser modules run with the page's origin privileges and may require CSP permission for blob modules. Only execute code from publishers you trust.

## Browser limitations

Browser loading is an HTTPS `fetch()` of a `.sec.bin` artifact; standard browsers do not support `sec://` URLs. The browser needs Web Crypto, an out-of-band trusted public key, and the password at runtime. A browser user can inspect or bypass client-side checks, and any delivered password is available to that user. Browser execution is appropriate only for code/data that may be exposed to the client.

The standalone calculator demo deliberately uses `root` / `demo-password` and
contains the credential check in its client code. It is an interactive
demonstration only; it provides no real authentication or data protection.

## Recommended production architecture

Use three separate trust boundaries:

1. **Authentication and authorization**: authenticate users in a server or trusted
   identity provider. Pass a verified user identity to the application; do not use
   the SEC username or shared password as proof of identity.
2. **Publisher trust**: keep the signing private key outside source control and
   build environments with tightly scoped access. Distribute the public key through
   an independent, versioned trust channel. Use key rotation and artifact rollback
   procedures as part of release operations.
3. **Execution and data**: execute only publisher-trusted code. In Node, apply OS
   process isolation and least-privilege filesystem/network permissions. In a
   browser, assume all code and secrets delivered to the page are visible to the
   user; use SEC for integrity and protected distribution, not browser-side secrecy.

For browser applications, keep server-side data and privileged operations outside
the browser. Issue short-lived, narrowly scoped access tokens from a real
authentication service instead of embedding reusable passwords or credentials.

## Validation scope

Static analysis checks the policy shape and permission/export names. It does not prove arbitrary JavaScript is benign. Signature verification authenticates the publisher and detects modification; it does not certify code as safe.
