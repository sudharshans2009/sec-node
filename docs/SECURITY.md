---
layout: default
title: Security Model
nav_order: 7
---

# Security properties and limits

## Artifact protection

- Source bytes are encrypted with AES-256-GCM. A key is derived from the shared password using PBKDF2-HMAC-SHA-256 (600,000 iterations), with a fresh 16-byte salt and 12-byte IV for each compilation.
- The binary header contains the sidecar policy, export names, source hash, encryption parameters, publisher label, and Ed25519 signature. These fields are visible; source code remains encrypted.
- The Ed25519 signature covers the canonical metadata and ciphertext hash. Runtimes verify it against a trusted public key supplied out of band before decrypting or importing code.
- The static sidecar is parsed, not executed. Permission names are validated against the source module's exports.

## What each mechanism does—and does not do

| Mechanism                                | Provides                                                                                     | Does not provide                                                                                    |
| ---------------------------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| AES-256-GCM and the artifact password    | Confidentiality of stored/transferred source while the password remains secret.              | Per-user authentication, protection after decryption, or browser source secrecy.                    |
| Ed25519 signature and trusted public key | Publisher integrity: detect modification and reject artifacts not signed by the trusted key. | A guarantee that publisher code is benign, or protection if the signing private key is compromised. |
| Sidecar operation grants                 | Allow/deny checks when calling exports through the SEC runtime facade.                       | A sandbox, OS-level authorization, or protection against code that bypasses the facade.             |
| `authProvider`                           | An application hook for rejecting a runtime request before decryption.                       | A credential store, session system, or trusted identity source by itself.                           |

The artifact header intentionally exposes module identity, source hash,
operation names, policy usernames/grants, encryption parameters, and publisher
label. Ciphertext length is visible as well. Because `sourceHash` is an
unsalted SHA-256 digest, a party with a likely candidate source can compare its
hash; do not treat the hash as secret or as additional encryption.

## Threat model and trust boundaries

- **Artifact copied without its password:** the source remains encrypted, but
  public metadata and policy are visible.
- **Artifact modified in transit or storage:** verification should fail if the
  runtime uses the correct trusted public key.
- **Artifact password disclosed:** anyone holding the artifact and password
  can decrypt the source. The password is shared by the entire dependency
  graph; it is not scoped to one user or operation.
- **Signing private key disclosed:** an attacker may sign malicious artifacts
  that verify under the corresponding trusted public key. Protect the private
  key and restrict build permissions.
- **Malicious publisher-trusted code:** SEC still runs it with the Node process
  or browser page's capabilities. Use OS/container/process isolation for
  untrusted code.
- **Browser recipient:** code, artifacts, public keys, and any password sent to
  the page are observable by the recipient. Client-side checks are bypassable.

## Credentials and authorization

The password is a shared artifact decryption key, not a per-user password database. Anyone who obtains it can decrypt the artifact. The username selects an allowlist from the signed sidecar; it is not proof of identity. For server applications, provide an `authProvider.authenticate()` implementation connected to a real authentication system. Do not treat local CLI username selection or a client-side login form as authentication.

Never put production passwords in source, shell arguments, URLs, logs, or browser-delivered code. Use a secret manager or hidden CLI prompt/standard input. Do not commit signing private keys. Rotate keys through a controlled release process and distribute the trusted public key through a trusted channel.

The runtime accepts one trusted public key for a graph; SEC does not currently
provide a multi-key trust store, signer key identifier, or revocation service.
Plan key rotation as a coordinated artifact and runtime configuration change.
Do not assume that an old artifact remains trusted after changing the runtime's
configured key.

## Execution is not sandboxed

SEC is not an isolation boundary. Node modules run in the current process with that process's operating-system permissions. The runtime temporarily writes decrypted source to a mode-`0600` sibling file so Node can import it as ESM, then removes the file. Browser modules run with the page's origin privileges and may require CSP permission for blob modules. Only execute code from publishers you trust.

## Browser limitations

Browser loading is an HTTPS `fetch()` of a `.sec.bin` artifact or `.sec` bundle; standard browsers do not support `sec://` URLs. The browser needs Web Crypto, an out-of-band trusted public key, and the password at runtime. A browser user can inspect or bypass client-side checks, and any delivered password is available to that user. Browser execution is appropriate only for code/data that may be exposed to the client.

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

### Deployment checklist

- [ ] Generate Ed25519 signing keys in a managed environment; keep the private
      key out of source control and application runtime hosts where it is not needed.
- [ ] Build from a known source revision and validate source/sidecar pairs before
      publishing artifacts.
- [ ] Inject the artifact password through a secret manager or protected CI
      input; do not persist it in config or generated artifacts.
- [ ] Distribute the trusted public key through a channel independent of the
      artifact distribution path.
- [ ] Deploy every secure dependency with the expected relative layout and
      verify the complete artifact graph before release.
- [ ] For Node, give the runtime process least privilege and allow it to create
      and remove its temporary ESM files beside artifacts.
- [ ] For browsers, treat all delivered values as public, serve over HTTPS, and
      test the required Blob-module CSP behavior.
- [ ] Authenticate users independently, derive SEC identities from trusted
      server-side context, and keep privileged operations and data server-side.
- [ ] Define rollback and signing-key rotation procedures before relying on
      long-lived artifacts.

## Validation scope

Static analysis checks the policy shape and permission/export names. It does not prove arbitrary JavaScript is benign. Signature verification authenticates the publisher and detects modification; it does not certify code as safe.
