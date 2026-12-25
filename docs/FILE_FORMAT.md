---
layout: default
title: File Format
nav_order: 6
---

# SEC binary artifact format

The compiler emits one opaque `SEC2` binary artifact named `<module>.sec.bin`
(or a portable `<entry>.sec` bundle wrapping a `SEC-BUNDLE` JSON payload). It
is not JavaScript source and must be opened through the SEC runtime or CLI.

## Layout

| Offset    | Size            | Description                                           |
| --------- | --------------- | ----------------------------------------------------- |
| 0         | 4 bytes         | ASCII magic `SEC2`                                    |
| 4         | 4 bytes         | Unsigned big-endian JSON header length                |
| 8         | Header length   | UTF-8 JSON signed header                              |
| Following | Remaining bytes | AES-256-GCM ciphertext and 16-byte authentication tag |

The visible header contains the format/version, module name, source filename and SHA-256 source hash, export names, user permission lists, encryption parameters, ciphertext hash, and signature manifest. The plaintext ESM source is encrypted.

## Header fields

The UTF-8 JSON header contains these fields:

| Field               | Contents                                                                                                   | Visibility |
| ------------------- | ---------------------------------------------------------------------------------------------------------- | ---------- |
| `format`, `version` | Format marker `SEC` and version `2.0`.                                                                     | Public     |
| `metadata`          | Module name, resource version, source basename, and SHA-256 source hash.                                   | Public     |
| `exports`           | Names discovered by static source analysis.                                                                | Public     |
| `policy`            | Policy version/name and username-to-permission lists.                                                      | Public     |
| `encryption`        | Algorithm, KDF, iteration count, salt, and IV.                                                             | Public     |
| `ciphertextHash`    | SHA-256 hex digest of the ciphertext and GCM tag.                                                          | Public     |
| `manifest`          | Digest of the signed payload, signature algorithm, publisher label, signed payload, and Ed25519 signature. | Public     |

The payload following the header is ciphertext followed by the 16-byte
AES-GCM authentication tag. The parser exposes that payload as base64 on the
parsed object's `encryption.ciphertext` property; it is not a separate field
inside the on-disk JSON header.

The `publisher` label is descriptive metadata, not a trusted identity. Trust
comes from verifying the signature with a public key obtained independently of
the artifact. Metadata, operation names, policy usernames/grants, KDF settings,
and ciphertext length are visible even without the password.

## Encryption and signature

The encryption key is derived from the artifact password using PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random 16-byte salt. AES-256-GCM uses a random 12-byte IV. Canonical metadata is authenticated as GCM additional authenticated data. The ciphertext hash is SHA-256 hex.

The Ed25519 signature covers a canonical JSON envelope containing
`format`, `version`, `metadata`, `exports`, `policy`, `encryption`, and
`ciphertextHash`. The manifest stores the canonical serialized payload and a
SHA-256 digest of it. Runtimes compare the stored payload with their own
canonical serialization, validate the digest and ciphertext hash, and verify
the signature against a separately trusted public key before decryption.

AES-GCM additional authenticated data covers the artifact identity, exports,
policy, and encryption parameters. Changing those fields invalidates the
authentication tag and/or signature.

## Parser and compatibility limits

- The parser rejects artifacts larger than 20,000,000 bytes.
- The JSON header may not exceed 1,000,000 bytes.
- The current compiler emits SEC format version `2.0`; current runtimes reject
  unsupported legacy versions rather than trying to interpret them.
- The compiler emits a 600,000-iteration PBKDF2 setting. Both the Node and
  browser runtimes accept 600,000–2,000,000 iterations to bound the KDF work
  requested by an artifact.

## Portable bundle payload (`SEC-BUNDLE` v1.0)

When built with `sec-node bundle` or `buildSecBundle()`, the encrypted payload
inside the `SEC2` envelope is a UTF-8 JSON object with:

| Field     | Contents                                                                                      |
| --------- | --------------------------------------------------------------------------------------------- |
| `format`  | Always `"SEC-BUNDLE"`.                                                                        |
| `version` | Always `"1.0"`.                                                                               |
| `entry`   | Normalized POSIX relative `.js` path matching the outer `SEC2` envelope `exports` & `policy`. |
| `modules` | Map of normalized relative `.js` paths to `{ source, exports, policy }`.                      |

Every module in `modules` carries its own `version: "2.0"` policy and must
include the active runtime username when loaded in either Node or the browser.
Relative static `.js` imports resolve inside `modules`; external `.sec.bin`
imports and missing bundled `.js` dependencies are rejected.

`parseSecArtifact()` checks binary structure and required field shapes; it does
not prove the signature is trusted. `inspectSecArtifact()` is for displaying
public metadata. Use `verifySec()` (or a runtime operation that verifies
before use) before trusting artifact contents.

The format protects stored/transferred artifacts from disclosure and modification. It does not keep source secret from anyone who can decrypt the artifact, and it does not make executing JavaScript safe. The `.sec.js` policy sidecar is build input; it is not embedded as executable code or evaluated at runtime.
