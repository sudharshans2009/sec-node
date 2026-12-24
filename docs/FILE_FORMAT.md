# SEC binary artifact format

The compiler emits one opaque `SEC2` binary artifact named `<module>.sec.bin`. It is not JavaScript source and must be opened through the SEC runtime or CLI.

## Layout

| Offset    | Size            | Description                                           |
| --------- | --------------- | ----------------------------------------------------- |
| 0         | 4 bytes         | ASCII magic `SEC2`                                    |
| 4         | 4 bytes         | Unsigned big-endian JSON header length                |
| 8         | Header length   | UTF-8 JSON signed header                              |
| Following | Remaining bytes | AES-256-GCM ciphertext and 16-byte authentication tag |

The visible header contains the format/version, module name, source filename and SHA-256 source hash, export names, user permission lists, encryption parameters, ciphertext hash, and signature manifest. The plaintext ESM source is encrypted.

## Encryption and signature

The encryption key is derived from the artifact password using PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random 16-byte salt. AES-256-GCM uses a random 12-byte IV. Canonical metadata is authenticated as GCM additional authenticated data. The ciphertext hash is SHA-256 hex.

The Ed25519 signature covers the canonical JSON envelope containing format/version, metadata, exports, policy, encryption parameters, and ciphertext hash. The manifest also stores a SHA-256 digest of that signed payload. Runtimes check the digest, ciphertext hash, and signature against a separately trusted public key before decryption.

The format protects stored/transferred artifacts from disclosure and modification. It does not keep source secret from anyone who can decrypt the artifact, and it does not make executing JavaScript safe. The `.sec.js` policy sidecar is build input; it is not embedded as executable code or evaluated at runtime.
