---
layout: default
title: Home
nav_order: 1
permalink: /
---

# sec-node: Security Enabled Code for Node

`sec-node` is an ESM compiler and runtime for building signed, password-encrypted
JavaScript modules (`.sec.bin` artifacts and portable `.sec` bundles). It keeps
ordinary application source in `.js` files and authorizes exported operations
through a sibling static `.sec.js` policy.

SEC is designed for integrity and confidentiality in distribution, plus
operation-level policy in trusted Node.js or browser applications. It is **not**
a JavaScript sandbox and does not replace real user authentication.

## Quick start

Requires Node.js 20.6 or newer.

```sh
# New project only
npm init -y
npm pkg set type=module

# New or existing project
npm install sec-node
npx sec-node init
npm run sec:check
npm run sec:build
```

## Documentation

| Guide                                     | Description                                                                    |
| ----------------------------------------- | ------------------------------------------------------------------------------ |
| [User guide](./USER_GUIDE.md)             | End-to-end setup, authoring, build, Node/browser runtime, and multi-module use |
| [Compiler workflow](./COMPILER.md)        | Configuration, builds, portable `.sec` bundles, watch mode, and toolchains     |
| [API & CLI reference](./API.md)           | Package exports, runtime/compiler APIs, environment variables, and CLI flags   |
| [Architecture](./ARCHITECTURE.md)         | Execution pipeline, runtime loading flow, and permission facade design         |
| [File format](./FILE_FORMAT.md)           | `SEC2` binary layout, header fields, encryption, signing, and `SEC-BUNDLE`     |
| [Security model](./SECURITY.md)           | Threat model, trust boundaries, limitations, and production architecture       |
| [Troubleshooting](./TROUBLESHOOTING.md)   | Common errors, diagnostics, and recovery steps                                 |
| [Development & testing](./DEVELOPMENT.md) | Repository layout, local validation, demo server, and contribution notes       |

## Project links

- [Source repository](https://github.com/sudharshans2009/sec-node)
- [Examples](https://github.com/sudharshans2009/sec-node/tree/main/examples) (calculator, multi-module, multiuser, TypeScript, and Vite)
- [Roadmap](https://github.com/sudharshans2009/sec-node/blob/main/ROADMAP.md)
- [Security hardening TODO](https://github.com/sudharshans2009/sec-node/blob/main/TODO.md)
- [MIT License](https://github.com/sudharshans2009/sec-node/blob/main/LICENSE)
