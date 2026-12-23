# Standalone SEC calculator

This calculator demo has its own package configuration and can be initialized,
built, checked, and run independently of the rest of the repository.

## Build and run

From this directory:

```sh
npm run sec:init
npm run sec:check
SEC_PASSWORD=demo-password npm run sec:build
SEC_USERNAME=root SEC_PASSWORD=demo-password npm start
```

`sec:init` uses the repository-root signing pair configured in
`../../keys/sec-private.pem` and `../../keys/sec-public.pem`. Re-running
initialization preserves the existing source, policy, configuration, scripts,
and key pair.

The browser demo uses the same throwaway credentials:

```text
username: root
password: demo-password
```

These credentials and signing keys are for demonstration only. Never use them
for production authentication or distribution.
