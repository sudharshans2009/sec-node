# Multiuser policy example

One signed `reports.sec.bin` artifact declares three SEC usernames with different
operation grants:

| User     | Permissions                  |
| -------- | ---------------------------- |
| `viewer` | `viewReport`                 |
| `editor` | `viewReport`, `createReport` |
| `admin`  | `*`                          |

## Build and run

From this directory:

```sh
SEC_PASSWORD=demo-password npm run build
SEC_PASSWORD=demo-password npm start
```

Expected output:

```text
viewer can read: Quarterly report
editor can create: Created report: Q2
admin can delete: Deleted report: Q1
viewer create denied: SEC_PERMISSION_DENIED
```

Every runtime uses the same artifact decryption password; the username selects
the signed policy grants. This demonstrates operation authorization only. A
username and the shared artifact password are not user authentication. In a
production Node service, authenticate users with the application's identity
provider first, then derive the SEC runtime identity from that trusted server
context. Never allow a client to choose a privileged username.

The example signs with the repository's local development keys and is not a
production identity system.
