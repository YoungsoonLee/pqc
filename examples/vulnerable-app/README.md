# vulnerable-app

A small, **deliberately vulnerable** project for trying `pqc`. Nothing here is meant to be used.

| File | What `pqc` finds |
|---|---|
| `server/tls.go` | Go `tls.Config` capped at TLS 1.2 without a PQC group (fixable by `pqc fix`) |
| `server/token.go` | RSA-OAEP encryption (HIGH) and RSA PKCS#1 v1.5 signatures (MEDIUM) |
| `billing/crypto.py` | Elliptic-curve key generation in Python (MEDIUM) |
| `deploy/nginx.conf` | nginx pinned to TLS 1.2 without a PQC group (fixable by `pqc fix`) |

```sh
pqc scan examples/vulnerable-app
pqc fix examples/vulnerable-app        # shows a diff, changes nothing
```

This directory is excluded from the repository's own scan (`exclude: examples` in `.github/workflows/ci.yml`).
