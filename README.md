# pqc — post-quantum cryptography migration helper

**English** | [한국어](README.ko.md)

A large enough quantum computer will break RSA and elliptic-curve cryptography (ECDSA, ECDH, X25519, ...). Key exchange has to change **now** because of *harvest now, decrypt later* (HNDL): encrypted traffic recorded today can be decrypted once such a computer exists.

`pqc` is a single binary that makes starting this migration easy for anyone.

| Command | What it does | What you need |
|---|---|---|
| `pqc scan` | Finds quantum-vulnerable crypto in code, configs and certificates, and tells you how to fix it | One command |
| `pqc tls` | Checks whether TLS servers use a PQC hybrid key exchange | A host name |
| `pqc proxy` | Put it in front of an existing server and external traffic is PQC-protected (**no code changes**) | A certificate |

It uses only the Go standard library (`crypto/mlkem`, `crypto/mldsa`, `crypto/tls` in Go 1.27) and implements no cryptographic primitives itself.

## Install

```sh
go install github.com/YoungsoonLee/pqc/cmd/pqc@latest
```

## 1. Discover: `pqc scan`

```sh
pqc scan .                      # whole current directory
pqc scan ./backend ./infra      # several paths
pqc scan . --min-severity high  # HIGH only
pqc scan . --format json        # for other tools
```

What it checks:

- **Go** (AST analysis, precise): `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519`, `elliptic`, `dsa`, `x/crypto/curve25519`, `nacl/box`, `ssh`, OpenPGP;
  `tls.Config` `CurvePreferences`/`MaxVersion`; the Go version in `go.mod` (< 1.24) and `godebug tlsmlkem=0`
- **Java/Kotlin, Python, Node.js, .NET, C/C++, Rust, ...** (pattern analysis): JCA `KeyPairGenerator`/`Cipher`/`Signature`, `cryptography`/PyCryptodome, Node `crypto`, ...
- **Configs**: nginx (`ssl_protocols`, `ssl_ecdh_curve`), OpenSSH (`KexAlgorithms`), `openssl`/`ssh-keygen` in Dockerfiles and scripts, `GODEBUG=tlsmlkem=0`
- **Certificates and keys**: PEM/DER certificates, private/public keys, OpenSSH keys, `authorized_keys`. Key material is never printed.

Severity:

| Severity | Meaning | Examples |
|---|---|---|
| **HIGH** | Data recorded today can be decrypted later (HNDL), or PQC is turned off | RSA encryption, ECDH/X25519 key exchange, TLS capped at 1.2, certificates expiring after 2035 |
| **MEDIUM** | Forgeable once quantum computers arrive; plan the migration | RSA/ECDSA/Ed25519 signatures, certificates, key generation |
| **LOW** | Weak regardless of quantum | MD5, SHA-1 |
| **OK** | Already quantum-resistant | ML-KEM, ML-DSA, X25519MLKEM768 |

### In CI

With `--fail-on high` the exit code is 1 when any HIGH finding exists.

```yaml
# .github/workflows/pqc.yml
name: pqc
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: '1.27' }
      - run: go install github.com/YoungsoonLee/pqc/cmd/pqc@latest
      - run: pqc scan . --fail-on high
```

## 2. Check: `pqc tls`

```sh
$ pqc tls cloudflare.com github.com
Summary:
  cloudflare.com:443   TLS 1.3  X25519MLKEM768   ✓ PQC
  github.com:443       TLS 1.3  X25519           ✗ not PQC
```

Reports the key exchange, TLS version, certificate algorithm and expiry (against the 2030/2035 dates in the NIST IR 8547 draft).

## 3. Apply: `pqc proxy`

When you cannot change the server's code, put the proxy in front of it.

```
client ──(TLS 1.3 + X25519MLKEM768)──▶ pqc proxy ──(as before)──▶ existing server
```

```sh
# production
pqc proxy --listen :443 --backend 127.0.0.1:8080 --cert cert.pem --key key.pem

# quick test (self-signed certificate generated on the fly)
pqc proxy --listen :8443 --backend 127.0.0.1:8080 --self-signed

# in front of an existing HTTPS server
pqc proxy --listen :443 --backend legacy.internal:8443 --backend-tls --cert cert.pem --key key.pem

# refuse clients without PQC support
pqc proxy ... --pqc-only
```

- By default, older clients without PQC still connect classically. Every connection is logged with `pqc=true/false`, so you can track migration progress.
- It is a TCP-level proxy, so it works for any protocol over TLS, not only HTTP. It does not add HTTP headers such as `X-Forwarded-For`.
- The certificate is still RSA/ECDSA, because public CAs and browsers do not support ML-DSA certificates yet. The HNDL risk comes from key exchange, which the proxy fixes today.

## Limitations

- Pattern analysis (non-Go languages) can have false positives and false negatives. Treat results as the **starting point of an inventory**.
- Binaries, container images, and keys inside HSMs or cloud KMS are not scanned yet.

## Roadmap

1. ✅ Discovery (`scan`, `tls`)
2. ✅ PQC TLS proxy (`proxy`)
3. ⬜ Easy hybrid PQC library (`Seal`/`Open`, `Sign`/`Verify`)
4. ⬜ Suggested fixes (diffs for Go code, nginx and sshd configs)
5. ⬜ SARIF output (GitHub code scanning), guidance on Korean KpqC algorithms
