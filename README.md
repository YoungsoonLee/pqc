# pqc — post-quantum cryptography migration helper

**English** | [한국어](README.ko.md)

[![CI](https://github.com/YoungsoonLee/pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/YoungsoonLee/pqc/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/YoungsoonLee/pqc)](https://github.com/YoungsoonLee/pqc/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/YoungsoonLee/pqc.svg)](https://pkg.go.dev/github.com/YoungsoonLee/pqc)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A large enough quantum computer will break RSA and elliptic-curve cryptography (ECDSA, ECDH, X25519, ...). Key exchange has to change **now** because of *harvest now, decrypt later* (HNDL): encrypted traffic recorded today can be decrypted once such a computer exists.

`pqc` is a single binary that makes starting this migration easy for anyone.

| Command | What it does | What you need |
|---|---|---|
| `pqc scan` | Finds quantum-vulnerable crypto in code, configs and certificates, and tells you how to fix it | One command |
| `pqc fix` | Fixes TLS/SSH settings that disable PQC, as a reviewable diff | One command |
| `pqc tls` | Checks whether TLS servers use a PQC hybrid key exchange | A host name |
| `pqc proxy` | Put it in front of an existing server and external traffic is PQC-protected (**no code changes**) | A certificate |
| Go library | `hybrid` (encrypt/sign) and `pqctls` (one-line TLS upgrade) for new code | `go get` |

It uses only the Go standard library (`crypto/mlkem`, `crypto/mldsa`, `crypto/tls` in Go 1.27) and implements no cryptographic primitives itself.

![pqc scan, fix and tls in a terminal](docs/images/demo.gif)

*Scan a project, apply the automatic fixes, scan again, then check two live servers. What is left after `fix` needs a code change, and `scan` says how.*

## Install

```sh
brew install youngsoonlee/tap/pqc                       # macOS / Linux
docker pull ghcr.io/youngsoonlee/pqc                     # any OS with Docker
go install github.com/YoungsoonLee/pqc/cmd/pqc@latest   # with Go 1.27+
```

Or download a binary for macOS, Linux or Windows (amd64 and arm64) from the [releases page](https://github.com/YoungsoonLee/pqc/releases) and check it against `checksums.txt`:

```sh
shasum -a 256 -c checksums.txt --ignore-missing
```

Update with `brew upgrade pqc`, `docker pull ghcr.io/youngsoonlee/pqc`, or `go install ...@latest` again. `pqc version` prints the installed version.

With Docker, mount the code at `/src`:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/youngsoonlee/pqc scan .
docker run --rm ghcr.io/youngsoonlee/pqc tls example.com
# pqc fix --write needs to write as your user:
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/youngsoonlee/pqc fix --write .
```

The image is built for `linux/amd64` and `linux/arm64`, runs as a non-root user on a distroless base (no shell), and is tagged with the release version (e.g. `0.4.0`), the minor version (`0.4`) and `latest`. Pin a version tag in CI.

## 1. Discover: `pqc scan`

```sh
pqc scan .                      # whole current directory
pqc scan ./backend ./infra      # several paths
pqc scan . --min-severity high  # HIGH only
pqc scan . --format json        # for other tools
pqc scan . --exclude examples,'*.pb.go'   # skip by name or path (internal/gen/*)
```

What it checks:

- **Go** (AST analysis, precise): `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519`, `elliptic`, `dsa`, `x/crypto/curve25519`, `nacl/box`, `ssh`, OpenPGP;
  `tls.Config` `CurvePreferences`/`MaxVersion`; the Go version in `go.mod` (< 1.24) and `godebug tlsmlkem=0`
- **Java/Kotlin, Python, Node.js, .NET, C/C++, Rust, ...** (pattern analysis): JCA `KeyPairGenerator`/`Cipher`/`Signature`, `cryptography`/PyCryptodome, Node `crypto`, ...
- **Configs**: nginx (`ssl_protocols`, `ssl_ecdh_curve`), OpenSSH (`KexAlgorithms`), `openssl`/`ssh-keygen` in Dockerfiles and scripts, `GODEBUG=tlsmlkem=0`
- **Certificates and keys**: PEM/DER certificates, private/public keys, OpenSSH keys, `authorized_keys`. Key material is never printed.

Test code and fixtures (`test/`, `tests/`, `__tests__/`, `src/test/`, `testdata/`, `*_test.go`, `*.spec.ts`, `test_*.py`, ...) are skipped by default; the summary says how many. Use `--include-tests` to scan them too.

### Example

[`examples/vulnerable-app`](examples/vulnerable-app) is a small, deliberately vulnerable project (Go, Python, nginx) you can try this on. This is the real output:

```console
$ pqc scan examples/vulnerable-app
PQC migration report
────────────────────────────────────────────────────────────
HIGH   TLS version            examples/vulnerable-app/deploy/nginx.conf:3
       nginx ssl_protocols lacks TLSv1.3, so PQC key exchange cannot be used. [fix 1]
       └ ssl_protocols TLSv1.2;
HIGH   TLS groups             examples/vulnerable-app/deploy/nginx.conf:4
       nginx ssl_ecdh_curve has no PQC hybrid group. [fix 2]
       └ ssl_ecdh_curve X25519:prime256v1;
HIGH   TLS version            examples/vulnerable-app/server/tls.go:8
       tls.Config.MaxVersion is below TLS 1.3, so the PQC hybrid key exchange cannot be used. [fix 1]
       └ MaxVersion: tls.VersionTLS12
HIGH   TLS groups             examples/vulnerable-app/server/tls.go:9
       tls.Config.CurvePreferences has no PQC hybrid group, so quantum-resistant key exchange is disabled. [fix 3]
       └ CurvePreferences: [X25519, CurveP256]
HIGH   RSA                    examples/vulnerable-app/server/token.go:11
       RSA public-key encryption: ciphertext stored today can be decrypted by a future quantum computer (HNDL). [fix 4]
       └ rsa.EncryptOAEP
MEDIUM ECC                    examples/vulnerable-app/billing/crypto.py:4
       Elliptic-curve key generation. [fix 5]
       └ return ec.generate_private_key(ec.SECP256R1())
MEDIUM RSA                    examples/vulnerable-app/server/token.go:15
       RSA signature: forgeable by a quantum computer (Shor). [fix 6]
       └ rsa.SignPKCS1v15
────────────────────────────────────────────────────────────
How to fix
[1] Hybrid PQC key exchange only works with TLS 1.3. Enable TLS 1.3.
[2] With OpenSSL 3.5+, put X25519MLKEM768 first, e.g. `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`.
[3] Put tls.X25519MLKEM768 first in CurvePreferences, or remove CurvePreferences to use the Go default (which includes the PQC hybrid).
[4] Replace RSA public-key encryption with KEM+DEM: encapsulate a key with (hybrid) ML-KEM and encrypt the data with AES-256-GCM, e.g. HPKE or github.com/YoungsoonLee/pqc/hybrid Seal/Open.
[5] Check what this key is used for (key exchange/encryption vs. signatures) and plan a move to ML-KEM or ML-DSA accordingly.
[6] Plan a move to ML-DSA (FIPS 204, crypto/mldsa) or SLH-DSA (FIPS 205). If interoperability prevents a direct switch, use a hybrid (composite) signature: classical + ML-DSA, e.g. github.com/YoungsoonLee/pqc/hybrid Sign/Verify.
────────────────────────────────────────────────────────────
Total 7  HIGH 5  MEDIUM 2  LOW 0  INFO 0  OK 0
Scanned 5 files (examples/vulnerable-app)
Verdict: Act now: some data or traffic recorded today could be decrypted in the future (HNDL).
```

Each finding shows the severity, the algorithm, where it is, why it matters and the code it found; `[fix N]` points to the advice below the list. The five HIGH findings are what to do first: four are TLS settings that `pqc fix` can change for you, and the RSA encryption needs a code change (the `hybrid` library below).

<details>
<summary>The same scan as JSON (<code>--format json</code>, one finding shown)</summary>

```json
{
  "summary": {
    "total": 7,
    "counts": {
      "high": 5,
      "info": 0,
      "low": 0,
      "medium": 2,
      "ok": 0
    },
    "verdict": "Act now: some data or traffic recorded today could be decrypted in the future (HNDL).",
    "highest": "high"
  },
  "findings": [
    {
      "severity": "high",
      "category": "encryption",
      "algorithm": "RSA",
      "file": "examples/vulnerable-app/server/token.go",
      "line": 11,
      "snippet": "rsa.EncryptOAEP",
      "message": "RSA public-key encryption: ciphertext stored today can be decrypted by a future quantum computer (HNDL).",
      "fix": "Replace RSA public-key encryption with KEM+DEM: encapsulate a key with (hybrid) ML-KEM and encrypt the data with AES-256-GCM, e.g. HPKE or github.com/YoungsoonLee/pqc/hybrid Seal/Open.",
      "source": "go-ast"
    }
  ],
  "files_scanned": 5
}
```

</details>

Severity:

| Severity | Meaning | Examples |
|---|---|---|
| **HIGH** | Data recorded today can be decrypted later (HNDL), or PQC is turned off | RSA encryption, ECDH/X25519 key exchange, TLS capped at 1.2, certificates expiring after 2035 |
| **MEDIUM** | Forgeable once quantum computers arrive; plan the migration | RSA/ECDSA/Ed25519 signatures, certificates, key generation |
| **LOW** | Weak regardless of quantum | MD5, SHA-1 |
| **OK** | Already quantum-resistant | ML-KEM, ML-DSA, X25519MLKEM768 |

### In CI and GitHub code scanning

Add the action to any repository. Findings show up in the **Security → Code scanning** tab and on pull requests:

```yaml
# .github/workflows/pqc.yml
name: pqc
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: YoungsoonLee/pqc@v0.4.0
        with:
          fail-on: high        # optional: fail the job on HIGH findings
          # exclude: examples  # optional: skip paths, comma-separated
          # kpqc: "true"       # optional: add Korean KpqC algorithm advice
```

Or run the CLI yourself: `pqc scan . --format sarif > pqc.sarif` writes SARIF 2.1.0 for any tool that imports it, and `--fail-on high` makes the exit code 1 when any HIGH finding exists.

### Korean public sector: `--kpqc`

`pqc scan --kpqc` adds the algorithms selected by Korea's KpqC competition (SMAUG-T, NTRU+, HAETAE, AIMer) to the advice. See [docs/kpqc.md](docs/kpqc.md) for the algorithms, Korea's migration timeline and what this tool does and does not cover.

## 2. Check: `pqc tls`

```sh
pqc tls cloudflare.com github.com
pqc tls internal.example:8443 --min-severity high
```

![pqc tls output](docs/images/tls.png)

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

## 4. Fix: `pqc fix`

Turns on PQC where it only takes a configuration change. By default it **changes nothing** and prints a unified diff for review.

```sh
pqc fix .                               # show the diff (stdout) and a summary (stderr)
pqc fix . > pqc.patch && git apply pqc.patch
pqc fix --write .                       # apply directly
pqc fix --check .                       # CI: exit 1 if a fix is available
```

Real output for the example project (`pqc fix examples/vulnerable-app`, diff only):

```diff
--- a/examples/vulnerable-app/deploy/nginx.conf
+++ b/examples/vulnerable-app/deploy/nginx.conf
@@ -1,5 +1,5 @@
 server {
     listen 443 ssl;
-    ssl_protocols TLSv1.2;
-    ssl_ecdh_curve X25519:prime256v1;
+    ssl_protocols TLSv1.2 TLSv1.3;
+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
 }
--- a/examples/vulnerable-app/server/tls.go
+++ b/examples/vulnerable-app/server/tls.go
@@ -5,7 +5,7 @@
 func TLSConfig() *tls.Config {
 	return &tls.Config{
 		MinVersion:       tls.VersionTLS12,
-		MaxVersion:       tls.VersionTLS12,
-		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
+		MaxVersion:       tls.VersionTLS13,
+		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
 	}
 }
```

![pqc fix output](docs/images/fix.png)

| Where | Change |
|---|---|
| Go `tls.Config` | Put `tls.X25519MLKEM768` first in `CurvePreferences`; raise `MaxVersion` below TLS 1.3 to TLS 1.3 |
| `tlsmlkem=0` anywhere (go.mod, `//go:debug`, Dockerfile, env, YAML) | → `tlsmlkem=1` |
| nginx | `ssl_ecdh_curve`: add `X25519MLKEM768` first; `ssl_protocols`: add `TLSv1.3` |
| OpenSSH | `KexAlgorithms`: add `mlkem768x25519-sha256,sntrup761x25519-sha512` first |

- Go files are re-parsed after editing; a fix that would break the code is dropped. Output stays `gofmt`-clean.
- Prerequisites are printed with the diff (e.g. nginx needs OpenSSL 3.5+, sshd needs OpenSSH 9.9+; run `nginx -t` / `sshd -t` before reloading).
- `--write` refuses to overwrite a file that changed after it was analyzed, and keeps file permissions.
- Anything that needs a design decision, such as replacing RSA encryption with ML-KEM, is **listed, not changed**. Use the `hybrid` library for those.

## 5. Build it in: Go library

For new code, two small packages give you quantum-resistant crypto without having to choose algorithms.

```sh
go get github.com/YoungsoonLee/pqc
```

### `pqctls` — PQC for an existing `tls.Config` in one line

```go
import "github.com/YoungsoonLee/pqc/pqctls"

srv := &http.Server{TLSConfig: pqctls.Config(myTLSConfig)} // prefer PQC, still accept old clients
srv := &http.Server{TLSConfig: pqctls.Strict(myTLSConfig)} // TLS 1.3 + PQC only

pqctls.ConnectionIsPQC(conn.ConnectionState())              // did this connection use PQC?
```

`Config` puts the hybrid groups (X25519MLKEM768, ...) first and removes a `MaxVersion` below TLS 1.3. It never modifies its input.

### `hybrid` — encryption and signatures

```go
import "github.com/YoungsoonLee/pqc/hybrid"

// Encryption: ML-KEM-768 + X25519 via HPKE (RFC 9180), AES-256-GCM
dk, _ := hybrid.GenerateDecryptionKey()        // recipient keeps this
ek := dk.EncryptionKey()                       // publish this
ct, _ := hybrid.Seal(ek, []byte("secret"), nil)
pt, _ := hybrid.Open(dk, ct, nil)

// Signatures: Ed25519 + ML-DSA-65, both must verify
sk, _ := hybrid.GenerateSigningKey()
vk := sk.VerifyingKey()
sig, _ := sk.Sign(msg)
err := vk.Verify(msg, sig)                     // nil means valid

// Store and load keys (raw bytes or PEM)
os.WriteFile("vk.pem", hybrid.EncodePEM(vk.Bytes()), 0o644)
vk, _ = hybrid.ParseVerifyingKey(pemBytes)
```

- **Hybrid**: secure as long as either the post-quantum or the classical algorithm holds.
- **Crypto agility**: every key, ciphertext and signature carries a header with the algorithm suite, so new algorithms can be added without breaking stored data. `KEMP256` and `KEMHigh` (ML-KEM-1024 + P-384) are available for stricter policies.
- **No home-made primitives**: only `crypto/hpke`, `crypto/mlkem`, `crypto/mldsa` and `crypto/ed25519` from the standard library.
- The wire format is specific to this package (the signature construction follows the IETF composite-signature idea but is not wire-compatible with it).

| Default suite | Size |
|---|---|
| Encryption key | 1,222 bytes |
| Ciphertext overhead | 1,144 bytes |
| Verifying key | 1,990 bytes |
| Signature | 3,379 bytes |

## Tested on real code

The scanner was tuned against 10 open-source projects: caddy, vault, gitea (Go), jjwt (Java), jose, node-jsonwebtoken (JS/TS), pyjwt, paramiko (Python), h5bp server-configs-nginx and nginx-proxy.

- HIGH+MEDIUM findings went from 338 to 201 while usage that was missed before is now found. 43% of the original findings were in test code, which is now skipped by default.
- Production findings that held up include RSA-OAEP and PKCS#1 v1.5 encryption, curve25519 key agreement, and nginx configs pinned to TLS 1.2 without a PQC group.
- The patch `pqc fix` generated for the nginx configs applied cleanly with `git apply`.
- The `hybrid` parsers, `Open`, `Verify` and `Decapsulate` are fuzz-tested; altered ciphertexts and signatures were never accepted.

## Limitations

- Pattern analysis (non-Go languages) can have false positives and false negatives. Treat results as the **starting point of an inventory**.
- Binaries, container images, and keys inside HSMs or cloud KMS are not scanned yet.
- Test directories are skipped by default, so a real key or certificate stored under `tests/` is missed unless you pass `--include-tests`.

## Roadmap

1. ✅ Discovery (`scan`, `tls`)
2. ✅ PQC TLS proxy (`proxy`)
3. ✅ Hybrid PQC library (`hybrid`, `pqctls`)
4. ✅ Automatic fixes (`fix`: Go TLS config, GODEBUG, nginx, sshd)
5. ✅ SARIF output, GitHub Action, Korean KpqC guidance
6. ✅ Homebrew, Docker image, automated releases
7. ⬜ More languages in the AST scanner (Java, Python), container image scanning

## License

Apache License 2.0. See [LICENSE](LICENSE).
