# pqc — 양자내성암호(PQC) 전환 도우미

[English](README.md) | **한국어**

[![CI](https://github.com/YoungsoonLee/pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/YoungsoonLee/pqc/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/YoungsoonLee/pqc)](https://github.com/YoungsoonLee/pqc/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/YoungsoonLee/pqc.svg)](https://pkg.go.dev/github.com/YoungsoonLee/pqc)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

양자컴퓨터가 등장하면 RSA·ECC(ECDSA, ECDH, X25519 등)는 깨집니다. 특히 **지금 수집된 암호화 트래픽이 나중에 복호화되는 공격(HNDL, Harvest Now Decrypt Later)** 때문에 키교환은 지금 바꿔야 합니다.

`pqc`는 이 전환을 **누구나 쉽게** 시작할 수 있도록 돕는 단일 실행파일 도구입니다.

| 명령 | 하는 일 | 필요한 것 |
|---|---|---|
| `pqc scan` | 코드·설정·인증서에서 양자취약 암호를 찾고 조치 방법을 알려줌 | 명령어 한 줄 |
| `pqc fix` | PQC를 꺼 두는 TLS/SSH 설정을 검토 가능한 diff로 수정 | 명령어 한 줄 |
| `pqc tls` | TLS 서버가 PQC 하이브리드 키교환을 쓰는지 점검 | 호스트 이름 |
| `pqc proxy` | 기존 서버 앞에 두면 외부 통신이 PQC로 보호됨 (**코드 수정 없음**) | 인증서 |
| Go 라이브러리 | 새 코드용 `hybrid`(암호화/서명), `pqctls`(TLS 한 줄 적용) | `go get` |

표준 라이브러리만 사용합니다 (Go 1.27의 `crypto/mlkem`, `crypto/mldsa`, `crypto/tls`). 암호 알고리즘을 직접 구현하지 않습니다.

![터미널에서 실행한 pqc scan, fix, tls](docs/images/demo.gif)

*프로젝트를 검사하고, 자동 수정을 적용한 뒤 다시 검사하고, 운영 중인 서버 두 곳을 점검하는 모습입니다. `fix` 뒤에 남은 항목은 코드 수정이 필요하며, `scan`이 방법을 알려줍니다.*

> 도구의 출력 메시지는 영어입니다.

## 설치

```sh
brew install youngsoonlee/tap/pqc                       # macOS / Linux
docker pull ghcr.io/youngsoonlee/pqc                     # Docker가 있는 모든 OS
go install github.com/YoungsoonLee/pqc/cmd/pqc@latest   # Go 1.27 이상
```

macOS, Linux, Windows용 실행파일(amd64, arm64)은 [릴리스 페이지](https://github.com/YoungsoonLee/pqc/releases)에서 받을 수도 있습니다. 받은 뒤 `checksums.txt`로 확인하세요.

```sh
shasum -a 256 -c checksums.txt --ignore-missing
```

업데이트는 `brew upgrade pqc`, `docker pull ghcr.io/youngsoonlee/pqc`, 또는 `go install ...@latest`를 다시 실행하면 됩니다. 설치된 버전은 `pqc version`으로 확인합니다.

Docker에서는 검사할 코드를 `/src`에 연결합니다.

```sh
docker run --rm -v "$PWD:/src" ghcr.io/youngsoonlee/pqc scan .
docker run --rm ghcr.io/youngsoonlee/pqc tls example.com
# pqc fix --write는 내 계정 권한으로 파일을 써야 합니다:
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/youngsoonlee/pqc fix --write .
```

이미지는 `linux/amd64`와 `linux/arm64`용이며, 셸이 없는 distroless 기반에서 root가 아닌 계정으로 실행됩니다. 태그는 릴리스 버전(예: `0.4.0`), 마이너 버전(`0.4`), `latest`가 있고, CI에서는 버전 태그를 고정해 쓰세요.

## 1. 진단: `pqc scan`

```sh
pqc scan .                      # 현재 폴더 전체
pqc scan ./backend ./infra      # 여러 경로
pqc scan . --min-severity high  # HIGH만 보기
pqc scan . --format json        # 다른 도구에서 쓰기
pqc scan . --exclude examples,'*.pb.go'   # 이름이나 경로(internal/gen/*)로 제외
```

검사 대상:

- **Go** (AST 분석, 정확함): `crypto/rsa`·`ecdsa`·`ecdh`·`ed25519`·`elliptic`·`dsa`, `x/crypto/curve25519`·`nacl/box`·`ssh`, OpenPGP,
  `tls.Config`의 `CurvePreferences`/`MaxVersion` 설정, `go.mod`의 Go 버전(<1.24)과 `godebug tlsmlkem=0`
- **Java/Kotlin, Python, Node.js, .NET, C/C++, Rust 등** (패턴 분석): JCA `KeyPairGenerator`/`Cipher`/`Signature`, `cryptography`/PyCryptodome, Node `crypto` 등
- **설정**: nginx(`ssl_protocols`, `ssl_ecdh_curve`), OpenSSH(`KexAlgorithms`), Dockerfile·스크립트의 `openssl`/`ssh-keygen`, `GODEBUG=tlsmlkem=0`
- **인증서·키**: PEM/DER 인증서, 개인키·공개키, OpenSSH 키, `authorized_keys`. 키 내용은 출력하지 않습니다.

테스트 코드와 테스트용 파일(`test/`, `tests/`, `__tests__/`, `src/test/`, `testdata/`, `*_test.go`, `*.spec.ts`, `test_*.py` 등)은 기본적으로 건너뛰고, 몇 개를 건너뛰었는지 요약에 표시합니다. 함께 검사하려면 `--include-tests`를 쓰세요.

### 예제

[`examples/vulnerable-app`](examples/vulnerable-app)은 직접 실행해 볼 수 있도록 일부러 취약하게 만든 작은 프로젝트입니다(Go, Python, nginx). 아래는 실제 출력입니다.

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

결과마다 심각도, 알고리즘, 위치, 문제가 되는 이유, 발견한 코드가 나옵니다. `[fix N]`은 목록 아래의 조치 방법 번호입니다. 먼저 처리할 것은 HIGH 5건입니다. 그중 4건은 `pqc fix`가 대신 고쳐 주는 TLS 설정이고, RSA 암호화는 코드를 고쳐야 합니다(아래 `hybrid` 라이브러리).

<details>
<summary>같은 결과를 JSON으로 (<code>--format json</code>, 결과 하나만 표시)</summary>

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

심각도 기준:

| 심각도 | 의미 | 예 |
|---|---|---|
| **HIGH** | 지금 저장된 데이터가 미래에 복호화될 수 있음(HNDL), 또는 PQC가 꺼져 있음 | RSA 암호화, ECDH/X25519 키교환, TLS 1.2 고정, 2035년 이후 만료 인증서 |
| **MEDIUM** | 양자컴퓨터 등장 이후 위조 가능. 전환 계획 필요 | RSA/ECDSA/Ed25519 서명, 인증서, 키 생성 |
| **LOW** | 양자와 무관한 약한 알고리즘 | MD5, SHA-1 |
| **OK** | 이미 양자내성 | ML-KEM, ML-DSA, X25519MLKEM768 |

### CI와 GitHub Code Scanning

어느 저장소에든 Action을 추가하면 결과가 **Security → Code scanning** 탭과 PR에 표시됩니다.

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
          fail-on: high        # 선택: HIGH가 있으면 작업 실패
          # exclude: examples  # 선택: 제외할 경로, 쉼표로 구분
          # kpqc: "true"       # 선택: 한국형 KpqC 알고리즘 안내 추가
```

CLI를 직접 쓸 수도 있습니다. `pqc scan . --format sarif > pqc.sarif`는 SARIF 2.1.0 형식으로 저장하므로 SARIF를 읽는 다른 도구에서도 쓸 수 있고, `--fail-on high`를 주면 HIGH가 있을 때 종료코드가 1이 됩니다.

### 공공 부문: `--kpqc`

`pqc scan --kpqc`를 쓰면 한국 KpqC 공모전에서 선정된 알고리즘(SMAUG-T, NTRU+, HAETAE, AIMer)이 조치 방법에 함께 표시됩니다. 알고리즘 설명, 국내 전환 일정, 이 도구가 지원하는 범위는 [docs/kpqc.ko.md](docs/kpqc.ko.md)를 참고하세요.

## 2. 점검: `pqc tls`

```sh
pqc tls cloudflare.com github.com
pqc tls internal.example:8443 --min-severity high
```

![pqc tls 출력](docs/images/tls.png)

키교환 방식, TLS 버전, 인증서 알고리즘과 만료일(NIST IR 8547 초안의 2030/2035 기준)을 함께 보여줍니다.

## 3. 적용: `pqc proxy`

서버 코드를 고칠 수 없을 때 앞단에 두기만 하면 됩니다.

```
클라이언트 ──(TLS 1.3 + X25519MLKEM768)──▶ pqc proxy ──(기존 방식)──▶ 기존 서버
```

```sh
# 운영
pqc proxy --listen :443 --backend 127.0.0.1:8080 --cert cert.pem --key key.pem

# 빠른 테스트 (자체서명 인증서 자동 생성)
pqc proxy --listen :8443 --backend 127.0.0.1:8080 --self-signed

# 기존 HTTPS 서버 앞에
pqc proxy --listen :443 --backend legacy.internal:8443 --backend-tls --cert cert.pem --key key.pem

# PQC를 지원하지 않는 클라이언트는 거부
pqc proxy ... --pqc-only
```

- 기본 모드에서는 PQC를 지원하지 않는 오래된 클라이언트도 기존 방식으로 접속할 수 있습니다. 연결마다 `pqc=true/false`가 로그에 남으므로 전환 진행률을 확인할 수 있습니다.
- TCP 수준 프록시라 HTTP뿐 아니라 TLS 위의 모든 프로토콜에 쓸 수 있습니다. 대신 HTTP 헤더(`X-Forwarded-For` 등)는 추가하지 않습니다.
- 인증서는 여전히 RSA/ECDSA입니다. 공인 CA와 브라우저가 아직 ML-DSA 인증서를 지원하지 않기 때문입니다. HNDL 위험은 키교환에서 오므로, 지금 막아야 할 위험은 이 프록시로 해소됩니다.

## 4. 수정: `pqc fix`

설정만 바꾸면 PQC가 켜지는 곳을 자동으로 고칩니다. 기본적으로는 **아무것도 바꾸지 않고** 검토용 diff만 출력합니다.

```sh
pqc fix .                               # diff(stdout)와 요약(stderr) 출력
pqc fix . > pqc.patch && git apply pqc.patch
pqc fix --write .                       # 파일에 바로 적용
pqc fix --check .                       # CI: 고칠 것이 있으면 종료코드 1
```

예제 프로젝트의 실제 출력입니다(`pqc fix examples/vulnerable-app`, diff 부분만):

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

![pqc fix 출력](docs/images/fix.png)

| 대상 | 변경 내용 |
|---|---|
| Go `tls.Config` | `CurvePreferences` 맨 앞에 `tls.X25519MLKEM768` 추가, TLS 1.3 미만 `MaxVersion`을 TLS 1.3으로 |
| 모든 곳의 `tlsmlkem=0` (go.mod, `//go:debug`, Dockerfile, env, YAML) | → `tlsmlkem=1` |
| nginx | `ssl_ecdh_curve` 맨 앞에 `X25519MLKEM768`, `ssl_protocols`에 `TLSv1.3` 추가 |
| OpenSSH | `KexAlgorithms` 맨 앞에 `mlkem768x25519-sha256,sntrup761x25519-sha512` 추가 |

- Go 파일은 수정 후 다시 파싱해서, 코드가 깨지는 수정은 버립니다. 결과는 `gofmt` 형식을 유지합니다.
- 적용 전 확인할 조건을 diff와 함께 알려줍니다 (예: nginx는 OpenSSL 3.5+, sshd는 OpenSSH 9.9+ 필요. 재시작 전 `nginx -t` / `sshd -t` 실행).
- `--write`는 분석 이후 내용이 바뀐 파일은 덮어쓰지 않고, 파일 권한을 유지합니다.
- RSA 암호화를 ML-KEM으로 바꾸는 것처럼 설계 판단이 필요한 부분은 **목록으로만 알려주고 바꾸지 않습니다**. 이런 부분은 `hybrid` 라이브러리를 쓰세요.

## 5. 코드에 넣기: Go 라이브러리

새로 작성하는 코드에서는 알고리즘을 고민할 필요 없이 두 개의 작은 패키지로 양자내성 암호를 쓸 수 있습니다.

```sh
go get github.com/YoungsoonLee/pqc
```

### `pqctls` — 기존 `tls.Config`를 한 줄로 PQC 적용

```go
import "github.com/YoungsoonLee/pqc/pqctls"

srv := &http.Server{TLSConfig: pqctls.Config(myTLSConfig)} // PQC 우선, 구형 클라이언트도 허용
srv := &http.Server{TLSConfig: pqctls.Strict(myTLSConfig)} // TLS 1.3 + PQC만 허용

pqctls.ConnectionIsPQC(conn.ConnectionState())              // 이 연결이 PQC를 썼는지 확인
```

`Config`는 하이브리드 그룹(X25519MLKEM768 등)을 맨 앞에 두고, TLS 1.3 미만으로 제한된 `MaxVersion`을 제거합니다. 입력값은 바꾸지 않습니다.

### `hybrid` — 암호화와 서명

```go
import "github.com/YoungsoonLee/pqc/hybrid"

// 암호화: ML-KEM-768 + X25519 (HPKE, RFC 9180), AES-256-GCM
dk, _ := hybrid.GenerateDecryptionKey()        // 수신자가 보관
ek := dk.EncryptionKey()                       // 공개
ct, _ := hybrid.Seal(ek, []byte("secret"), nil)
pt, _ := hybrid.Open(dk, ct, nil)

// 서명: Ed25519 + ML-DSA-65, 둘 다 유효해야 통과
sk, _ := hybrid.GenerateSigningKey()
vk := sk.VerifyingKey()
sig, _ := sk.Sign(msg)
err := vk.Verify(msg, sig)                     // nil이면 유효

// 키 저장/불러오기 (바이트 또는 PEM)
os.WriteFile("vk.pem", hybrid.EncodePEM(vk.Bytes()), 0o644)
vk, _ = hybrid.ParseVerifyingKey(pemBytes)
```

- **하이브리드**: PQC 알고리즘과 기존 알고리즘 중 하나만 안전해도 전체가 안전합니다.
- **암호 민첩성(crypto agility)**: 모든 키·암호문·서명에 알고리즘 정보가 담긴 헤더가 있어, 나중에 알고리즘을 추가해도 저장된 데이터가 깨지지 않습니다. 더 엄격한 정책이 필요하면 `KEMP256`, `KEMHigh`(ML-KEM-1024 + P-384)를 쓸 수 있습니다.
- **직접 구현한 암호 없음**: 표준 라이브러리의 `crypto/hpke`, `crypto/mlkem`, `crypto/mldsa`, `crypto/ed25519`만 조합합니다.
- 데이터 형식은 이 패키지 전용입니다 (서명 방식은 IETF composite 서명 초안의 아이디어를 따르지만 형식이 호환되지는 않습니다).

| 기본 설정 | 크기 |
|---|---|
| 암호화 키 | 1,222 바이트 |
| 암호문 오버헤드 | 1,144 바이트 |
| 검증 키 | 1,990 바이트 |
| 서명 | 3,379 바이트 |

## 실제 코드로 검증

오픈소스 프로젝트 10개로 검사 규칙을 다듬었습니다: caddy, vault, gitea(Go), jjwt(Java), jose, node-jsonwebtoken(JS/TS), pyjwt, paramiko(Python), h5bp server-configs-nginx, nginx-proxy.

- HIGH+MEDIUM 결과가 338건에서 201건으로 줄었고, 전에는 놓치던 사용처는 새로 찾습니다. 원래 결과의 43%가 테스트 코드였으며, 지금은 기본으로 제외합니다.
- 운영 코드에서 확인된 결과로는 RSA-OAEP·PKCS#1 v1.5 암호화, curve25519 키 합의, PQC 그룹 없이 TLS 1.2로 고정된 nginx 설정 등이 있습니다.
- nginx 설정에 대해 `pqc fix`가 만든 패치는 `git apply`로 그대로 적용됐습니다.
- `hybrid`의 파서와 `Open`, `Verify`, `Decapsulate`는 퍼징 테스트를 거쳤고, 조작된 암호문이나 서명이 통과한 경우는 없었습니다.

## 한계

- 패턴 분석(Go 이외 언어)은 오탐·미탐이 있을 수 있습니다. 결과는 **전환 대상 목록(인벤토리)의 출발점**으로 쓰세요.
- 바이너리, 컨테이너 이미지, HSM·클라우드 KMS 안의 키는 아직 검사하지 않습니다.
- 테스트 폴더는 기본으로 건너뛰므로, `tests/` 아래에 실제 키나 인증서가 있다면 `--include-tests`를 주어야 찾습니다.

## 로드맵

1. ✅ 진단 (`scan`, `tls`)
2. ✅ PQC TLS 프록시 (`proxy`)
3. ✅ 하이브리드 PQC 라이브러리 (`hybrid`, `pqctls`)
4. ✅ 자동 수정 (`fix`: Go TLS 설정, GODEBUG, nginx, sshd)
5. ✅ SARIF 출력, GitHub Action, KpqC 안내
6. ✅ Homebrew, Docker 이미지, 릴리스 자동화
7. ⬜ AST 분석 언어 확대(Java, Python), 컨테이너 이미지 검사

## 라이선스

Apache License 2.0. [LICENSE](LICENSE)를 참고하세요.
