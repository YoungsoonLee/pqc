package scan

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// pattern is a line-based heuristic for languages and config files that we do
// not parse. It is less precise than the Go AST scanner: its results are a
// starting point for an inventory, not proof.
type pattern struct {
	re *regexp.Regexp
	// unless: if the same line also matches this, it is already fine.
	unless *regexp.Regexp
	// files limits the pattern to these extensions or base names (lowercase).
	files []string
	rule
}

var (
	codeFiles   = []string{".java", ".kt", ".scala", ".groovy", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cs", ".rb", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".swift", ".sh", ".bash", ".zsh", ".ps1"}
	configFiles = []string{".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".env", ".json", "dockerfile", "makefile", ".sh", ".bash", ".zsh"}
	nginxFiles  = []string{".conf", "nginx.conf"}
	jsFiles     = []string{".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
	jvmFiles    = []string{".java", ".kt", ".scala", ".groovy"}
	sshdFiles   = []string{"sshd_config", "ssh_config", ".conf"}
)

func p(re string, files []string, r rule) pattern {
	return pattern{re: regexp.MustCompile(re), files: files, rule: r}
}

func pu(re, unless string, files []string, r rule) pattern {
	pt := p(re, files, r)
	pt.unless = regexp.MustCompile(unless)
	return pt
}

var patterns = []pattern{
	// ---- Java / Kotlin (JCA) ----
	p(`KeyPairGenerator\.getInstance\(\s*"(RSA|RSASSA-PSS)"`, codeFiles, rsaGen),
	p(`KeyPairGenerator\.getInstance\(\s*"(EC|ECDSA)"`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "ECC", "Elliptic-curve key generation.", fixKeyGen}),
	p(`KeyPairGenerator\.getInstance\(\s*"(DH|DiffieHellman|XDH|X25519|X448)"`, codeFiles, withAlgo(ecdhKX, "DH/XDH")),
	p(`Cipher\.getInstance\(\s*"RSA`, codeFiles, rsaEnc),
	p(`KeyAgreement\.getInstance\(\s*"(ECDH|DH|XDH|X25519|X448)"`, codeFiles, withAlgo(ecdhKX, "ECDH/DH")),
	p(`Signature\.getInstance\(\s*"[A-Za-z0-9]*with(RSA|RSA/PSS)`, codeFiles, rsaSig),
	p(`Signature\.getInstance\(\s*"[A-Za-z0-9]*with(ECDSA|DSA)`, codeFiles, ecSig),
	p(`Signature\.getInstance\(\s*"(Ed25519|EdDSA|Ed448)"`, codeFiles, edSig),
	// JCA algorithm names are unambiguous even when passed through variables
	// or helper classes, so the string literals themselves are reported.
	p(`"RSA/(ECB|NONE)/`, jvmFiles, rsaEnc),
	p(`"[A-Za-z0-9-]+with(RSA|RSAandMGF1)(/PSS)?"|"RSASSA-PSS"`, jvmFiles, rsaSig),
	p(`"[A-Za-z0-9-]+withECDSA"`, jvmFiles, ecSig),
	// Only the JCA algorithm names: "X25519"/"Ed25519" alone are also curve
	// identifiers (e.g. JWK "crv") and would be reported once per constant.
	p(`"XDH"`, jvmFiles, withAlgo(ecdhKX, "XDH")),
	p(`"EdDSA"`, jvmFiles, edSig),

	// ---- Python (cryptography / PyCryptodome) ----
	p(`\brsa\.generate_private_key\(`, codeFiles, rsaGen),
	p(`\bec\.generate_private_key\(`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "ECC", "Elliptic-curve key generation.", fixKeyGen}),
	p(`\bX(25519|448)PrivateKey\.(generate|from_private_bytes)\(`, codeFiles, withAlgo(ecdhKX, "X25519/X448")),
	p(`\bec\.ECDH\(\)`, codeFiles, ecdhKX),
	p(`\bdh\.generate_parameters\(`, codeFiles, withAlgo(ecdhKX, "DH")),
	p(`\bpadding\.OAEP\(`, codeFiles, rsaEnc),
	p(`\bEd(25519|448)PrivateKey\.(generate|from_private_bytes)\(`, codeFiles, edSig),
	p(`\bec\.ECDSA\(`, codeFiles, ecSig),
	p(`\bpadding\.PSS\(`, codeFiles, rsaSig),
	p(`\bpadding\.PKCS1v15\(`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "RSA", "RSA with PKCS#1 v1.5 padding (signature or encryption).", fixKeyGen}),
	p(`from\s+Crypto(dome)?\.PublicKey\s+import\s+.*\bRSA\b`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "RSA", "PyCryptodome RSA in use.", fixKeyGen}),
	p(`from\s+Crypto(dome)?\.PublicKey\s+import\s+.*\b(ECC|DSA)\b`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "ECC/DSA", "PyCryptodome ECC/DSA in use.", fixKeyGen}),
	p(`\bPKCS1_OAEP\.new\(|\bPKCS1_v1_5\.new\(`, codeFiles, rsaEnc),

	// ---- Node.js ----
	p(`generateKeyPair(Sync)?\(\s*['"](rsa|rsa-pss)['"]`, codeFiles, rsaGen),
	p(`generateKeyPair(Sync)?\(\s*['"](ec|ed25519|ed448|dsa)['"]`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "ECC/EdDSA/DSA", "Elliptic-curve/DSA key generation.", fixKeyGen}),
	p(`generateKeyPair(Sync)?\(\s*['"](x25519|x448|dh)['"]`, codeFiles, withAlgo(ecdhKX, "X25519/DH")),
	p(`\bcrypto\.(publicEncrypt|privateDecrypt)\(`, codeFiles, rsaEnc),
	p(`\bcreateECDH\(|\bcreateDiffieHellman\(|\bdiffieHellman\(`, codeFiles, withAlgo(ecdhKX, "ECDH/DH")),

	// ---- WebCrypto (browsers, Deno, Node) ----
	p(`name:\s*['"]RSA-OAEP['"]`, jsFiles, rsaEnc),
	p(`name:\s*['"](ECDH|X25519|X448)['"]`, jsFiles, withAlgo(ecdhKX, "ECDH/X25519 (WebCrypto)")),
	p(`name:\s*['"](RSASSA-PKCS1-v1_5|RSA-PSS)['"]`, jsFiles, rsaSig),
	p(`name:\s*['"]ECDSA['"]`, jsFiles, ecSig),
	p(`name:\s*['"](Ed25519|Ed448)['"]`, jsFiles, edSig),

	// ---- .NET ----
	p(`\b(RSA\.Create|RSACryptoServiceProvider|RSACng)\b`, codeFiles, rule{finding.Medium, finding.KeyGeneration, "RSA", ".NET RSA in use.", fixKeyGen}),
	p(`\b(ECDiffieHellman(Cng)?\.Create|ECDiffieHellmanCng)\b`, codeFiles, withAlgo(ecdhKX, "ECDH")),
	p(`\b(ECDsa\.Create|ECDsaCng)\b`, codeFiles, ecSig),

	// ---- OpenSSL / ssh-keygen command lines (scripts, Dockerfiles, Makefiles) ----
	p(`\bopenssl\s+(genrsa|rsautl)\b|\bopenssl\s+.*-newkey\s+rsa`, append(codeFiles, configFiles...), rule{finding.Medium, finding.KeyGeneration, "RSA", "RSA key/certificate generated with OpenSSL.", fixKeyGen}),
	p(`\bopenssl\s+(ecparam|genpkey\s+.*-algorithm\s+(EC|ED25519|X25519))`, append(codeFiles, configFiles...), rule{finding.Medium, finding.KeyGeneration, "ECC", "Elliptic-curve key generated with OpenSSL.", fixKeyGen}),
	p(`\bssh-keygen\b.*-t\s+(rsa|dsa|ecdsa|ed25519)\b`, append(codeFiles, configFiles...), rule{finding.Medium, finding.SSHConfig, "SSH key", "SSH key generation (RSA/ECDSA/Ed25519): not quantum-resistant.", "OpenSSH has no standard PQC signature keys yet: keep a key inventory and prefer the mlkem768x25519-sha256 KEX."}),

	// ---- Go runtime switch in env / Docker / k8s ----
	p(`tlsmlkem\s*=\s*0`, append(codeFiles, configFiles...), rule{finding.High, finding.TLSConfig, "TLS (PQC disabled)", "GODEBUG tlsmlkem=0: the PQC hybrid key exchange in Go TLS is disabled.", fixGODEBUG}),

	// ---- nginx ----
	pu(`^\s*ssl_ecdh_curve\s+[^;]+;`, `(?i)mlkem|\bauto\b`, nginxFiles, rule{finding.High, finding.TLSConfig, "TLS groups", "nginx ssl_ecdh_curve has no PQC hybrid group.", "With OpenSSL 3.5+, put X25519MLKEM768 first, e.g. `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`."}),
	pu(`^\s*ssl_protocols\s+[^;]+;`, `TLSv1\.3`, nginxFiles, rule{finding.High, finding.TLSConfig, "TLS version", "nginx ssl_protocols lacks TLSv1.3, so PQC key exchange cannot be used.", fixTLSVer}),

	// ---- OpenSSH ----
	pu(`^\s*KexAlgorithms\s+[^+\-^\s]\S*`, `(?i)mlkem|sntrup`, sshdFiles, rule{finding.High, finding.SSHConfig, "SSH KEX", "SSH KexAlgorithms has no PQC hybrid KEX (HNDL risk).", "With OpenSSH 9.9+, put a PQC KEX first, e.g. `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`."}),
}

// matchesFile reports whether a pattern applies to the given file.
func matchesFile(files []string, base, ext string) bool {
	for _, f := range files {
		if f == ext || f == base {
			return true
		}
	}
	return false
}

// patternCandidate reports whether any pattern could apply to this file name.
func patternCandidate(name string) bool {
	base, ext := strings.ToLower(name), strings.ToLower(filepath.Ext(name))
	for _, pt := range patterns {
		if matchesFile(pt.files, base, ext) {
			return true
		}
	}
	return false
}

// scanPatterns applies line-based patterns to one text file.
func scanPatterns(path, display string) ([]finding.Finding, error) {
	name := filepath.Base(path)
	base, ext := strings.ToLower(name), strings.ToLower(filepath.Ext(name))
	var active []pattern
	for _, pt := range patterns {
		if matchesFile(pt.files, base, ext) {
			active = append(active, pt)
		}
	}
	if len(active) == 0 {
		return nil, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []finding.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		seen := map[string]bool{} // several patterns can match one line
		for _, pt := range active {
			if !pt.re.MatchString(text) {
				continue
			}
			if pt.unless != nil && pt.unless.MatchString(text) {
				continue
			}
			key := string(pt.cat) + "/" + pt.algo
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, finding.Finding{
				Severity: pt.sev, Category: pt.cat, Algorithm: pt.algo,
				File: display, Line: line, Snippet: trimSnippet(text),
				Message: pt.msg, Fix: pt.fix, Source: "pattern",
			})
		}
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	return downgradeHybrid(out, path)
}

// pqcMarker finds post-quantum algorithm names in source code.
var pqcMarker = regexp.MustCompile(`(?i)ml[-_]?kem|kyber|ml[-_]?dsa|dilithium|slh[-_]?dsa|sphincs|mlkem768x25519|sntrup761`)

// downgradeHybrid lowers classical findings in a file that also uses a
// post-quantum algorithm: such files usually implement a hybrid scheme
// (e.g. paramiko's mlkem768x25519 key exchange). Config files are excluded,
// because there the PQC name may sit next to an unrelated classical setting.
func downgradeHybrid(fs []finding.Finding, path string) ([]finding.Finding, error) {
	if len(fs) == 0 || !matchesFile(codeFiles, strings.ToLower(filepath.Base(path)), strings.ToLower(filepath.Ext(path))) {
		return fs, nil
	}
	data, err := os.ReadFile(path)
	if err != nil || !pqcMarker.Match(data) {
		return fs, nil
	}
	for i, f := range fs {
		switch f.Category {
		case finding.Signature, finding.KeyExchange, finding.Encryption, finding.KeyGeneration:
			if f.Severity > finding.Info {
				fs[i].Severity = finding.Info
				fs[i].Message += " The same file uses a post-quantum algorithm, so this is likely a hybrid construction."
				fs[i].Fix = ""
			}
		}
	}
	return fs, nil
}

func trimSnippet(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 160 {
		return string(r[:157]) + "..."
	}
	return s
}
