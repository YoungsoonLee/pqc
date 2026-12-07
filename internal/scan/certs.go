package scan

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// Per NIST IR 8547 (draft), 112-bit classical public-key algorithms are
// deprecated after 2030 and all quantum-vulnerable ones are disallowed after 2035.
var (
	nistDeprecate = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	nistDisallow  = time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC)
)

var certExts = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true,
	".key": true, ".pub": true, ".p8": true,
}

func certCandidate(name string) bool {
	switch strings.ToLower(name) {
	case "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa", "authorized_keys", "known_hosts":
		return true
	}
	return certExts[strings.ToLower(filepath.Ext(name))]
}

// scanCertFile inventories certificates and keys in PEM/DER/OpenSSH files.
// Key material is never copied into findings.
func scanCertFile(path, display string) ([]finding.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return inspectCertData(data, display), nil
}

func inspectCertData(data []byte, display string) []finding.Finding {
	var out []finding.Finding
	rest := data
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		switch block.Type {
		case "CERTIFICATE":
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, CertFinding(cert, display, "", "cert"))
			} else {
				out = append(out, finding.Finding{
					Severity: finding.Info, Category: finding.Certificate, Algorithm: "unknown",
					File: display, Message: "Certificate could not be parsed: " + err.Error(), Source: "cert",
				})
			}
		case "PRIVATE KEY":
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				out = append(out, keyFinding(describeKey(k), display, true))
			} else {
				out = append(out, keyFinding(keyAlgoFromDER(block.Bytes, true), display, true))
			}
		case "RSA PRIVATE KEY":
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				out = append(out, keyFinding(describeKey(k), display, true))
			} else {
				out = append(out, keyFinding("RSA", display, true))
			}
		case "EC PRIVATE KEY":
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				out = append(out, keyFinding(describeKey(k), display, true))
			} else {
				out = append(out, keyFinding("ECDSA", display, true))
			}
		case "DSA PRIVATE KEY":
			out = append(out, keyFinding("DSA", display, true))
		case "OPENSSH PRIVATE KEY":
			out = append(out, keyFinding(sshKeyType(block.Bytes), display, true))
		case "PUBLIC KEY":
			if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
				out = append(out, keyFinding(describeKey(k), display, false))
			} else {
				out = append(out, keyFinding(keyAlgoFromDER(block.Bytes, false), display, false))
			}
		case "RSA PUBLIC KEY":
			out = append(out, keyFinding("RSA", display, false))
		case "PQC HYBRID DECRYPTION KEY", "PQC HYBRID SIGNING KEY":
			out = append(out, keyFinding("ML-KEM/ML-DSA hybrid", display, true))
		case "PQC HYBRID ENCRYPTION KEY", "PQC HYBRID VERIFYING KEY":
			out = append(out, keyFinding("ML-KEM/ML-DSA hybrid", display, false))
		case "ENCRYPTED PRIVATE KEY":
			out = append(out, finding.Finding{
				Severity: finding.Info, Category: finding.PrivateKey, Algorithm: "unknown (encrypted)",
				File: display, Message: "Encrypted private key: algorithm cannot be determined. Check it manually.", Source: "cert",
			})
		}
	}
	if sawPEM {
		return out
	}

	// DER certificate?
	if cert, err := x509.ParseCertificate(data); err == nil {
		return []finding.Finding{CertFinding(cert, display, "", "cert")}
	}
	// OpenSSH public key lines (authorized_keys, *.pub, known_hosts).
	for i, line := range strings.Split(string(data), "\n") {
		for _, f := range strings.Fields(line) {
			var algo string
			switch {
			case f == "ssh-rsa":
				algo = "RSA"
			case f == "ssh-dss":
				algo = "DSA"
			case strings.HasPrefix(f, "ecdsa-sha2-"):
				algo = "ECDSA"
			case f == "ssh-ed25519":
				algo = "Ed25519"
			default:
				continue
			}
			kf := keyFinding(algo, display, false)
			kf.Line = i + 1
			kf.Category = finding.SSHConfig
			out = append(out, kf)
			break
		}
	}
	return out
}

func sshKeyType(b []byte) string {
	switch {
	case bytes.Contains(b, []byte("ssh-rsa")):
		return "RSA"
	case bytes.Contains(b, []byte("ssh-ed25519")):
		return "Ed25519"
	case bytes.Contains(b, []byte("ecdsa-sha2-")):
		return "ECDSA"
	case bytes.Contains(b, []byte("ssh-dss")):
		return "DSA"
	}
	return "unknown (OpenSSH)"
}

func describeKey(k any) string {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PrivateKey:
		return "ECDSA " + k.Curve.Params().Name
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PrivateKey, ed25519.PublicKey:
		return "Ed25519"
	case *dsa.PrivateKey, *dsa.PublicKey:
		return "DSA"
	case *ecdh.PrivateKey:
		return "ECDH " + fmt.Sprint(k.Curve())
	case *ecdh.PublicKey:
		return "ECDH " + fmt.Sprint(k.Curve())
	}
	name := fmt.Sprintf("%T", k)
	if strings.Contains(strings.ToLower(name), "mldsa") {
		return "ML-DSA"
	}
	if strings.Contains(strings.ToLower(name), "mlkem") {
		return "ML-KEM"
	}
	if strings.Contains(strings.ToLower(name), "ecdh") {
		return "ECDH"
	}
	return name
}

func isPQCAlgo(algo string) bool {
	a := strings.ToUpper(algo)
	return strings.Contains(a, "ML-DSA") || strings.Contains(a, "ML-KEM") || strings.Contains(a, "SLH-DSA")
}

func keyFinding(algo, display string, private bool) finding.Finding {
	f := finding.Finding{Algorithm: algo, File: display, Source: "cert", Category: finding.PrivateKey}
	what := "Public key"
	if private {
		what = "Private key"
	}
	switch {
	case isPQCAlgo(algo):
		f.Severity, f.Category = finding.OK, finding.PQC
		f.Message = what + ": quantum-resistant algorithm."
	case strings.HasPrefix(algo, "unknown"):
		f.Severity = finding.Info
		f.Message = what + ": algorithm cannot be determined."
	default:
		f.Severity = finding.Medium
		f.Message = fmt.Sprintf("%s (%s): not quantum-resistant.", what, algo)
		f.Fix = fixKeyGen
	}
	if private {
		f.Message += " A private key file is in the source tree; make sure that is intended."
	}
	return f
}

// CertFinding classifies one X.509 certificate. It is shared with the TLS probe.
func CertFinding(cert *x509.Certificate, file, target, source string) finding.Finding {
	algo := certKeyDesc(cert)
	subject := cert.Subject.CommonName
	if subject == "" && len(cert.DNSNames) > 0 {
		subject = cert.DNSNames[0]
	}
	if subject == "" {
		subject = cert.Subject.String()
	}
	f := finding.Finding{
		Category: finding.Certificate, Algorithm: algo, File: file, Target: target, Source: source,
		Snippet: fmt.Sprintf("subject=%q expires=%s sig=%s", subject, cert.NotAfter.Format("2006-01-02"), cert.SignatureAlgorithm),
	}
	if isPQCAlgo(algo) {
		f.Severity, f.Category = finding.OK, finding.PQC
		f.Message = "Certificate uses a quantum-resistant signature (ML-DSA)."
		return f
	}
	if strings.HasPrefix(algo, "unknown") {
		f.Severity = finding.Info
		f.Message = "Certificate public key algorithm is not recognized (" + algo + "). Check it manually."
		return f
	}
	if cert.NotAfter.Before(time.Now()) {
		f.Severity = finding.Low
		f.Message = fmt.Sprintf("Certificate public key %s: not quantum-resistant, but the certificate already expired (likely a test fixture or leftover).", algo)
		f.Fix = "Remove the certificate if it is unused."
		return f
	}
	f.Severity = finding.Medium
	f.Fix = fixCert
	f.Message = fmt.Sprintf("Certificate public key %s: not quantum-resistant.", algo)
	switch {
	case cert.NotAfter.After(nistDisallow):
		f.Severity = finding.High
		f.Message += " Expires after 2035, when NIST IR 8547 (draft) disallows quantum-vulnerable algorithms."
	case cert.NotAfter.After(nistDeprecate):
		f.Message += " Expires after 2030, when NIST IR 8547 (draft) deprecates 112-bit-strength algorithms."
	}
	return f
}

func certKeyDesc(cert *x509.Certificate) string {
	switch cert.PublicKeyAlgorithm {
	case x509.MLDSA:
		return "ML-DSA"
	case x509.RSA, x509.ECDSA, x509.Ed25519, x509.DSA:
		if cert.PublicKey != nil {
			return describeKey(cert.PublicKey)
		}
	}
	// crypto/x509 does not parse every key type (e.g. RSA-PSS, Ed448, X25519);
	// name it from the SubjectPublicKeyInfo algorithm OID instead.
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
		return oidName(spki.Algorithm.Algorithm)
	}
	return "unknown"
}

// Public-key algorithm OIDs that crypto/x509 may not parse.
var keyOIDs = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.113549.1.1.10":   "RSA-PSS",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

func oidName(oid asn1.ObjectIdentifier) string {
	if n, ok := keyOIDs[oid.String()]; ok {
		return n
	}
	return "unknown (OID " + oid.String() + ")"
}

// keyAlgoFromDER names the algorithm of a PKCS#8 private key or PKIX public
// key that crypto/x509 could not parse.
func keyAlgoFromDER(der []byte, private bool) string {
	if private {
		var pk struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}
		if _, err := asn1.Unmarshal(der, &pk); err == nil {
			return oidName(pk.Algorithm.Algorithm)
		}
		return "unknown"
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err == nil {
		return oidName(spki.Algorithm.Algorithm)
	}
	return "unknown"
}
