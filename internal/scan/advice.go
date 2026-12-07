package scan

import "github.com/YoungsoonLee/pqc/internal/finding"

// Shared remediation text, so every scanner gives the same advice.
const (
	fixKEX = "Move key exchange/encryption to hybrid ML-KEM (FIPS 203). " +
		"For TLS, keep the Go 1.24+ default (X25519MLKEM768) or put `pqc proxy` in front. " +
		"If you need a KEM directly, use github.com/YoungsoonLee/pqc/hybrid (X25519 + ML-KEM-768)."
	fixEncRSA = "Replace RSA public-key encryption with KEM+DEM: encapsulate a key with (hybrid) ML-KEM and encrypt the data " +
		"with AES-256-GCM, e.g. HPKE or github.com/YoungsoonLee/pqc/hybrid Seal/Open."
	fixSig = "Plan a move to ML-DSA (FIPS 204, crypto/mldsa) or SLH-DSA (FIPS 205). " +
		"If interoperability prevents a direct switch, use a hybrid (composite) signature: classical + ML-DSA, " +
		"e.g. github.com/YoungsoonLee/pqc/hybrid Sign/Verify."
	fixKeyGen = "Check what this key is used for (key exchange/encryption vs. signatures) and plan a move to ML-KEM or ML-DSA accordingly."
	fixCert   = "Public CAs and browsers do not issue/accept ML-DSA certificates yet. For now keep an inventory, " +
		"keep lifetimes short (expire before 2030), and pilot ML-DSA in internal PKI first."
	fixTLSCurves = "Put tls.X25519MLKEM768 first in CurvePreferences, or remove CurvePreferences to use the Go default (which includes the PQC hybrid)."
	fixTLSVer    = "Hybrid PQC key exchange only works with TLS 1.3. Enable TLS 1.3."
	fixWeak      = "Broken even without quantum computers. Replace with AES-256-GCM / SHA-256 or better."
	fixHash      = "If used for security (signatures, integrity, passwords) replace with SHA-256 or better. Ignore for non-security checksums."
	fixGoVersion = "Upgrade to Go 1.24+; crypto/tls then uses the X25519MLKEM768 hybrid key exchange by default."
	fixGODEBUG   = "Remove tlsmlkem=0. It disables the PQC hybrid key exchange in Go's crypto/tls."
)

// KpqC: the Korean post-quantum cryptography competition selected these
// algorithms in January 2025. They are offered as extra advice for systems
// that follow Korean national cryptography rules (pqc scan --kpqc).
const (
	kpqcKEM = "Korea (KpqC): SMAUG-T and NTRU+ are the KpqC-selected KEMs. If your system must follow Korean national cryptography rules, check the current NIS guidance for approved algorithms. See https://github.com/YoungsoonLee/pqc/blob/main/docs/kpqc.md"
	kpqcSig = "Korea (KpqC): HAETAE and AIMer are the KpqC-selected signature schemes. If your system must follow Korean national cryptography rules, check the current NIS guidance for approved algorithms. See https://github.com/YoungsoonLee/pqc/blob/main/docs/kpqc.md"
)

// AddKpqCAdvice appends the Korean (KpqC) alternatives to the remediation
// advice of findings where a KEM or signature algorithm has to be replaced.
func AddKpqCAdvice(fs []finding.Finding) {
	for i, f := range fs {
		if f.Severity <= finding.Info {
			continue
		}
		var note string
		switch f.Category {
		case finding.KeyExchange, finding.Encryption:
			note = kpqcKEM
		case finding.Signature, finding.Certificate:
			note = kpqcSig
		case finding.KeyGeneration, finding.PrivateKey:
			note = kpqcKEM + " " + kpqcSig
		default:
			continue
		}
		if fs[i].Fix != "" {
			fs[i].Fix += " "
		}
		fs[i].Fix += note
	}
}
