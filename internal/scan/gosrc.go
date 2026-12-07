package scan

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// rule describes how one Go package (or one symbol in it) should be reported.
type rule struct {
	sev  finding.Severity
	cat  finding.Category
	algo string
	msg  string
	fix  string
}

// goPackage holds the default rule for a package plus per-symbol overrides.
// Symbols not listed in syms are ignored (types like rsa.PublicKey would only
// add noise); if a file imports the package but uses none of the listed
// symbols, the import itself is reported with def.
type goPackage struct {
	def  rule
	syms map[string]rule
}

func symRules(r rule, names ...string) map[string]rule {
	m := make(map[string]rule, len(names))
	for _, n := range names {
		m[n] = r
	}
	return m
}

func merge(ms ...map[string]rule) map[string]rule {
	out := map[string]rule{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

var (
	rsaEnc = rule{finding.High, finding.Encryption, "RSA", "RSA public-key encryption: ciphertext stored today can be decrypted by a future quantum computer (HNDL).", fixEncRSA}
	rsaSig = rule{finding.Medium, finding.Signature, "RSA", "RSA signature: forgeable by a quantum computer (Shor).", fixSig}
	rsaGen = rule{finding.Medium, finding.KeyGeneration, "RSA", "RSA key generation.", fixKeyGen}
	ecSig  = rule{finding.Medium, finding.Signature, "ECDSA", "ECDSA signature: forgeable by a quantum computer (Shor).", fixSig}
	edSig  = rule{finding.Medium, finding.Signature, "Ed25519", "Ed25519 signature: forgeable by a quantum computer (Shor).", fixSig}
	ecdhKX = rule{finding.High, finding.KeyExchange, "ECDH", "ECDH key exchange: traffic recorded today can be decrypted in the future (HNDL).", fixKEX}
	pqcOK  = rule{finding.OK, finding.PQC, "", "Quantum-resistant algorithm in use.", ""}
)

var (
	dsaRule  = rule{finding.High, finding.Signature, "DSA", "DSA: already deprecated and not quantum-resistant.", fixSig}
	eccRule  = rule{finding.Medium, finding.KeyGeneration, "ECC", "crypto/elliptic (elliptic curves) in use: not quantum-resistant.", fixKeyGen}
	naclRule = rule{finding.High, finding.Encryption, "X25519 (NaCl box)", "NaCl box (X25519-based public-key encryption): HNDL risk.", fixKEX}
)

func withAlgo(r rule, algo string) rule { r.algo = algo; return r }

var goPackages = map[string]goPackage{
	"crypto/rsa": {
		def: rule{finding.Medium, finding.KeyGeneration, "RSA", "crypto/rsa in use.", fixKeyGen},
		syms: merge(
			symRules(rsaEnc, "EncryptPKCS1v15", "EncryptOAEP", "EncryptOAEPWithOptions", "DecryptPKCS1v15", "DecryptOAEP", "DecryptPKCS1v15SessionKey"),
			symRules(rsaSig, "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS"),
			symRules(rsaGen, "GenerateKey", "GenerateMultiPrimeKey"),
		),
	},
	"crypto/ecdsa": {
		def:  ecSig,
		syms: symRules(ecSig, "GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1"),
	},
	"crypto/ed25519": {
		def:  edSig,
		syms: symRules(edSig, "GenerateKey", "NewKeyFromSeed", "Sign", "Verify", "VerifyWithOptions"),
	},
	"crypto/dsa": {
		def:  dsaRule,
		syms: symRules(dsaRule, "GenerateKey", "GenerateParameters", "Sign", "Verify"),
	},
	"crypto/ecdh": {
		def: ecdhKX,
		syms: merge(
			symRules(withAlgo(ecdhKX, "ECDH P-256"), "P256"),
			symRules(withAlgo(ecdhKX, "ECDH P-384"), "P384"),
			symRules(withAlgo(ecdhKX, "ECDH P-521"), "P521"),
			symRules(withAlgo(ecdhKX, "X25519"), "X25519"),
		),
	},
	"crypto/elliptic": {
		def:  eccRule,
		syms: symRules(eccRule, "P224", "P256", "P384", "P521", "GenerateKey", "Marshal", "Unmarshal", "MarshalCompressed", "UnmarshalCompressed"),
	},
	"golang.org/x/crypto/curve25519": {
		def:  withAlgo(ecdhKX, "X25519"),
		syms: symRules(withAlgo(ecdhKX, "X25519"), "X25519", "ScalarMult", "ScalarBaseMult"),
	},
	"golang.org/x/crypto/nacl/box": {
		def: naclRule,
		syms: symRules(naclRule, "Seal", "Open", "SealAnonymous", "OpenAnonymous", "GenerateKey",
			"Precompute", "SealAfterPrecomputation", "OpenAfterPrecomputation"),
	},
	"golang.org/x/crypto/ssh": {
		def: rule{finding.Medium, finding.SSHConfig, "SSH", "SSH in use: check the key exchange (KEX) and host/user key algorithms.",
			"Upgrade x/crypto/ssh and prefer the mlkem768x25519-sha256 (or sntrup761x25519-sha512) KEX. Host/user keys will eventually need PQC signatures."},
	},
	"golang.org/x/crypto/openpgp":             {def: rule{finding.Medium, finding.Encryption, "OpenPGP", "OpenPGP (RSA/ECC based) in use.", "Plan a move to an implementation supporting the OpenPGP PQC extension (ML-KEM + ML-DSA, draft-ietf-openpgp-pqc)."}},
	"github.com/ProtonMail/go-crypto/openpgp": {def: rule{finding.Medium, finding.Encryption, "OpenPGP", "OpenPGP (RSA/ECC based) in use.", "Check for a version/configuration that supports the OpenPGP PQC extension (ML-KEM + ML-DSA)."}},
	"crypto/des":  {def: rule{finding.Medium, finding.WeakClassical, "DES/3DES", "DES/3DES: weak even against classical attacks.", fixWeak}},
	"crypto/rc4":  {def: rule{finding.Medium, finding.WeakClassical, "RC4", "RC4: broken even against classical attacks.", fixWeak}},
	"crypto/md5":  {def: rule{finding.Low, finding.WeakClassical, "MD5", "MD5 in use.", fixHash}},
	"crypto/sha1": {def: rule{finding.Low, finding.WeakClassical, "SHA-1", "SHA-1 in use.", fixHash}},

	// Already quantum-resistant: reported as OK so the inventory is complete.
	"crypto/mlkem":                            {def: withAlgo(pqcOK, "ML-KEM")},
	"crypto/mldsa":                            {def: withAlgo(pqcOK, "ML-DSA")},
	"github.com/cloudflare/circl/kem/mlkem":   {def: withAlgo(pqcOK, "ML-KEM (circl)")},
	"github.com/cloudflare/circl/sign/mldsa":  {def: withAlgo(pqcOK, "ML-DSA (circl)")},
	"github.com/cloudflare/circl/sign/slhdsa": {def: withAlgo(pqcOK, "SLH-DSA (circl)")},
	"github.com/YoungsoonLee/pqc/hybrid":      {def: withAlgo(pqcOK, "Hybrid ML-KEM/ML-DSA (pqc/hybrid)")},
	"github.com/YoungsoonLee/pqc/pqctls":      {def: withAlgo(pqcOK, "TLS PQC hybrid (pqc/pqctls)")},
}

// scanGoFile reports crypto usage in one Go source file.
func scanGoFile(path, display string) ([]finding.Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	var out []finding.Finding
	add := func(pos token.Pos, r rule, snippet string) {
		out = append(out, finding.Finding{
			Severity: r.sev, Category: r.cat, Algorithm: r.algo,
			File: display, Line: fset.Position(pos).Line, Snippet: snippet,
			Message: r.msg, Fix: r.fix, Source: "go-ast",
		})
	}

	// //go:debug tlsmlkem=0 turns PQC TLS off for the whole program.
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:debug") && strings.Contains(c.Text, "tlsmlkem=0") {
				add(c.Pos(), rule{finding.High, finding.TLSConfig, "TLS (PQC disabled)", "//go:debug tlsmlkem=0: the TLS PQC hybrid key exchange is disabled.", fixGODEBUG}, c.Text)
			}
		}
	}

	// local import name -> import path, for the packages we track.
	local := map[string]string{}
	tlsName := ""
	type importInfo struct {
		pos  token.Pos
		used bool
	}
	imported := map[string]*importInfo{}
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if p == "crypto/tls" {
			tlsName = name
		}
		if _, ok := goPackages[p]; ok {
			local[name] = p
			imported[p] = &importInfo{pos: imp.Pos()}
		}
	}

	seen := map[string]bool{} // dedupe same symbol on same line
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			id, ok := n.X.(*ast.Ident)
			if !ok {
				return true
			}
			p, ok := local[id.Name]
			if !ok {
				return true
			}
			r, ok := goPackages[p].syms[n.Sel.Name]
			if !ok {
				return true
			}
			imported[p].used = true
			line := fset.Position(n.Pos()).Line
			key := p + "." + n.Sel.Name + ":" + strconv.Itoa(line)
			if !seen[key] {
				seen[key] = true
				add(n.Pos(), r, id.Name+"."+n.Sel.Name)
			}
		case *ast.KeyValueExpr:
			if tlsName == "" {
				return true
			}
			k, ok := n.Key.(*ast.Ident)
			if !ok {
				return true
			}
			out = append(out, checkTLSField(fset, display, tlsName, k.Name, n.Value)...)
		case *ast.AssignStmt:
			if tlsName == "" || len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, lhs := range n.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok {
					out = append(out, checkTLSField(fset, display, tlsName, sel.Sel.Name, n.Rhs[i])...)
				}
			}
		}
		return true
	})

	for p, info := range imported {
		if !info.used {
			pkg := goPackages[p]
			r := pkg.def
			// The package has known operations but none is called: the file
			// only refers to its types (e.g. a type switch over key types).
			if len(pkg.syms) > 0 && r.sev > finding.Low {
				r.sev = finding.Low
				r.msg = r.algo + " types are referenced (e.g. to handle such keys), but no key generation, " +
					"encryption, signing or key exchange call was found in this file."
				r.fix = "Usually nothing to change here. Where this code handles key types, make sure post-quantum keys can be added later."
			}
			add(info.pos, r, `import "`+p+`"`)
		}
	}

	// A file that uses a PQC package next to a classical one is most likely
	// already a hybrid construction (e.g. Ed25519 + ML-DSA): keep it in the
	// inventory, but do not ask for migration.
	hasPQC := false
	for p := range imported {
		// pqctls only configures TLS; it does not pair with other algorithms in the file.
		if goPackages[p].def.sev == finding.OK && p != "github.com/YoungsoonLee/pqc/pqctls" {
			hasPQC = true
		}
	}
	if hasPQC {
		for i, f := range out {
			switch f.Category {
			case finding.Signature, finding.KeyExchange, finding.Encryption, finding.KeyGeneration:
				if f.Severity > finding.Info {
					out[i].Severity = finding.Info
					out[i].Message += " Used in the same file as a PQC algorithm, so this is likely a hybrid construction."
					out[i].Fix = ""
				}
			}
		}
	}
	return out, nil
}

// checkTLSField inspects tls.Config fields that can disable PQC key exchange.
func checkTLSField(fset *token.FileSet, display, tlsName, field string, val ast.Expr) []finding.Finding {
	mk := func(algo, msg, fix, snippet string) []finding.Finding {
		return []finding.Finding{{
			Severity: finding.High, Category: finding.TLSConfig, Algorithm: algo,
			File: display, Line: fset.Position(val.Pos()).Line, Snippet: snippet,
			Message: msg, Fix: fix, Source: "go-ast",
		}}
	}
	switch field {
	case "CurvePreferences":
		lit, ok := val.(*ast.CompositeLit)
		if !ok {
			return nil // computed elsewhere; can't tell statically
		}
		var names []string
		for _, e := range lit.Elts {
			if sel, ok := e.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == tlsName {
					names = append(names, sel.Sel.Name)
					if strings.Contains(sel.Sel.Name, "MLKEM") {
						return nil
					}
				}
			}
		}
		return mk("TLS groups", "tls.Config.CurvePreferences has no PQC hybrid group, so quantum-resistant key exchange is disabled.",
			fixTLSCurves, "CurvePreferences: ["+strings.Join(names, ", ")+"]")
	case "MaxVersion":
		sel, ok := val.(*ast.SelectorExpr)
		if !ok {
			return nil
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == tlsName {
			switch sel.Sel.Name {
			case "VersionTLS10", "VersionTLS11", "VersionTLS12", "VersionSSL30":
				return mk("TLS version", "tls.Config.MaxVersion is below TLS 1.3, so the PQC hybrid key exchange cannot be used.",
					fixTLSVer, "MaxVersion: "+tlsName+"."+sel.Sel.Name)
			}
		}
	}
	return nil
}

var (
	goDirective  = regexp.MustCompile(`^go\s+(\d+)\.(\d+)`)
	godebugMLKEM = regexp.MustCompile(`tlsmlkem\s*=\s*0`)
)

// scanGoMod checks the Go version (PQC TLS is default since 1.24) and godebug settings.
func scanGoMod(path, display string) ([]finding.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []finding.Finding
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if m := goDirective.FindStringSubmatch(text); m != nil {
			major, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			if major == 1 && minor < 24 {
				out = append(out, finding.Finding{
					Severity: finding.High, Category: finding.Toolchain, Algorithm: "Go " + m[1] + "." + m[2],
					File: display, Line: line, Snippet: text,
					Message: "Go older than 1.24: crypto/tls does not enable the PQC hybrid key exchange by default.",
					Fix:     fixGoVersion, Source: "go-mod",
				})
			}
		}
		if strings.HasPrefix(text, "godebug") && godebugMLKEM.MatchString(text) {
			out = append(out, finding.Finding{
				Severity: finding.High, Category: finding.TLSConfig, Algorithm: "TLS (PQC disabled)",
				File: display, Line: line, Snippet: text,
				Message: "godebug tlsmlkem=0: the TLS PQC hybrid key exchange is disabled.",
				Fix:     fixGODEBUG, Source: "go-mod",
			})
		}
	}
	return out, sc.Err()
}
