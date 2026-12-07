package fix

import (
	"path/filepath"
	"regexp"
	"strings"
)

// lineRule rewrites one matching line. re must have exactly one capture
// group; text is inserted at the start (or end, if atEnd) of that group.
type lineRule struct {
	name    string
	re      *regexp.Regexp
	skip    *regexp.Regexp // if the line also matches skip, it is already fine
	files   func(base, ext string) bool
	insert  string
	atEnd   bool
	message string
	caution string
}

var (
	nginxFiles = func(base, ext string) bool { return ext == ".conf" || base == "nginx.conf" }
	sshFiles   = func(base, ext string) bool { return base == "sshd_config" || base == "ssh_config" || ext == ".conf" }
)

var lineRules = []lineRule{
	{
		name:    "nginx-ecdh-curve",
		re:      regexp.MustCompile(`^\s*ssl_ecdh_curve\s+([^;]+);`),
		skip:    regexp.MustCompile(`(?i)mlkem|\bauto\b`),
		files:   nginxFiles,
		insert:  "X25519MLKEM768:",
		message: "put X25519MLKEM768 first in nginx ssl_ecdh_curve",
		caution: "nginx must be linked with OpenSSL 3.5+ (or BoringSSL/AWS-LC with ML-KEM), otherwise it will not start. Run `nginx -t` before reloading.",
	},
	{
		name:    "nginx-ssl-protocols",
		re:      regexp.MustCompile(`^\s*ssl_protocols\s+([^;]*?)\s*;`),
		skip:    regexp.MustCompile(`TLSv1\.3`),
		files:   nginxFiles,
		insert:  " TLSv1.3",
		atEnd:   true,
		message: "enable TLSv1.3 in nginx ssl_protocols",
		caution: "Requires OpenSSL 1.1.1+. Run `nginx -t` before reloading.",
	},
	{
		name: "ssh-kex",
		// Lists starting with +, - or ^ modify the default list, which already
		// contains PQC KEX in current OpenSSH; leave those alone.
		re:      regexp.MustCompile(`^\s*KexAlgorithms\s+([^+\-^\s]\S*)`),
		skip:    regexp.MustCompile(`(?i)mlkem|sntrup`),
		files:   sshFiles,
		insert:  "mlkem768x25519-sha256,sntrup761x25519-sha512,",
		message: "put PQC hybrid key exchange first in OpenSSH KexAlgorithms",
		caution: "mlkem768x25519-sha256 needs OpenSSH 9.9+ and sntrup761x25519-sha512 needs 8.5+; sshd refuses to start with an unknown algorithm. Run `sshd -t` and keep an open session while reloading.",
	},
}

// tlsmlkem=0 disables PQC in Go's crypto/tls wherever it appears: go.mod
// godebug lines, //go:debug directives, GODEBUG in Dockerfiles, env files, YAML.
var godebugOff = regexp.MustCompile(`tlsmlkem\s*=\s*(0)\b`)

func textEdits(name string, src []byte) []Edit {
	base, ext := strings.ToLower(name), strings.ToLower(filepath.Ext(name))
	var rules []lineRule
	for _, r := range lineRules {
		if r.files(base, ext) {
			rules = append(rules, r)
		}
	}
	hasGodebug := strings.Contains(string(src), "tlsmlkem")
	if len(rules) == 0 && !hasGodebug {
		return nil
	}

	var edits []Edit
	off := 0
	for i, line := range strings.SplitAfter(string(src), "\n") {
		lineNo := i + 1
		for _, r := range rules {
			m := r.re.FindStringSubmatchIndex(line)
			if m == nil || r.skip.MatchString(line) {
				continue
			}
			at := m[2]
			if r.atEnd {
				at = m[3]
			}
			edits = append(edits, Edit{
				Start: off + at, End: off + at, New: r.insert, Line: lineNo,
				Rule: r.name, Message: r.message, Caution: r.caution,
			})
		}
		if hasGodebug {
			for _, m := range godebugOff.FindAllStringSubmatchIndex(line, -1) {
				edits = append(edits, Edit{
					Start: off + m[2], End: off + m[3], New: "1", Line: lineNo,
					Rule: "godebug-tlsmlkem", Message: "re-enable PQC key exchange in Go crypto/tls (tlsmlkem=1)",
				})
			}
		}
		off += len(line)
	}
	return edits
}
