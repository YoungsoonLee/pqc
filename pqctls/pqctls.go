// Package pqctls turns on post-quantum hybrid key exchange for crypto/tls in
// one line.
//
// Go 1.24+ already offers X25519MLKEM768 by default, but many programs disable
// it without noticing: by setting CurvePreferences to a classical list, by
// capping MaxVersion at TLS 1.2, or with GODEBUG=tlsmlkem=0. Config fixes the
// first two on any existing configuration:
//
//	srv := &http.Server{TLSConfig: pqctls.Config(myTLSConfig)}
//
// and ConnectionIsPQC tells you whether a given connection actually used it.
package pqctls

import (
	"crypto/tls"
	"slices"
)

// Groups are the hybrid post-quantum key exchange groups, most preferred first.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// classical fallbacks, in Go's default order.
var classical = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// IsPQC reports whether a negotiated key exchange group is quantum-resistant.
func IsPQC(id tls.CurveID) bool {
	return slices.Contains(Groups, id) || id == tls.MLKEM1024
}

// ConnectionIsPQC reports whether a completed handshake used a quantum-resistant key exchange.
func ConnectionIsPQC(st tls.ConnectionState) bool { return IsPQC(st.CurveID) }

// Config returns a copy of base (nil means a new config) that prefers the
// hybrid PQC groups while still accepting classical clients:
//
//   - PQC groups are placed first in CurvePreferences. If base has no
//     CurvePreferences, Go's defaults are spelled out so the order is explicit.
//   - A MaxVersion below TLS 1.3 is removed, because PQC needs TLS 1.3.
//
// Everything else in base is kept.
func Config(base *tls.Config) *tls.Config {
	cfg := clone(base)
	prefs := cfg.CurvePreferences
	if len(prefs) == 0 {
		prefs = classical
	}
	out := slices.Clone(Groups)
	for _, id := range prefs {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	cfg.CurvePreferences = out
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		cfg.MaxVersion = 0
	}
	return cfg
}

// Strict returns a copy of base that only allows TLS 1.3 with a hybrid PQC
// key exchange. Clients without PQC support cannot connect.
func Strict(base *tls.Config) *tls.Config {
	cfg := clone(base)
	cfg.CurvePreferences = slices.Clone(Groups)
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = 0
	return cfg
}

func clone(base *tls.Config) *tls.Config {
	if base == nil {
		return &tls.Config{}
	}
	return base.Clone()
}
