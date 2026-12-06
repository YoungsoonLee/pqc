package modern

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
)

func Key() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }

// Hybrid: X25519 next to ML-KEM must not be asked to migrate.
func Classical() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

func Server() *tls.Config {
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	return cfg
}
