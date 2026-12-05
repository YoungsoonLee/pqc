package modern

import (
	"crypto/mlkem"
	"crypto/tls"
)

func Key() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }

func Server() *tls.Config {
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	return cfg
}
