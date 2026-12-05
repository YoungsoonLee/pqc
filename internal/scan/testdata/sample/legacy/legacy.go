package legacy

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

func Encrypt(pub *rsa.PublicKey, msg []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
}

func Keys() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = k
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = e
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_ = x
}

func Server() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MaxVersion:       tls.VersionTLS12,
	}
}
