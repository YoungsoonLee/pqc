package pqctls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/YoungsoonLee/pqc/pqctls"
)

func cert(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// handshake connects client to server over an in-memory pipe.
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	errc := make(chan error, 1)
	go func() { errc <- tls.Server(c1, server).Handshake() }()
	cc := tls.Client(c2, client)
	err := cc.Handshake()
	if err != nil {
		c2.Close()
		<-errc
		return tls.ConnectionState{}, err
	}
	if err := <-errc; err != nil {
		return tls.ConnectionState{}, err
	}
	return cc.ConnectionState(), nil
}

func TestConfigRepairsClassicalConfig(t *testing.T) {
	legacy := &tls.Config{
		Certificates:     []tls.Certificate{cert(t)},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
		MaxVersion:       tls.VersionTLS12,
	}
	client := &tls.Config{InsecureSkipVerify: true}

	st, err := handshake(t, legacy, client)
	if err != nil {
		t.Fatal(err)
	}
	if pqctls.ConnectionIsPQC(st) {
		t.Fatal("legacy config unexpectedly negotiated PQC")
	}

	fixed := pqctls.Config(legacy)
	st, err = handshake(t, fixed, client)
	if err != nil {
		t.Fatal(err)
	}
	if !pqctls.ConnectionIsPQC(st) || st.Version != tls.VersionTLS13 {
		t.Fatalf("fixed config: kex=%v version=%x", st.CurveID, st.Version)
	}
	// Original order of classical groups is kept after the PQC groups.
	want := append(slices.Clone(pqctls.Groups), tls.CurveP256, tls.X25519)
	if !slices.Equal(fixed.CurvePreferences, want) {
		t.Fatalf("CurvePreferences = %v, want %v", fixed.CurvePreferences, want)
	}
	// base is not modified.
	if legacy.MaxVersion != tls.VersionTLS12 || len(legacy.CurvePreferences) != 2 {
		t.Fatal("Config modified its input")
	}
}

func TestStrictRejectsClassicalClients(t *testing.T) {
	srv := pqctls.Strict(&tls.Config{Certificates: []tls.Certificate{cert(t)}})
	classicalClient := &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}}
	if _, err := handshake(t, srv, classicalClient); err == nil {
		t.Fatal("strict server accepted a classical-only client")
	}
	st, err := handshake(t, srv, pqctls.Config(&tls.Config{InsecureSkipVerify: true}))
	if err != nil || !pqctls.ConnectionIsPQC(st) {
		t.Fatalf("PQC client: %v %v", st.CurveID, err)
	}
}

func TestConfigNil(t *testing.T) {
	cfg := pqctls.Config(nil)
	if cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("first group = %v", cfg.CurvePreferences[0])
	}
}
