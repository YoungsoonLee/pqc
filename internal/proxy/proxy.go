// Package proxy terminates TLS with a post-quantum hybrid key exchange in front
// of an existing (plain TCP or legacy TLS) backend, so the backend gets PQC
// protection on the network without code changes.
package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures a Proxy.
type Config struct {
	Listen  string // e.g. ":8443"
	Backend string // e.g. "127.0.0.1:8080"

	// Certificate for the public side. Either CertFile+KeyFile or Certificate.
	CertFile, KeyFile string
	Certificate       *tls.Certificate

	// PQCOnly refuses clients that cannot do a hybrid PQC key exchange.
	PQCOnly bool
	// BackendTLS connects to the backend over TLS (e.g. a legacy HTTPS server).
	BackendTLS bool
	// BackendInsecure skips backend certificate verification.
	BackendInsecure bool

	DialTimeout time.Duration
	Logger      *slog.Logger
}

// Stats counts connections by key exchange type.
type Stats struct {
	Total, PQC, Classical, Failed atomic.Int64
}

// Proxy is a TLS-terminating TCP proxy.
type Proxy struct {
	cfg   Config
	tls   *tls.Config
	ln    net.Listener
	Stats Stats
	wg    sync.WaitGroup
}

// PQC hybrid groups first; classical fallbacks after unless PQCOnly.
var (
	pqcGroups       = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

// New validates cfg and builds the server TLS configuration.
func New(cfg Config) (*Proxy, error) {
	if cfg.Listen == "" || cfg.Backend == "" {
		return nil, errors.New("listen and backend addresses are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	cert := cfg.Certificate
	if cert == nil {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("a certificate is required: pass --cert/--key, or --self-signed for testing")
		}
		c, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading certificate: %w", err)
		}
		cert = &c
	}

	tc := &tls.Config{
		Certificates:     []tls.Certificate{*cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: append(append([]tls.CurveID{}, pqcGroups...), classicalGroups...),
	}
	if cfg.PQCOnly {
		tc.MinVersion = tls.VersionTLS13
		tc.CurvePreferences = append([]tls.CurveID{}, pqcGroups...)
	}
	return &Proxy{cfg: cfg, tls: tc}, nil
}

// Addr returns the bound listen address (useful with ":0").
func (p *Proxy) Addr() net.Addr {
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

// Listen binds the listening socket.
func (p *Proxy) Listen() error {
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return err
	}
	p.ln = ln
	return nil
}

// Serve accepts connections until ctx is cancelled.
func (p *Proxy) Serve(ctx context.Context) error {
	if p.ln == nil {
		if err := p.Listen(); err != nil {
			return err
		}
	}
	go func() {
		<-ctx.Done()
		p.ln.Close()
	}()
	log := p.cfg.Logger
	log.Info("PQC TLS proxy started", "listen", p.ln.Addr().String(), "backend", p.cfg.Backend, "pqc_only", p.cfg.PQCOnly)
	for {
		c, err := p.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				p.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(ctx, c)
		}()
	}
}

func (p *Proxy) handle(ctx context.Context, raw net.Conn) {
	log := p.cfg.Logger.With("client", raw.RemoteAddr().String())
	p.Stats.Total.Add(1)
	defer raw.Close()

	tc := tls.Server(raw, p.tls)
	hctx, cancel := context.WithTimeout(ctx, p.cfg.DialTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		p.Stats.Failed.Add(1)
		log.Warn("TLS handshake failed", "err", err)
		return
	}
	st := tc.ConnectionState()
	pqc := false
	for _, g := range pqcGroups {
		if st.CurveID == g {
			pqc = true
		}
	}
	if pqc {
		p.Stats.PQC.Add(1)
	} else {
		p.Stats.Classical.Add(1)
	}
	log = log.With("tls", tls.VersionName(st.Version), "kex", st.CurveID.String(), "pqc", pqc)

	backend, err := p.dialBackend(ctx)
	if err != nil {
		log.Error("backend dial failed", "backend", p.cfg.Backend, "err", err)
		return
	}
	defer backend.Close()
	log.Info("connected")

	start := time.Now()
	up, down := pipe(tc, backend)
	log.Info("closed", "sent", up, "received", down, "duration", time.Since(start).Round(time.Millisecond))
}

func (p *Proxy) dialBackend(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: p.cfg.DialTimeout}
	if !p.cfg.BackendTLS {
		return d.DialContext(ctx, "tcp", p.cfg.Backend)
	}
	host, _, _ := net.SplitHostPort(p.cfg.Backend)
	td := &tls.Dialer{NetDialer: d, Config: &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: p.cfg.BackendInsecure,
	}}
	return td.DialContext(ctx, "tcp", p.cfg.Backend)
}

// pipe copies in both directions and returns bytes client->backend, backend->client.
func pipe(client *tls.Conn, backend net.Conn) (int64, int64) {
	var up, down int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		up, _ = io.Copy(backend, client)
		closeWrite(backend)
	}()
	go func() {
		defer wg.Done()
		down, _ = io.Copy(client, backend)
		client.CloseWrite()
	}()
	wg.Wait()
	return up, down
}

func closeWrite(c net.Conn) {
	type cw interface{ CloseWrite() error }
	if c, ok := c.(cw); ok {
		c.CloseWrite()
		return
	}
	c.Close()
}

// SelfSigned creates an in-memory ECDSA P-256 certificate for testing.
// (Public CAs do not issue ML-DSA certificates yet; the PQC protection here
// comes from the hybrid key exchange, not the certificate.)
func SelfSigned(hosts ...string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pqc-proxy self-signed"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1", "::1"}
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
