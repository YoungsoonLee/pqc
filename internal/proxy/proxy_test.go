package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/YoungsoonLee/pqc/internal/finding"
	"github.com/YoungsoonLee/pqc/internal/probe"
	"github.com/YoungsoonLee/pqc/internal/proxy"
)

// echoServer is a plain-TCP "legacy" backend that upper-cases nothing, just echoes lines.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func startProxy(t *testing.T, pqcOnly bool) (*proxy.Proxy, string) {
	t.Helper()
	cert, err := proxy.SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(proxy.Config{
		Listen: "127.0.0.1:0", Backend: echoServer(t), Certificate: cert, PQCOnly: pqcOnly,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return p, p.Addr().String()
}

func TestProxyNegotiatesPQCAndForwards(t *testing.T) {
	p, addr := startProxy(t, false)

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("key exchange = %v, want X25519MLKEM768", got)
	}
	if _, err := conn.Write([]byte("hello pqc\n")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != "hello pqc\n" {
		t.Fatalf("echo = %q, %v", line, err)
	}
	conn.Close()

	// The probe used by `pqc tls` must agree.
	r, err := probe.Probe(context.Background(), addr, probe.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.PQC || r.TLSVersion != "TLS 1.3" {
		t.Fatalf("probe = %+v", r)
	}
	for _, f := range r.Findings {
		if f.Category == finding.KeyExchange && f.Severity >= finding.High {
			t.Fatalf("probe flagged PQC proxy: %+v", f)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if p.Stats.PQC.Load() < 1 {
		t.Fatalf("stats: pqc=%d", p.Stats.PQC.Load())
	}
}

func TestProxyFallbackAndPQCOnly(t *testing.T) {
	classical := &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}}

	// Default mode: legacy clients still work.
	_, addr := startProxy(t, false)
	c, err := tls.Dial("tcp", addr, classical)
	if err != nil {
		t.Fatalf("classical client rejected in default mode: %v", err)
	}
	if c.ConnectionState().CurveID != tls.X25519 {
		t.Fatalf("curve = %v", c.ConnectionState().CurveID)
	}
	c.Close()

	// --pqc-only: legacy clients are refused.
	_, addr = startProxy(t, true)
	if c, err := tls.Dial("tcp", addr, classical); err == nil {
		c.Close()
		t.Fatal("classical client accepted in pqc-only mode")
	}
}

func TestProbeFlagsClassicalServer(t *testing.T) {
	cert, _ := proxy.SelfSigned()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*cert}, CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	r, err := probe.Probe(context.Background(), ln.Addr().String(), probe.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.PQC {
		t.Fatal("classical server reported as PQC")
	}
	found := false
	for _, f := range r.Findings {
		if f.Category == finding.KeyExchange && f.Severity == finding.High {
			found = true
		}
	}
	if !found {
		t.Fatalf("no HIGH key-exchange finding: %+v", r.Findings)
	}
}
