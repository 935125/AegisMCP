package destination

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// All sockets terminate at owned loopback fixtures. Public address answers are
// validation inputs only; the injected connector records the numeric target
// then connects to our TLS fixture. No external DNS or HTTP service is used.
func controlledDNS(t *testing.T, rebound *atomic.Bool, queries *atomic.Int64) *net.Resolver {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		buffer := make([]byte, 4096)
		for {
			n, peer, err := socket.ReadFrom(buffer)
			if err != nil {
				return
			}
			query := buffer[:n]
			if n < 17 {
				continue
			}
			end := 12
			for end < n && query[end] != 0 {
				end += 1 + int(query[end])
			}
			end += 5 // root label, question type and class
			if end > n {
				continue
			}
			queries.Add(1)
			typ := binary.BigEndian.Uint16(query[end-4 : end-2])
			response := append([]byte(nil), query[:end]...)
			binary.BigEndian.PutUint16(response[2:4], 0x8180)
			binary.BigEndian.PutUint16(response[6:8], 0)
			binary.BigEndian.PutUint16(response[8:10], 0)
			binary.BigEndian.PutUint16(response[10:12], 0)
			if typ == 1 { // A: a real CNAME plus terminal address in the answer
				name := []byte{9, 'c', 'a', 'n', 'o', 'n', 'i', 'c', 'a', 'l', 7, 'f', 'i', 'x', 't', 'u', 'r', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
				binary.BigEndian.PutUint16(response[6:8], 2)
				response = append(response, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 0, 0, byte(len(name)))
				response = append(response, name...)
				response = append(response, name...)
				response = append(response, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
				if rebound.Load() {
					response = append(response, 127, 0, 0, 1)
				} else {
					response = append(response, 8, 8, 8, 8)
				}
			}
			_, _ = socket.WriteTo(response, peer)
		}
	}()
	t.Cleanup(func() { socket.Close(); <-finished })
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", socket.LocalAddr().String())
	}}
}

func controlledTLS(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "synthetic local TLS fixture"}, DNSNames: []string{"alias.fixture.example"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, roots
}

func TestControlledDNSCNAMEAndTLSConnectionPinning(t *testing.T) {
	var rebound atomic.Bool
	var queries, connections, requests atomic.Int64
	resolver := controlledDNS(t, &rebound, &queries)
	server, roots := controlledTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "alias.fixture.example" {
			t.Error("HTTP authority differs from authorized hostname")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://other.fixture.example/prohibited", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/wait" {
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, `{"synthetic":true}`)
	}))
	client := Client()
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.RootCAs = roots
	transport.DialContext = (Dialer{Resolve: resolver.LookupHost, Connect: func(ctx context.Context, network, address string) (net.Conn, error) {
		connections.Add(1)
		if address != "8.8.8.8:443" {
			t.Errorf("unchecked connection target %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}).DialContext
	t.Cleanup(transport.CloseIdleConnections)
	response, err := client.Get("https://alias.fixture.example/ok")
	if err != nil {
		t.Fatalf("trusted certificate and controlled CNAME failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if queries.Load() == 0 || connections.Load() != 1 || requests.Load() != 1 {
		t.Fatal("baseline did not traverse controlled DNS, pinning and TLS")
	}
	// No pooled connection can avoid the updated address policy.
	rebound.Store(true)
	if response, err := client.Get("https://alias.fixture.example/ok"); err == nil {
		response.Body.Close()
		t.Fatal("DNS rebinding allowed")
	}
	if connections.Load() != 1 || requests.Load() != 1 {
		t.Fatal("restricted CNAME reached connector or HTTP executor")
	}
	rebound.Store(false)
	if response, err := client.Get("https://alias.fixture.example/redirect"); err == nil {
		response.Body.Close()
		t.Fatal("redirect followed")
	}
	if requests.Load() != 2 {
		t.Fatal("redirect caused an extra HTTP transmission")
	}
	// A locally trusted issuer does not authorize a different TLS hostname.
	if response, err := client.Get("https://wrong.fixture.example/ok"); err == nil {
		response.Body.Close()
		t.Fatal("TLS hostname mismatch accepted")
	}
	if requests.Load() != 2 {
		t.Fatal("hostname verification failure reached HTTP handler")
	}
	// Removing our ephemeral root must reject that exact same endpoint.
	transport.TLSClientConfig.RootCAs = x509.NewCertPool()
	if response, err := client.Get("https://alias.fixture.example/ok"); err == nil {
		response.Body.Close()
		t.Fatal("untrusted certificate accepted")
	}
	transport.TLSClientConfig.RootCAs = roots
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://alias.fixture.example/wait", nil)
	started := time.Now()
	if response, err := client.Do(req); err == nil {
		response.Body.Close()
		t.Fatal("cancelled request returned success")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("cancellation did not bound connection lifecycle")
	}
	for _, protocol := range []string{"ftp", "file", "ws"} {
		if _, err := Parse(protocol + "://alias.fixture.example/ok"); err == nil {
			t.Fatal("unsupported protocol accepted")
		}
	}
	if !strings.HasPrefix(server.URL, "https://127.0.0.1:") {
		t.Fatal("fixture escaped loopback")
	}
}
