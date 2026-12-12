package engine

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Issue an ephemeral loopback certificate. The test CA exists only for this run.
func localTLS(t *testing.T, group tls.CurveID) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	serverPub, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, serverPub, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group},
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: serverKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ca
}

// The Python integration suite builds a test-only peer. It never accepts a
// user-specified address, authentication or a shell request.
func TestLoopbackPeer(t *testing.T) {
	dir := os.Getenv("TRINETRA_PEER_DIR")
	if dir == "" {
		t.Skip("launched by the native integration suite")
	}
	server, ca := localTLS(t, tls.X25519MLKEM768)
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	sshHost, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshHost.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("no users") }}
	cfg.AddHostKey(signer)
	addresses := "tls://" + server.Listener.Addr().String() + ",ssh://" + sshHost.Addr().String()
	if err := os.WriteFile(filepath.Join(dir, "addresses"), []byte(addresses), 0600); err != nil {
		t.Fatal(err)
	}
	sshHost.(*net.TCPListener).SetDeadline(time.Now().Add(90 * time.Second))
	conn, err := sshHost.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, _, err = ssh.NewServerConn(conn, cfg); err == nil {
		t.Fatal("unexpected authentication")
	}
	<-time.After(10 * time.Second)
}

type countedConn struct {
	net.Conn
	bytes int
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes += n
	return n, err
}
func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.bytes += n
	return n, err
}

func TestCompatibilityLab(t *testing.T) {
	const samples = 30
	classical, hybrid := tls.X25519, tls.X25519MLKEM768
	for _, tc := range []struct {
		name   string
		server tls.CurveID
		client []tls.CurveID
		want   tls.CurveID
	}{
		{"classical", classical, []tls.CurveID{classical}, classical},
		{"hybrid", hybrid, []tls.CurveID{hybrid}, hybrid},
		{"fallback", classical, []tls.CurveID{hybrid, classical}, classical},
		{"incompatible", classical, []tls.CurveID{hybrid}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, ca := localTLS(t, tc.server)
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			addr := srv.Listener.Addr().String()
			if _, err := (TLSEngine{Roots: x509.NewCertPool()}).Scan(t.Context(), addr); err == nil {
				t.Fatal("untrusted certificate accepted")
			}
			var durations []time.Duration
			var elapsed time.Duration
			var totalBytes int
			for range samples {
				raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				raw.SetDeadline(time.Now().Add(3 * time.Second))
				counted := &countedConn{Conn: raw}
				c := tls.Client(counted, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: pool, CurvePreferences: tc.client})
				start := time.Now()
				err = c.Handshake()
				duration := time.Since(start)
				totalBytes += counted.bytes
				state := c.ConnectionState()
				c.Close()
				if tc.want == 0 {
					if err == nil {
						t.Fatal("no shared group must fail")
					}
					return
				}
				if err != nil || state.CurveID != tc.want || len(state.VerifiedChains) == 0 {
					t.Fatalf("negotiated %v: %v", state.CurveID, err)
				}
				durations = append(durations, duration)
				elapsed += duration
			}
			slices.Sort(durations)
			t.Logf("client/server=%s TLS1.3 Ed25519 group=%v samples=%d bytes_mean=%d p50=%v p95=%v handshakes/s=%.1f",
				runtime.Version(), tc.want, samples, totalBytes/samples, durations[14], durations[28], float64(samples)/elapsed.Seconds())
		})
	}
}
