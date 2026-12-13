package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// certChain writes, under dir, a root CA and a leaf certificate for name
// issued through depth intermediate CAs, with RSA keys of the given size. The
// leaf's file holds the leaf and the intermediates, as a host certificate
// file with its chain does. It returns the root's file and the leaf's
// certificate and key files.
func certChain(t *testing.T, dir, name string, depth, bits int, sans int) (root, cert, key string) {
	t.Helper()
	serial := int64(1)
	mk := func(tmpl *x509.Certificate, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		tmpl.SerialNumber = big.NewInt(serial)
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		if parent == nil {
			parent, parentKey = tmpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{
			Subject:               pkix.Name{CommonName: cn, Organization: []string{"cedar handshake size test"}, Country: []string{"US"}},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	pemOf := func(certs ...*x509.Certificate) []byte {
		var out []byte
		for _, c := range certs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		return out
	}

	rootCert, parentKey := mk(ca(name+" root CA"), nil, nil)
	parent := rootCert
	var intermediates []*x509.Certificate
	for i := 0; i < depth; i++ {
		c, k := mk(ca(fmt.Sprintf("%s intermediate CA %d", name, i)), parent, parentKey)
		intermediates = append([]*x509.Certificate{c}, intermediates...)
		parent, parentKey = c, k
	}
	names := []string{name}
	for i := 0; i < sans; i++ {
		names = append(names, fmt.Sprintf("alias-%d.%s.example.org", i, name))
	}
	leaf, leafKey := mk(&x509.Certificate{
		Subject:     pkix.Name{CommonName: name, Organization: []string{"cedar handshake size test"}},
		DNSNames:    names,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, parent, parentKey)

	root, cert, key = filepath.Join(dir, name+"-root.pem"), filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	write := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(root, pemOf(rootCert))
	write(cert, pemOf(append([]*x509.Certificate{leaf}, intermediates...)...))
	write(key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leafKey)}))
	return root, cert, key
}

// The pre-handshake message limit leaves wide room for real handshakes. SSL,
// with certificate chains on both sides longer and heavier than grid chains
// usually are, is the largest exchange; the largest message either side
// receives must be well inside the limit.
func TestHandshakeMessagesFitPreAuthLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("generates RSA keys")
	}
	dir := t.TempDir()
	// A root, three intermediates and a leaf with a long list of names. The
	// largest message is some 5 to 20 KB, depending on how the TLS records
	// of a flight are gathered into messages; RSA-4096 keys add a few KB.
	// RSA-2048 keeps the test quick.
	serverRoot, serverCert, serverKey := certChain(t, dir, "localhost", 3, 2048, 40)
	clientRoot, clientCert, clientKey := certChain(t, dir, "client.test", 3, 2048, 40)
	both := filepath.Join(dir, "roots.pem")
	var roots []byte
	for _, f := range []string{serverRoot, clientRoot} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, b...)
	}
	if err := os.WriteFile(both, roots, 0o600); err != nil {
		t.Fatal(err)
	}

	serverBudget := &budgetRecorder{}
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthSSL},
		Authentication: security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityRequired,
		CertFile:       serverCert,
		KeyFile:        serverKey,
		CAFile:         both,
	})
	srv.Authorizer = func(string, string, string) bool { return true }
	user := make(chan string, 1)
	srv.Handle(preAuthTestCmd, func(_ context.Context, c *Conn) error {
		user <- c.Negotiation.User
		return nil
	}, "READ")
	srv.ReceiveBudget = serverBudget.forConn

	serverConn, clientConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.ServeConn(ctx, serverConn) }()

	clientBudget := &budgetRecorder{}
	st := stream.NewStream(clientConn)
	st.SetPeerAddr("<127.0.0.1:9618>")
	st.SetReceiveBudget(clientBudget)
	_, err := security.NewAuthenticator(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthSSL},
		Authentication: security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityRequired,
		CertFile:       clientCert,
		KeyFile:        clientKey,
		CAFile:         both,
		ServerName:     "localhost",
		Command:        preAuthTestCmd,
		SessionCache:   security.NewSessionCache(),
	}, st).ClientHandshake(ctx)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if u := <-user; u == "" {
		t.Error("the server did not authenticate the client")
	}

	_, serverPeak, _ := serverBudget.state()
	_, clientPeak, _ := clientBudget.state()
	t.Logf("largest handshake message buffered: server %d bytes, client %d bytes (limit %d)",
		serverPeak, clientPeak, stream.DefaultPreAuthMessageLimit)
	for side, peak := range map[string]int{"server": serverPeak, "client": clientPeak} {
		if peak == 0 {
			t.Errorf("%s: nothing was buffered; the measurement did not run", side)
		}
		if peak > stream.DefaultPreAuthMessageLimit/4 {
			t.Errorf("%s: a %d-byte handshake message leaves less than 4x headroom under the %d-byte limit",
				side, peak, stream.DefaultPreAuthMessageLimit)
		}
	}
}
