package security

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/stream"
)

func writeSigningKey(t *testing.T, path string, key string) {
	t.Helper()
	if err := os.WriteFile(path, simple_scramble([]byte(key)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestIssuerKeyNames: POOL when the pool key file reads, plus each readable
// file of the key directory; directories, hidden files, empty files and
// symlinks to directories are left out.
func TestIssuerKeyNames(t *testing.T) {
	poolKeyFile, keyDir, cleanup := setupTestSigningKeys(t)
	defer cleanup()
	writeSigningKey(t, filepath.Join(keyDir, "key1"), "named key one")
	writeSigningKey(t, filepath.Join(keyDir, "AP"), "named key AP")
	writeSigningKey(t, filepath.Join(keyDir, ".hidden"), "hidden")
	if err := os.WriteFile(filepath.Join(keyDir, "empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(keyDir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("subdir", filepath.Join(keyDir, "linkdir")); err != nil {
		t.Fatal(err)
	}

	cfg := &SecurityConfig{TokenPoolSigningKeyFile: poolKeyFile, TokenSigningKeyDir: keyDir}
	if got, want := issuerKeyNames(cfg), "AP, POOL, key1"; got != want {
		t.Errorf("issuerKeyNames = %q, want %q", got, want)
	}

	t.Run("no key directory", func(t *testing.T) {
		t.Setenv("SEC_PASSWORD_DIRECTORY", "")
		cfg := &SecurityConfig{TokenPoolSigningKeyFile: poolKeyFile}
		if got := issuerKeyNames(cfg); got != "POOL" {
			t.Errorf("issuerKeyNames = %q, want POOL", got)
		}
	})
	t.Run("key directory unlistable", func(t *testing.T) {
		cfg := &SecurityConfig{TokenPoolSigningKeyFile: poolKeyFile, TokenSigningKeyDir: filepath.Join(keyDir, "missing")}
		if got := issuerKeyNames(cfg); got != "" {
			t.Errorf("issuerKeyNames = %q, want nothing: a partial list refuses tokens the server accepts", got)
		}
	})
	t.Run("pool key unreadable", func(t *testing.T) {
		cfg := &SecurityConfig{TokenPoolSigningKeyFile: filepath.Join(keyDir, "missing"), TokenSigningKeyDir: keyDir}
		if got, want := issuerKeyNames(cfg), "AP, key1"; got != want {
			t.Errorf("issuerKeyNames = %q, want %q", got, want)
		}
	})
}

// TestServerAdvertisesIssuerKeys: the server's response ad carries IssuerKeys
// when it offers TOKEN, and not otherwise.
func TestServerAdvertisesIssuerKeys(t *testing.T) {
	poolKeyFile, keyDir, cleanup := setupTestSigningKeys(t)
	defer cleanup()
	writeSigningKey(t, filepath.Join(keyDir, "key1"), "named key one")

	for _, tc := range []struct {
		methods []AuthMethod
		want    string
	}{
		{[]AuthMethod{AuthFS, AuthIDTokens}, "POOL, key1"},
		{[]AuthMethod{AuthToken}, "POOL, key1"},
		{[]AuthMethod{AuthFS}, ""},
	} {
		server := &Authenticator{config: &SecurityConfig{
			AuthMethods:             tc.methods,
			TokenPoolSigningKeyFile: poolKeyFile,
			TokenSigningKeyDir:      keyDir,
		}}
		ad := server.createServerSecurityAd(&SecurityNegotiation{ServerConfig: server.config})
		got, _ := ad.EvaluateAttrString("IssuerKeys")
		if got != tc.want {
			t.Errorf("methods %v: IssuerKeys = %q, want %q", tc.methods, got, tc.want)
		}
	}
}

// TestClientPicksTokenForAdvertisedKey: a client whose token file holds a
// token from a key the server lacks, ahead of one the server can verify,
// authenticates with the second.
func TestClientPicksTokenForAdvertisedKey(t *testing.T) {
	poolKeyFile, serverKeyDir, cleanup := setupTestSigningKeys(t)
	defer cleanup()
	writeSigningKey(t, filepath.Join(serverKeyDir, "key1"), "named key one")

	mintDir := t.TempDir()
	writeSigningKey(t, filepath.Join(mintDir, "key1"), "named key one")
	writeSigningKey(t, filepath.Join(mintDir, "other"), "a key the server lacks")
	now := time.Now().Unix()
	unverifiable, err := GenerateJWT(mintDir, "other", "alice@example.com", "example.com", now, now+3600, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifiable, err := GenerateJWT(mintDir, "key1", "alice@example.com", "example.com", now, now+3600, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(tokenFile, []byte(unverifiable+"\n"+verifiable+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	clientConfig := &SecurityConfig{
		AuthMethods:    []AuthMethod{AuthToken},
		Authentication: SecurityRequired,
		Encryption:     SecurityNever,
		Integrity:      SecurityNever,
		Command:        commands.DC_AUTHENTICATE,
		TokenFile:      tokenFile,
		TokenDir:       t.TempDir(),
		SessionCache:   NewSessionCache(),
	}
	serverConfig := &SecurityConfig{
		AuthMethods:             []AuthMethod{AuthToken},
		Authentication:          SecurityRequired,
		Encryption:              SecurityNever,
		Integrity:               SecurityNever,
		TrustDomain:             "example.com",
		TokenPoolSigningKeyFile: poolKeyFile,
		TokenSigningKeyDir:      serverKeyDir,
		SessionCache:            NewSessionCache(),
	}

	serverDone := make(chan handshakeResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		neg, err := NewAuthenticator(serverConfig, stream.NewStream(serverConn)).ServerHandshake(ctx)
		serverDone <- handshakeResult{neg, err}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, clientErr := NewAuthenticator(clientConfig, stream.NewStream(clientConn)).ClientHandshake(ctx)
	if clientErr != nil {
		_ = clientConn.Close()
	}
	var server handshakeResult
	select {
	case server = <-serverDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake did not complete")
	}
	if clientErr != nil || server.err != nil {
		t.Fatalf("handshake failed: client %v, server %v", clientErr, server.err)
	}
	if server.neg.User != "alice@example.com" {
		t.Errorf("server authenticated %q, want alice@example.com", server.neg.User)
	}
}
