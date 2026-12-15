package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/security"
)

// TestCppAllowClientAcceptsTokenServer runs the installed condor_ping, with
// the ALLOW_CLIENT a GlideinWMS glidein gives its startd, against a cedar
// server that authenticates it by IDTOKENS. The C++ client checks the name the
// server gave itself in the token exchange against ALLOW_CLIENT, so the
// server must call itself what a C++ server does (condor@password) for the
// command to go through. Skipped when condor_ping or condor_token_create is
// not installed.
func TestCppAllowClientAcceptsTokenServer(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	tokenCreate, err := exec.LookPath("condor_token_create")
	if err != nil {
		t.Skip("condor_token_create not installed")
	}
	condorPing, err := exec.LookPath("condor_ping")
	if err != nil {
		t.Skip("condor_ping not installed")
	}

	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, "POOL")
	if err := security.GeneratePoolSigningKey(keyFile); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := runTool(t, cppToolConfig(t,
		"SEC_PASSWORD_DIRECTORY = "+keyDir,
		"SEC_TOKEN_POOL_SIGNING_KEY_FILE = "+keyFile,
		"TRUST_DOMAIN = test.domain",
	), tokenCreate, "-identity", "glidein@test.domain", "-key", "POOL")
	if err != nil {
		t.Fatalf("condor_token_create: %v\n%s", err, stderr)
	}
	tokenDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tokenDir, "token"), []byte(strings.TrimSpace(out)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := New(&security.SecurityConfig{
		AuthMethods:             []security.AuthMethod{security.AuthToken},
		Authentication:          security.SecurityRequired,
		CryptoMethods:           []security.CryptoMethod{security.CryptoAES},
		Encryption:              security.SecurityOptional,
		Integrity:               security.SecurityOptional,
		TrustDomain:             "test.domain",
		TokenPoolSigningKeyFile: keyFile,
		TokenSigningKeyDir:      keyDir,
	})
	srv.Authorizer = func(_, _, user string) bool { return user != UnauthenticatedFQU }
	srv.Handle(commands.DC_NOP_READ, func(context.Context, *Conn) error { return nil }, "READ")
	sinful := serveTCP(t, srv)

	config := cppToolConfig(t,
		"SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS",
		"SEC_TOKEN_DIRECTORY = "+tokenDir,
		// No signing key, so the tool cannot mint a token of its own.
		"SEC_PASSWORD_DIRECTORY = "+filepath.Join(tokenDir, "none"),
		"SEC_TOKEN_POOL_SIGNING_KEY_FILE = "+filepath.Join(tokenDir, "none", "POOL"),
		// GlideinWMS's creation/web_base/condor_config sets this for the startd.
		"ALLOW_CLIENT = collector*/*, anonymous*/*, frontend*/*, condor*/*, submit-side@matchsession/*",
	)
	out, stderr, err = runTool(t, config, condorPing, "-addr", sinful, "READ")
	if err != nil || !strings.Contains(out, "succeeded as glidein@test.domain") {
		t.Fatalf("condor_ping READ with the glidein ALLOW_CLIENT: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
}
