package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"golang.org/x/crypto/hkdf"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/internal/condortest"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// TestCppTokenRevocationParity runs one SEC_TOKEN_REVOCATION_EXPR in a real
// HTCondor collector and in a cedar server, presents the same IDTOKENs to
// both, and requires the same verdict from each: two minted by the installed
// condor_token_create (one of them revoked by its jti), and others signed
// here with claims that steer the expression to each kind of result --
// undefined, error, a string, numbers -- and claims of each JSON type. The
// cedar server is also driven by the installed condor_ping. Skipped when
// condor_master or condor_token_create is not installed.
func TestCppTokenRevocationParity(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	tokenCreate, err := exec.LookPath("condor_token_create")
	if err != nil {
		t.Skip("condor_token_create not installed")
	}
	if _, err := exec.LookPath("condor_master"); err != nil {
		t.Skip("condor_master not installed")
	}
	condorPing, pingErr := exec.LookPath("condor_ping")

	// The pool key, shared by condor_token_create, the collector and the
	// cedar server.
	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, "POOL")
	if err := security.GeneratePoolSigningKey(keyFile); err != nil {
		t.Fatal(err)
	}
	keyConfig := []string{
		"SEC_PASSWORD_DIRECTORY = " + keyDir,
		"SEC_TOKEN_POOL_SIGNING_KEY_FILE = " + keyFile,
		"TRUST_DOMAIN = test.domain",
	}
	mint := func(identity string) string {
		t.Helper()
		out, stderr, err := runTool(t, cppToolConfig(t, keyConfig...), tokenCreate, "-identity", identity, "-key", "POOL")
		if err != nil {
			t.Fatalf("condor_token_create: %v\n%s", err, stderr)
		}
		return strings.TrimSpace(out)
	}
	cppRevoked := mint("alice@test.domain")
	cppAccepted := mint("alice@test.domain")
	revokedJTI := tokenClaim(t, cppRevoked, "jti")

	expr := `ifThenElse(isUndefined(testcase),` +
		` (jti =?= "` + revokedJTI + `") || (sub =?= "mallory@test.domain"),` +
		` ifThenElse(testcase == "undefined", nosuch == 1,` +
		` ifThenElse(testcase == "error", sub + 1,` +
		` ifThenElse(testcase == "string", "yes",` +
		` ifThenElse(testcase == "int0", 0,` +
		` ifThenElse(testcase == "int1", 1,` +
		` ifThenElse(testcase == "real0", 0.0,` +
		` ifThenElse(testcase == "isreal", isReal(n),` +
		` ifThenElse(testcase == "isint", isInteger(n),` +
		` ifThenElse(testcase == "bigint", n - 9007199254740992 == 1,` +
		` ifThenElse(testcase == "null", isUndefined(n),` +
		` ifThenElse(testcase == "array", isUndefined(n),` +
		` ifThenElse(testcase == "bool", b,` +
		` false)))))))))))))`

	now := time.Now().Unix()
	signed := func(extra string) string {
		return signPoolToken(t, keyFile, fmt.Sprintf(
			`{"iss":"test.domain","sub":"alice@test.domain","jti":"%x","iat":%d,"exp":%d%s}`,
			time.Now().UnixNano(), now, now+3600, extra))
	}
	tests := []struct {
		name    string
		token   string
		revoked bool
	}{
		{"condor_token_create, jti revoked", cppRevoked, true},
		{"condor_token_create, not revoked", cppAccepted, false},
		{"sub revoked", signPoolToken(t, keyFile, fmt.Sprintf(
			`{"iss":"test.domain","sub":"mallory@test.domain","jti":"m1","iat":%d,"exp":%d}`, now, now+3600)), true},
		{"not revoked", signed(""), false},
		{"undefined", signed(`,"testcase":"undefined"`), true},
		{"error", signed(`,"testcase":"error"`), true},
		{"string", signed(`,"testcase":"string"`), true},
		{"integer 0", signed(`,"testcase":"int0"`), false},
		{"integer 1", signed(`,"testcase":"int1"`), true},
		{"real 0", signed(`,"testcase":"real0"`), false},
		{"2.0 is a real", signed(`,"testcase":"isreal","n":2.0`), true},
		{"2 is not a real", signed(`,"testcase":"isreal","n":2`), false},
		{"2 is an integer", signed(`,"testcase":"isint","n":2`), true},
		{"1e0 is not an integer", signed(`,"testcase":"isint","n":1e0`), false},
		{"integer beyond 2^53", signed(`,"testcase":"bigint","n":9007199254740993`), true},
		{"null claim is undefined", signed(`,"testcase":"null","n":null`), true},
		{"array claim is undefined", signed(`,"testcase":"array","n":[1,2]`), true},
		{"bool claim false", signed(`,"testcase":"bool","b":false`), false},
		{"bool claim true", signed(`,"testcase":"bool","b":true`), true},
	}

	// The HTCondor collector. Configuration is read at each authentication,
	// as is the expression.
	harness := condortest.NewWithConfig(t, strings.Join(append(keyConfig,
		"SEC_TOKEN_REVOCATION_EXPR = "+expr), "\n"))
	collector := net.JoinHostPort(harness.GetCollectorHost(), fmt.Sprint(harness.GetCollectorPort()))
	collectorLog := filepath.Join(harness.TmpDir(), "log", "CollectorLog")

	// The cedar server, with the same expression parsed as HTCondor parses it.
	parsed, err := classad.ParseExprOld(expr)
	if err != nil {
		t.Fatalf("parse: %v", err)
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
		TokenRevoked:            security.TokenRevocationExpr(parsed),
	})
	srv.Authorizer = func(_, _, user string) bool { return user != UnauthenticatedFQU }
	srv.Handle(commands.DC_NOP_READ, func(context.Context, *Conn) error { return nil }, "READ")
	sinful := serveTCP(t, srv)
	cedarAddr := strings.Trim(sinful, "<>")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("HTCondor collector", func(t *testing.T) {
				before := countInFile(collectorLog, "has been revoked")
				user, err := revocationHandshake(t, collector, tc.token)
				checkVerdict(t, user, err, tc.revoked)
				if tc.revoked {
					if after := countInFile(collectorLog, "has been revoked"); after <= before {
						t.Errorf("the collector refused the token, but not as revoked (%d revocations logged before, %d after)", before, after)
					}
				}
			})
			t.Run("cedar server", func(t *testing.T) {
				user, err := revocationHandshake(t, cedarAddr, tc.token)
				checkVerdict(t, user, err, tc.revoked)
			})
			t.Run("condor_ping to cedar server", func(t *testing.T) {
				if pingErr != nil {
					t.Skip("condor_ping not installed")
				}
				tokenDir := t.TempDir()
				if err := os.WriteFile(filepath.Join(tokenDir, "token"), []byte(tc.token+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				config := cppToolConfig(t,
					"SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS",
					"SEC_TOKEN_DIRECTORY = "+tokenDir,
					// No signing key, so the tool cannot mint a token of its own.
					"SEC_PASSWORD_DIRECTORY = "+filepath.Join(tokenDir, "none"),
					"SEC_TOKEN_POOL_SIGNING_KEY_FILE = "+filepath.Join(tokenDir, "none", "POOL"),
				)
				out, stderr, err := runTool(t, config, condorPing, "-addr", sinful, "READ")
				succeeded := err == nil && strings.Contains(out, "succeeded as alice@test.domain")
				if succeeded == tc.revoked {
					t.Errorf("condor_ping READ: err %v, revoked = %v\nstdout:\n%s\nstderr:\n%s", err, tc.revoked, out, stderr)
				}
			})
		})
	}
}

// revocationHandshake authenticates to addr with token by IDTOKENS alone and
// returns the identity the session authenticated as.
func revocationHandshake(t *testing.T, addr, token string) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	neg, err := security.NewAuthenticator(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthToken},
		Authentication: security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		Command:        commands.DC_NOP_READ,
		Token:          token,
		SessionCache:   security.NewSessionCache(),
	}, stream.NewStream(conn)).ClientHandshake(ctx)
	if err != nil {
		return "", err
	}
	return neg.User, nil
}

func checkVerdict(t *testing.T, user string, err error, revoked bool) {
	t.Helper()
	switch {
	case revoked && err == nil:
		t.Errorf("revoked token accepted, authenticated as %q", user)
	case !revoked && err != nil:
		t.Errorf("token refused: %v", err)
	case !revoked && user != "alice@test.domain":
		t.Errorf("authenticated as %q, want alice@test.domain", user)
	}
}

// signPoolToken signs payload with the POOL key in keyFile, as HTCondor signs
// an IDTOKEN: HMAC-SHA256 under HKDF(doubled unscrambled key, "htcondor",
// "master jwt").
func signPoolToken(t *testing.T, keyFile, payload string) string {
	t.Helper()
	scrambled, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 0, 2*len(scrambled))
	deadbeef := []byte{0xde, 0xad, 0xbe, 0xef}
	for i, b := range scrambled {
		key = append(key, b^deadbeef[i%4])
	}
	key = append(key, key...)
	jwtKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, []byte("htcondor"), []byte("master jwt")), jwtKey); err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(`{"alg":"HS256","kid":"POOL"}`)) + "." + enc([]byte(payload))
	mac := hmac.New(sha256.New, jwtKey)
	mac.Write([]byte(input))
	return input + "." + enc(mac.Sum(nil))
}

// tokenClaim returns a string claim of a JWT, unverified.
func tokenClaim(t *testing.T, token, name string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		t.Fatal(err)
	}
	s, ok := claims[name].(string)
	if !ok || s == "" {
		t.Fatalf("token has no %s claim: %s", name, b)
	}
	return s
}

// countInFile counts the lines of path holding substr; 0 if it is unreadable.
func countInFile(path, substr string) int {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0
	}
	return strings.Count(string(b), substr)
}
