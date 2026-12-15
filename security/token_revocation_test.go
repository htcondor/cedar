package security

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/htcondor/cedar/audit"
)

// revocationExpr parses src as HTCondor parses SEC_TOKEN_REVOCATION_EXPR.
func revocationExpr(t *testing.T, src string) TokenRevocationCheck {
	t.Helper()
	expr, err := classad.ParseExprOld(src)
	if err != nil {
		t.Fatalf("parse %q: %v", src, err)
	}
	return TokenRevocationExpr(expr)
}

// claimsOf decodes a JSON payload as checkTokenRevocation does.
func claimsOf(t *testing.T, payload string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(payload))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode %s: %v", payload, err)
	}
	return m
}

// TestTokenRevocationExpr pins the semantics of Condor_Auth_Passwd::
// isTokenRevoked: the claims are the ad, and anything but a boolean-equivalent
// result revokes.
func TestTokenRevocationExpr(t *testing.T) {
	const token = `{"iss":"pool.example","sub":"alice@pool.example","jti":"c760c2af193a1fd4e40bc9c53c96ee7c","iat":1588474719,"exp":4102444800,"scope":"condor:/READ condor:/WRITE"}`
	tests := []struct {
		name    string
		expr    string
		payload string
		revoked bool
	}{
		{"jti matches", `jti =?= "c760c2af193a1fd4e40bc9c53c96ee7c"`, token, true},
		{"jti differs", `jti =?= "51589392268b676ef68fc31af00e5a2f"`, token, false},
		{"sub matches", `sub =?= "alice@pool.example"`, token, true},
		{"sub differs", `sub =?= "bob@pool.example"`, token, false},
		{"sub and iat", `sub =?= "alice@pool.example" && iat <= 1588474719`, token, true},
		{"sub and later iat", `sub =?= "alice@pool.example" && iat < 1588474719`, token, false},
		{"OSPool list", `(jti =?= "51589392268b676ef68fc31af00e5a2f") || (jti =?= "c760c2af193a1fd4e40bc9c53c96ee7c")`, token, true},
		{"names are case-insensitive", `JTI =?= "c760c2af193a1fd4e40bc9c53c96ee7c"`, token, true},
		{"iss", `iss == "pool.example"`, token, true},
		{"scope", `stringListMember("condor:/WRITE", scope, " ")`, token, true},

		// Anything not boolean-equivalent revokes.
		{"undefined: == on a missing claim", `kid == "POOL"`, token, true},
		{"undefined: || with a missing claim", `jti =?= "nope" || missing == 1`, token, true},
		{"error", `error`, token, true},
		{"error from a type mismatch", `sub + 1`, token, true},
		{"string", `"yes"`, token, true},
		{"integer zero", `0`, token, false},
		{"integer non-zero", `7`, token, true},
		{"real zero", `0.0`, token, false},
		{"real non-zero", `0.5`, token, true},
		{"false", `false`, token, false},

		// Claim types.
		{"integer claim is an integer", `isInteger(n)`, `{"n":2}`, true},
		{"real claim is a real", `isReal(n)`, `{"n":2.0}`, true},
		{"exponent is a real", `isReal(n)`, `{"n":2e0}`, true},
		{"integer beyond 2^53 keeps its value", `n - 9007199254740992 == 1`, `{"n":9007199254740993}`, true},
		{"integer beyond int64 is a real", `isReal(n)`, `{"n":9223372036854775808}`, true},
		{"bool claim", `b`, `{"b":true}`, true},
		{"null is left out", `isUndefined(x)`, `{"x":null}`, true},
		{"array is left out", `isUndefined(x)`, `{"x":[1,2]}`, true},
		{"object is left out", `isUndefined(x)`, `{"x":{"a":1}}`, true},
		{"case collision: last in byte order wins", `jti == "lower"`, `{"JTI":"upper","jti":"lower"}`, true},
		{"empty name, string: cannot insert", `false`, `{"":"x"}`, true},
		{"empty name, number: cannot insert", `false`, `{"":1}`, true},
		{"empty name, bool: inserted", `false`, `{"":true}`, false},
		{"empty name, array: left out", `false`, `{"":[1]}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			check := revocationExpr(t, tc.expr)
			if got := check(claimsOf(t, tc.payload)); got != tc.revoked {
				t.Errorf("%s on %s: revoked = %v, want %v", tc.expr, tc.payload, got, tc.revoked)
			}
		})
	}

	if TokenRevocationExpr(nil) != nil {
		t.Error("a nil expression gave a check")
	}
}

// TestTokenRevocationExprConcurrent evaluates one expression from many
// goroutines, as a server does; run with -race.
func TestTokenRevocationExprConcurrent(t *testing.T) {
	check := revocationExpr(t, `jti =?= "j3" || sub =?= "mallory@x"`)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				jti := fmt.Sprintf("j%d", (i+j)%8)
				got := check(map[string]any{"jti": jti, "sub": "alice@x"})
				if got != (jti == "j3") {
					t.Errorf("jti %s: revoked = %v", jti, got)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

// signedTestToken returns header.payload.signature for payload, signed with
// the unscrambled POOL key as HTCondor signs one.
func signedTestToken(t *testing.T, poolKey []byte, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	signingInput := enc([]byte(`{"alg":"HS256","kid":"POOL","typ":"JWT"}`)) + "." + enc([]byte(payload))
	doubled := append(append([]byte{}, poolKey...), poolKey...)
	sig := (&Authenticator{}).computeTokenSignature(doubled, signingInput)
	return signingInput + "." + enc(sig)
}

// TestTokenRevokedRefusesToken checks both places a server verifies an
// IDTOKEN: the TOKEN handshake and VerifyIDToken.
func TestTokenRevokedRefusesToken(t *testing.T) {
	poolKeyFile, namedKeyDir, cleanup := setupTestSigningKeys(t)
	defer cleanup()
	poolKey := []byte("test_pool_signing_key_32_bytes!!")

	now := time.Now().Unix()
	payload := func(sub, jti string) string {
		return fmt.Sprintf(`{"iss":"test.domain","sub":%q,"jti":%q,"iat":%d,"exp":%d}`, sub, jti, now, now+3600)
	}
	const revokedJTI = "51589392268b676ef68fc31af00e5a2f"
	byJTIOrSub := revocationExpr(t, `(jti =?= "`+revokedJTI+`") || (sub =?= "mallory@test.domain")`)
	undefinedForAll := revocationExpr(t, `kid == "POOL"`) // kid is a header field, not a claim
	panics := func(map[string]any) bool { panic("boom") }

	tests := []struct {
		name    string
		check   TokenRevocationCheck
		payload string
		revoked bool
	}{
		{"no check", nil, payload("alice@test.domain", revokedJTI), false},
		{"revoked by jti", byJTIOrSub, payload("alice@test.domain", revokedJTI), true},
		{"revoked by sub", byJTIOrSub, payload("mallory@test.domain", "0123"), true},
		{"not revoked", byJTIOrSub, payload("alice@test.domain", "0123"), false},
		{"undefined revokes", undefinedForAll, payload("alice@test.domain", "0123"), true},
		{"a panicking check revokes", panics, payload("alice@test.domain", "0123"), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &SecurityConfig{
				TrustDomain:             "test.domain",
				TokenPoolSigningKeyFile: poolKeyFile,
				TokenSigningKeyDir:      namedKeyDir,
				TokenRevoked:            tc.check,
			}
			full := signedTestToken(t, poolKey, tc.payload)

			t.Run("handshake", func(t *testing.T) {
				a := &Authenticator{config: cfg}
				parts := strings.Split(full, ".")
				data := &TokenAuthData{Token: parts[0] + "." + parts[1]}
				err := a.validateTokenAndDeriveKeys(data, &SecurityNegotiation{ServerConfig: cfg})
				checkRevocationResult(t, err, tc.revoked)
			})
			t.Run("VerifyIDToken", func(t *testing.T) {
				_, err := VerifyIDToken(full, cfg)
				checkRevocationResult(t, err, tc.revoked)
			})
		})
	}
}

func checkRevocationResult(t *testing.T, err error, revoked bool) {
	t.Helper()
	if !revoked {
		if err != nil {
			t.Fatalf("token refused: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("revoked token accepted")
	}
	if !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("error %v does not wrap ErrTokenRevoked", err)
	}
	if r := auditReason(context.Background(), fmt.Errorf("failed to validate token: %w", err), audit.StageAuthenticate); r != audit.ReasonRevoked {
		t.Errorf("audit reason = %q, want %q", r, audit.ReasonRevoked)
	}
	if !strings.Contains(err.Error(), `"jti"`) {
		t.Errorf("error %q does not carry the token's payload", err)
	}
}

// TestTokenRevokedNotAskedAboutOtherFailures: a token that fails for another
// reason (here, expiry) is refused for that reason, and the check is not run.
func TestTokenRevokedNotAskedAboutOtherFailures(t *testing.T) {
	poolKeyFile, namedKeyDir, cleanup := setupTestSigningKeys(t)
	defer cleanup()
	var asked bytes.Buffer
	cfg := &SecurityConfig{
		TokenPoolSigningKeyFile: poolKeyFile,
		TokenSigningKeyDir:      namedKeyDir,
		TokenRevoked: func(map[string]any) bool {
			asked.WriteString("asked")
			return true
		},
	}
	now := time.Now().Unix()
	full := signedTestToken(t, []byte("test_pool_signing_key_32_bytes!!"),
		fmt.Sprintf(`{"iss":"test.domain","sub":"a@b","jti":"j","iat":%d,"exp":%d}`, now-7200, now-3600))
	_, err := VerifyIDToken(full, cfg)
	if err == nil || errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expired token: err = %v, want an expiry error", err)
	}
	if asked.Len() != 0 {
		t.Error("the revocation check ran on a token that had already failed")
	}
}
