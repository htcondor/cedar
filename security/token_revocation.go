package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/htcondor/cedar/audit"
)

// TokenRevocationCheck reports whether an IDTOKEN has been revoked. claims is
// the token's payload, decoded with json.Decoder.UseNumber so that a numeric
// claim arrives as a json.Number and its integer or real spelling survives.
// It is called concurrently, and must not modify claims.
type TokenRevocationCheck func(claims map[string]any) bool

// ErrTokenRevoked is the error, wrapped, of an IDTOKEN the server's
// SecurityConfig.TokenRevoked refused.
var ErrTokenRevoked = errors.New("token has been revoked")

// TokenRevocationExpr returns a TokenRevocationCheck that evaluates expr as
// HTCondor evaluates SEC_TOKEN_REVOCATION_EXPR (Condor_Auth_Passwd::
// isTokenRevoked). expr is evaluated in a ClassAd holding the token's
// top-level claims under their own names -- jti, sub, iss, iat, exp, scope,
// and any other -- where a string claim is a string, a boolean a boolean, and
// a number an integer when written as one that fits in 64 bits, a real
// otherwise. A claim that is null, an array or an object is left out, so it
// is undefined in the expression.
//
// The token is revoked when expr evaluates to true or to a non-zero number,
// and also, out of the same caution HTCondor takes, when the result is
// undefined, an error, or anything else that is not boolean-equivalent, or a
// claim cannot be put in the ad. So "jti == \"abc\"" revokes every token
// without a jti; "jti =?= \"abc\"" revokes only that one. A nil expr revokes
// nothing.
//
// Parse expr as HTCondor parses the setting, with classad.ParseExprOld.
func TokenRevocationExpr(expr *classad.Expr) TokenRevocationCheck {
	if expr == nil {
		return nil
	}
	return func(claims map[string]any) bool {
		ad, ok := tokenClaimsAd(claims)
		if !ok {
			return true
		}
		revoked, ok := booleanEquivalent(expr.Eval(ad))
		return !ok || revoked
	}
}

// tokenClaimsAd builds the ClassAd TokenRevocationExpr evaluates against.
// Claims go in in byte order of their names, as HTCondor's JSON object
// iterates, so of two names differing only in case -- one attribute to a
// ClassAd -- the same one wins. ok is false when a claim cannot be inserted,
// which HTCondor treats as revoked.
func tokenClaimsAd(claims map[string]any) (ad *classad.ClassAd, ok bool) {
	names := make([]string, 0, len(claims))
	for name := range claims {
		names = append(names, name)
	}
	sort.Strings(names)
	ad = classad.New()
	for _, name := range names {
		c := claims[name]
		if name == "" {
			// libclassad's InsertAttr refuses an empty name for a string or
			// a number, which revokes the token; its bool overload takes
			// it, under a name no expression can reach.
			switch c.(type) {
			case string, json.Number, float64:
				return nil, false
			}
			continue
		}
		switch c := c.(type) {
		case string:
			ad.InsertAttrString(name, c)
		case bool:
			ad.InsertAttrBool(name, c)
		case json.Number:
			// picojson's int64 parse, then strtod: an integer literal in
			// range is an integer, anything else a real (+/-Inf when the
			// literal overflows a double).
			if i, err := c.Int64(); err == nil {
				ad.InsertAttr(name, i)
			} else if f, err := c.Float64(); err == nil || errors.Is(err, strconv.ErrRange) {
				ad.InsertAttrFloat(name, f)
			} else {
				return nil, false
			}
		case float64:
			// From a caller that did not decode with UseNumber.
			ad.InsertAttrFloat(name, c)
		}
		// null, arrays and objects: HTCondor inserts none of them.
	}
	return ad, true
}

// booleanEquivalent is libclassad's Value::IsBooleanValueEquiv: a boolean, or
// a number (true when non-zero). ok is false for every other value.
func booleanEquivalent(v classad.Value) (b, ok bool) {
	switch {
	case v.IsBool():
		b, _ = v.BoolValue()
		return b, true
	case v.IsInteger():
		i, _ := v.IntValue()
		return i != 0, true
	case v.IsReal():
		f, _ := v.RealValue()
		return f != 0, true
	}
	return false, false
}

// checkTokenRevocation asks cfg.TokenRevoked about the IDTOKEN whose decoded
// payload is payload, and returns an error wrapping ErrTokenRevoked when it
// reports the token revoked. A check that panics revokes the token.
func checkTokenRevocation(cfg *SecurityConfig, payload []byte) (err error) {
	if cfg == nil || cfg.TokenRevoked == nil {
		return nil
	}
	revoked := func(err error) error {
		return withReason(audit.ReasonRevoked,
			fmt.Errorf("token with payload %s: %w", payload, err))
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return revoked(fmt.Errorf("%w: payload does not decode: %v", ErrTokenRevoked, err))
	}
	defer func() {
		if r := recover(); r != nil {
			err = revoked(fmt.Errorf("%w: revocation check failed: %v", ErrTokenRevoked, r))
		}
	}()
	if cfg.TokenRevoked(claims) {
		return revoked(ErrTokenRevoked)
	}
	return nil
}
