package security

import (
	"testing"

	"github.com/PelicanPlatform/classad/classad"
)

// HTCondor reads a client's SessionDuration with LookupString and takes the
// shorter of it and its own, counting a missing one as 0. So a client must
// always state it, as a string.
func TestClientStatesItsSessionLifetime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   SecurityConfig
		duration string
		lease    int64
	}{
		{"daemon default", SecurityConfig{}, "86400", 3600},
		{"tool default", SecurityConfig{Subsystem: "TOOL"}, "60", 3600},
		{"submit default", SecurityConfig{Subsystem: "submit"}, "60", 3600},
		{"configured", SecurityConfig{Subsystem: "TOOL", SessionDuration: 500, SessionLease: 90}, "500", 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.config
			ad := NewAuthenticator(&cfg, nil).createClientSecurityAd()
			if got, ok := ad.EvaluateAttrString("SessionDuration"); !ok || got != tc.duration {
				t.Errorf("SessionDuration = %q (string: %t), want the string %q", got, ok, tc.duration)
			}
			if got, ok := ad.EvaluateAttrInt("SessionLease"); !ok || got != tc.lease {
				t.Errorf("SessionLease = %d (integer: %t), want %d", got, ok, tc.lease)
			}
		})
	}
}

func TestServerSessionDurationIsReadAsStringOrInteger(t *testing.T) {
	a := NewAuthenticator(&SecurityConfig{}, nil)
	for _, tc := range []struct {
		name   string
		value  any
		want   int
		stated bool
	}{
		{"HTCondor's string", "120", 120, true},
		{"a stated zero", "0", 0, true},
		{"an integer", 300, 300, true},
		{"not a number", "soon", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ad := classad.New()
			_ = ad.Set("SessionDuration", tc.value)
			sc := a.parseServerSecurityAd(ad)
			if sc.SessionDuration != tc.want || sc.sessionDurationStated != tc.stated {
				t.Errorf("SessionDuration %d (stated %t), want %d (stated %t)",
					sc.SessionDuration, sc.sessionDurationStated, tc.want, tc.stated)
			}
		})
	}
	if sc := a.parseServerSecurityAd(classad.New()); sc.sessionDurationStated {
		t.Error("an ad without SessionDuration was read as stating one")
	}
}

func TestClientKeepsTheSessionForAsLongAsTheServerSays(t *testing.T) {
	stated := func(d, l int) *SecurityConfig {
		return &SecurityConfig{SessionDuration: d, SessionLease: l, sessionDurationStated: true}
	}
	postAuth := func(attrs map[string]any) *classad.ClassAd {
		ad := classad.New()
		for k, v := range attrs {
			_ = ad.Set(k, v)
		}
		return ad
	}
	for _, tc := range []struct {
		name            string
		postAuth        *classad.ClassAd
		server          *SecurityConfig
		duration, lease int
		keep            bool
	}{
		{"HTCondor server, first reply", postAuth(nil), stated(86400, 3600), 86400, 3600, true},
		{"HTCondor server gave no time", postAuth(nil), stated(0, 0), 0, 0, false},
		{"cedar server, after authenticating", postAuth(map[string]any{"SessionDuration": 600, "SessionLease": 60}),
			stated(0, 0), 600, 60, true},
		{"nothing stated", postAuth(nil), &SecurityConfig{}, 0, 0, true},
		{"no server config", postAuth(nil), nil, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, l, keep := clientSessionLifetime(tc.postAuth, tc.server)
			if d != tc.duration || l != tc.lease || keep != tc.keep {
				t.Errorf("got duration %d, lease %d, keep %t; want %d, %d, %t", d, l, keep, tc.duration, tc.lease, tc.keep)
			}
		})
	}
}

// An HTCondor client reads the server's SessionDuration with LookupString too.
func TestServerStatesItsSessionDurationAsAString(t *testing.T) {
	a := NewAuthenticator(&SecurityConfig{SessionDuration: 60, SessionLease: 30}, nil)
	ad := a.createServerSecurityAd(&SecurityNegotiation{ClientConfig: &SecurityConfig{}})
	if got, ok := ad.EvaluateAttrString("SessionDuration"); !ok || got != "60" {
		t.Errorf("SessionDuration = %q (string: %t), want the string \"60\"", got, ok)
	}
	if got, ok := ad.EvaluateAttrInt("SessionLease"); !ok || got != 30 {
		t.Errorf("SessionLease = %d (integer: %t), want 30", got, ok)
	}
}
