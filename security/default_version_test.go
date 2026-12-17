package security

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/stream"
)

func TestSetDefaultRemoteVersionValidates(t *testing.T) {
	t.Cleanup(func() { _ = SetDefaultRemoteVersion("") })
	for _, tc := range []struct {
		v  string
		ok bool
	}{
		{DefaultRemoteVersion, true},
		{"$CondorVersion: 26.1.0 BuildID: golang-htcondor-v0.40.0 $", true},
		{"$CondorVersion: 9.9.0 $", true},
		{"", true}, // restores the default
		{"26.1.0", false},
		{"$CondorVersion: 26.1.0 BuildID: x", false},
		{"$CondorVersion: v0.40.0 $", false},
		{"$CondorVersion: 26.1 $", false},
		{"$CondorVersion: 5.0.0 $", false},
		{"$CondorVersion: 9.8.9 $", false},
		{"$CondorVersion: 26.100.0 $", false},
	} {
		err := SetDefaultRemoteVersion(tc.v)
		if (err == nil) != tc.ok {
			t.Errorf("SetDefaultRemoteVersion(%q) error = %v, want ok=%v", tc.v, err, tc.ok)
		}
	}
}

// TestRejectedDefaultKeepsPrevious: a version that fails validation leaves
// the advertised version as it was.
func TestRejectedDefaultKeepsPrevious(t *testing.T) {
	t.Cleanup(func() { _ = SetDefaultRemoteVersion("") })
	if err := SetDefaultRemoteVersion(otherVersion); err != nil {
		t.Fatal(err)
	}
	if err := SetDefaultRemoteVersion("garbage"); err == nil {
		t.Fatal("SetDefaultRemoteVersion(garbage) succeeded")
	}
	if got := (&SecurityConfig{}).advertisedVersion(); got != otherVersion {
		t.Errorf("advertisedVersion() = %q, want %q", got, otherVersion)
	}
}

// TestProcessDefaultRemoteVersionOnTheWire negotiates and then resumes a
// session between a cedar client and server whose SecurityConfigs name no
// version. Each side must see the process default on both connections, and
// a configured RemoteVersion must still win over it.
func TestProcessDefaultRemoteVersionOnTheWire(t *testing.T) {
	if err := SetDefaultRemoteVersion(otherVersion); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDefaultRemoteVersion("") })
	if got := (&SecurityConfig{RemoteVersion: serverVersion}).advertisedVersion(); got != serverVersion {
		t.Errorf("configured RemoteVersion: advertised %q, want %q", got, serverVersion)
	}

	GetSessionCache().Clear()
	defer GetSessionCache().Clear()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serverNegs := make(chan *SecurityNegotiation, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				neg, err := NewAuthenticator(resumeReplayConfig(""), stream.NewStream(conn)).ServerHandshake(context.Background())
				if err != nil {
					t.Errorf("server handshake: %v", err)
				}
				serverNegs <- neg
			}()
		}
	}()

	for _, tc := range []struct {
		label       string
		wantResumed bool
	}{{"negotiated", false}, {"resumed", true}} {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("%s: dial: %v", tc.label, err)
		}
		neg, err := NewAuthenticator(resumeReplayConfig("default-version-server"), stream.NewStream(conn)).ClientHandshake(context.Background())
		_ = conn.Close()
		if err != nil {
			t.Fatalf("%s: client handshake: %v", tc.label, err)
		}
		if neg.SessionResumed != tc.wantResumed {
			t.Fatalf("%s: SessionResumed = %v, want %v", tc.label, neg.SessionResumed, tc.wantResumed)
		}
		if got := neg.ServerConfig.RemoteVersion; got != otherVersion {
			t.Errorf("%s: client sees server version %q, want %q", tc.label, got, otherVersion)
		}
		var sneg *SecurityNegotiation
		select {
		case sneg = <-serverNegs:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: server produced no result", tc.label)
		}
		if sneg == nil {
			t.Fatalf("%s: server handshake failed", tc.label)
		}
		if got := sneg.ClientConfig.RemoteVersion; got != otherVersion {
			t.Errorf("%s: server sees client version %q, want %q", tc.label, got, otherVersion)
		}
	}
}
