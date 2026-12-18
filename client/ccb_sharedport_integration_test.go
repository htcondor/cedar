package client

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/internal/condortest"
	"github.com/htcondor/cedar/security"
)

// TestCCBToDaemonBehindSharedPort dials a real C++ schedd that sits behind
// condor_shared_port and is reachable only through CCB. A daemon using a
// shared port does not register with the broker itself: the shared_port
// daemon does, and the schedd's sinful carries the shared_port daemon's CCB
// contact plus the schedd's sock id. So the reversed (or broker-relayed)
// connection arrives at condor_shared_port, which has to be told which daemon
// to pass it to before the security handshake.
//
// The handshake names QUERY_JOB_ADS, a command only the schedd registers. A
// connection left at the shared_port daemon is dropped as an unregistered
// command, without a reply, so the handshake fails with EOF.
func TestCCBToDaemonBehindSharedPort(t *testing.T) {
	// The collector is the broker. With USE_SHARED_PORT only the shared_port
	// daemon registers; CCB_ADDRESS is ignored by the daemons behind it.
	//
	// The shared_port daemon starts before the collector, so its first
	// registration fails; CCB_RECONNECT_TIME makes the retry prompt. The
	// schedd and the shared_port daemon republish their addresses only every
	// five minutes, so the test builds the schedd's address the way
	// SharedPortEndpoint does: the shared_port daemon's address, its ccbid
	// (from its log), and the schedd's sock id.
	extra := "CCB_ADDRESS = $(COLLECTOR_HOST)\n" +
		"COLLECTOR.CCB_ADDRESS =\n" +
		"CCB_RECONNECT_TIME = 2\n" +
		"ALLOW_DAEMON = *\n" +
		"ALLOW_ADVERTISE_STARTD = *\n" +
		"ALLOW_ADVERTISE_SCHEDD = *\n" +
		"ALLOW_ADVERTISE_MASTER = *\n"
	h := condortest.NewWithConfig(t, extra)
	defer h.Shutdown(t)

	scheddAddr := waitForCCBScheddAddr(t, h)
	sinful, err := addresses.ParseSinful(scheddAddr)
	if err != nil {
		t.Fatalf("parsing schedd address %q: %v", scheddAddr, err)
	}
	if !sinful.IsCCB() || sinful.SharedPortID == "" {
		t.Fatalf("schedd address %q is not a CCB contact with a shared-port id", scheddAddr)
	}

	for _, tc := range []struct {
		name      string
		streaming bool
	}{
		{"Reverse", false},
		{"Streaming", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			cfg := &ClientConfig{
				Address: scheddAddr,
				Timeout: 20 * time.Second,
				Security: &security.SecurityConfig{
					AuthMethods:    []security.AuthMethod{security.AuthFS, security.AuthClaimToBe},
					Authentication: security.SecurityOptional,
					Encryption:     security.SecurityOptional,
					Integrity:      security.SecurityOptional,
					Command:        commands.QUERY_JOB_ADS,
				},
			}
			if tc.streaming {
				cfg.CCBRequireStreaming = true
				cfg.CCBReturnAddr = "<127.0.0.1:0?CCBID=127.0.0.1:0%231>" // CCB-routed; never dialed in proxy mode
			} else {
				// The pool listens on loopback only, so the reversal must be
				// told to dial loopback rather than the wildcard address.
				cfg.CCBReverseListener = func() (net.Listener, string, error) {
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						return nil, "", err
					}
					return ln, "<" + ln.Addr().String() + ">", nil
				}
			}
			c, err := ConnectAndAuthenticateWithConfig(ctx, cfg)
			if err != nil {
				h.PrintAllLogs()
				t.Fatalf("handshake with the schedd at %s failed: %v", scheddAddr, err)
			}
			defer func() { _ = c.Close() }()

			if got := c.DialInfo(); got.Route != RouteCCB || got.SharedPortID != sinful.SharedPortID {
				t.Errorf("DialInfo = route %v, shared-port id %q; want %v, %q",
					got.Route, got.SharedPortID, RouteCCB, sinful.SharedPortID)
			}
		})
	}
}

// waitForCCBScheddAddr returns the schedd's address behind CCB: the address
// the schedd advertises, with the CCB contact the shared_port daemon logs once
// its registration succeeds.
func waitForCCBScheddAddr(t *testing.T, h *condortest.Harness) string {
	t.Helper()
	_, advertised, err := h.QuerySchedAds(t)
	if err != nil {
		t.Fatalf("querying the schedd ad: %v", err)
	}
	if schedd, err := addresses.ParseSinful(advertised); err != nil || schedd.SharedPortID == "" {
		t.Fatalf("schedd address %q has no shared-port id (%v)", advertised, err)
	}

	// "CCBListener: registered with CCB server <broker> as ccbid <contact>"
	registered := regexp.MustCompile(`CCBListener: registered with CCB server \S+ as ccbid (\S+)`)
	logFile := filepath.Join(h.TmpDir(), "log", "SharedPortLog")
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(logFile); err == nil {
			if m := registered.FindSubmatch(b); m != nil {
				return addresses.WithParam(advertised, "CCBID", string(m[1]))
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	h.PrintAllLogs()
	t.Fatal("the shared_port daemon never registered with the broker")
	return ""
}
