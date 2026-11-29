package security_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/internal/condortest"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// TestTraceParentAcceptedByCppCollector sends a command carrying TraceParent
// to a C++ collector that requires encryption, over a full handshake and then
// a resumed session, and runs a query each time, reading the reply through
// to its end-of-ads marker over the encrypted stream. The collector's D_SECURITY:2
// log shows it received the attribute; the query succeeding shows it ignored
// it, and that the attribute, which enters both peers' handshake digests, left
// the AES-GCM AAD in agreement. Skipped when condor_master is not installed.
func TestTraceParentAcceptedByCppCollector(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	h := condortest.NewWithConfig(t, `
SEC_DEFAULT_ENCRYPTION = REQUIRED
SEC_DEFAULT_INTEGRITY = REQUIRED
SEC_DEFAULT_CRYPTO_METHODS = AES
COLLECTOR_DEBUG = D_FULLDEBUG D_SECURITY:2
`)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cache := security.NewSessionCache()
	addr := addresses.ParseHTCondorAddress(h.GetCollectorAddr()).ServerAddr
	base := rpctrace.TraceContext{
		TraceID: [16]byte{0xc0, 0xff, 0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13},
		SpanID:  [8]byte{0xab, 0xcd, 0, 0, 0, 0, 0, 1},
		Flags:   0x01,
	}

	query := func(label string, tc rpctrace.TraceContext, wantResumed bool) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s: dial: %v", label, err)
		}
		st := stream.NewStream(conn)
		defer func() { _ = st.Close() }()

		auth := security.NewAuthenticator(&security.SecurityConfig{
			PeerName:       h.GetCollectorAddr(),
			Command:        commands.QUERY_COLLECTOR_ADS,
			AuthMethods:    []security.AuthMethod{security.AuthToken, security.AuthFS},
			Authentication: security.SecurityOptional,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Encryption:     security.SecurityRequired,
			Integrity:      security.SecurityRequired,
			TokenFile:      filepath.Join(h.TmpDir(), "test-token"),
			SessionCache:   cache,
			TraceContext:   func(context.Context) (rpctrace.TraceContext, bool) { return tc, true },
		}, st)
		neg, err := auth.ClientHandshake(ctx)
		if err != nil {
			t.Fatalf("%s: handshake: %v", label, err)
		}
		if neg.SessionResumed != wantResumed || !st.IsEncrypted() || neg.Trace != tc {
			t.Fatalf("%s: SessionResumed=%v encrypted=%v trace=%x, want resumed=%v, encrypted, trace %x",
				label, neg.SessionResumed, st.IsEncrypted(), neg.Trace, wantResumed, tc)
		}

		q := classad.New()
		_ = q.Set("MyType", "Query")
		_ = q.Set("TargetType", "Collector")
		_ = q.Set("Requirements", true)
		msg := message.NewMessageForStream(st)
		if err := msg.PutClassAd(ctx, q); err != nil {
			t.Fatalf("%s: send query: %v", label, err)
		}
		if err := msg.FinishMessage(ctx); err != nil {
			t.Fatalf("%s: finish query: %v", label, err)
		}
		resp := message.NewMessageFromStream(st)
		ads := 0
		for {
			more, err := resp.GetInt32(ctx)
			if err != nil {
				t.Fatalf("%s: read reply after %d ad(s): %v", label, ads, err)
			}
			if more == 0 {
				break
			}
			if _, err := resp.GetClassAd(ctx); err != nil {
				t.Fatalf("%s: read ad %d: %v", label, ads+1, err)
			}
			ads++
		}
		t.Logf("%s: %d collector ad(s) over an encrypted connection carrying %s", label, ads, tc.TraceParent())
	}

	full, resumed := base, base
	resumed.SpanID[7] = 2
	query("full handshake", full, false)
	query("resumed", resumed, true)

	logPath := filepath.Join(h.TmpDir(), "log", "CollectorLog")
	var log []byte
	deadline := time.Now().Add(10 * time.Second)
	for {
		log, _ = os.ReadFile(logPath)
		if strings.Contains(string(log), resumed.TraceParent()) || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, tc := range []rpctrace.TraceContext{full, resumed} {
		want := `TraceParent = "` + tc.TraceParent() + `"`
		if !strings.Contains(string(log), want) {
			t.Errorf("CollectorLog (%d bytes) does not show the collector receiving %s", len(log), want)
		}
	}
}
