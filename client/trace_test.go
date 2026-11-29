package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
)

// TestTraceCommandReportsDialFailure: a command that cannot connect is
// reported once, by ConnectAndAuthenticateWithConfig, as ErrorDial with the
// route and address it tried.
func TestTraceCommandReportsDialFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there now

	var results []TraceResult
	var hookCmd TracedCommand
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = ConnectAndAuthenticateWithConfig(ctx, &ClientConfig{
		Address:  addr,
		Security: &security.SecurityConfig{Command: 60001},
		TraceCommand: func(ctx context.Context, cmd TracedCommand) (context.Context, func(TraceResult)) {
			hookCmd = cmd
			return ctx, func(r TraceResult) { results = append(results, r) }
		},
	})
	if err == nil {
		t.Fatal("connected to a closed port")
	}
	if hookCmd.Command != 60001 || hookCmd.Address != addr {
		t.Errorf("hook saw %+v", hookCmd)
	}
	if len(results) != 1 {
		t.Fatalf("hook reported %d times, want once", len(results))
	}
	r := results[0]
	if r.Class != rpctrace.ErrorDial || r.Err == nil || r.Dial.Route != RouteDirect || r.Dial.Address != addr || r.Dial.Attempts != 2 || r.Negotiation != nil {
		t.Errorf("result %+v", r)
	}
}

func TestClassifyClientError(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, tt := range []struct {
		ctx    context.Context
		err    error
		dialed bool
		want   rpctrace.ErrorClass
	}{
		{ctx, nil, true, rpctrace.ErrorNone},
		{canceled, net.ErrClosed, true, rpctrace.ErrorCanceled},
		{ctx, context.DeadlineExceeded, false, rpctrace.ErrorCanceled},
		{ctx, net.ErrClosed, false, rpctrace.ErrorDial},
		{ctx, &security.AuthorizationError{ReturnCode: "DENIED"}, true, rpctrace.ErrorDenied},
		{ctx, net.ErrClosed, true, rpctrace.ErrorHandshake},
	} {
		if got := classifyClientError(tt.ctx, tt.err, tt.dialed); got != tt.want {
			t.Errorf("classifyClientError(%v, dialed=%v) = %s, want %s", tt.err, tt.dialed, got, tt.want)
		}
	}
}
