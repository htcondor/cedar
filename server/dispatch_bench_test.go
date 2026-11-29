package server

import (
	"context"
	"net"
	"testing"

	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

const benchCmd = 60999

// BenchmarkRawDispatch serves one raw command per iteration over a pipe.
func BenchmarkRawDispatch(b *testing.B) {
	srv := New(nil)
	srv.HandleRaw(benchCmd, func(ctx context.Context, c *Conn) error {
		_, err := c.Message.GetInt(ctx)
		return err
	})
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		c1, c2 := net.Pipe()
		go func() {
			m := message.NewMessageForStream(stream.NewStream(c1))
			_ = m.PutInt(ctx, benchCmd)
			_ = m.PutInt(ctx, 7)
			_ = m.FinishMessage(ctx)
			_ = c1.Close()
		}()
		if err := srv.ServeConn(ctx, c2); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkResumedDispatch resumes a cached FS session and runs one
// authenticated command per iteration over a pipe: the hot path of a daemon
// sending a command on a session it already has.
func BenchmarkResumedDispatch(b *testing.B) {
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		SessionCache:   security.NewSessionCache(),
	})
	srv.Handle(benchCmd, func(ctx context.Context, c *Conn) error {
		in := message.NewMessageFromStream(c.Stream)
		_, err := in.GetInt(ctx)
		return err
	})
	cache := security.NewSessionCache()
	ctx := context.Background()
	run := func() {
		c1, c2 := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- srv.ServeConn(ctx, c2) }()
		st := stream.NewStream(c1)
		st.SetPeerAddr("<127.0.0.1:1>")
		auth := security.NewAuthenticator(&security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Command:        benchCmd,
			SessionCache:   cache,
		}, st)
		if _, err := auth.ClientHandshake(ctx); err != nil {
			b.Fatal(err)
		}
		m := message.NewMessageForStream(st)
		_ = m.PutInt(ctx, 1)
		_ = m.FinishMessage(ctx)
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		_ = c1.Close()
	}
	run() // negotiate the session
	b.ReportAllocs()
	for b.Loop() {
		run()
	}
}

// BenchmarkClientResumed runs client.ConnectAndAuthenticateWithConfig over
// loopback TCP on a resumed session, one command per iteration.
func BenchmarkClientResumed(b *testing.B) {
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		SessionCache:   security.NewSessionCache(),
	})
	srv.Handle(benchCmd, func(ctx context.Context, c *Conn) error {
		in := message.NewMessageFromStream(c.Stream)
		_, err := in.GetInt(ctx)
		return err
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, l) }()
	cfg := &client.ClientConfig{
		Address: "<" + l.Addr().String() + ">",
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Command:        benchCmd,
			SessionCache:   security.NewSessionCache(),
		},
	}
	run := func() {
		cl, err := client.ConnectAndAuthenticateWithConfig(ctx, cfg)
		if err != nil {
			b.Fatal(err)
		}
		m := message.NewMessageForStream(cl.GetStream())
		_ = m.PutInt(ctx, 1)
		_ = m.FinishMessage(ctx)
		_ = cl.Close()
	}
	run()
	b.ReportAllocs()
	for b.Loop() {
		run()
	}
}
