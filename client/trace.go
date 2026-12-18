package client

import (
	"context"
	"errors"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
)

// Route is how Connect reached the daemon.
type Route uint8

const (
	// RouteDirect is a TCP connection to the daemon's own port.
	RouteDirect Route = iota
	// RouteSharedPort is a TCP connection to a shared_port server, which
	// passed it to the daemon named by the address's sock= parameter.
	RouteSharedPort
	// RouteCCB is a connection brokered by CCB: the daemon connected back,
	// or the broker relays.
	RouteCCB
)

func (r Route) String() string {
	switch r {
	case RouteDirect:
		return "direct"
	case RouteSharedPort:
		return "shared_port"
	case RouteCCB:
		return "ccb"
	}
	return "unknown"
}

// DialInfo describes how Connect reached the daemon. Its strings are the ones
// Connect already held, so recording it allocates nothing.
type DialInfo struct {
	// Route is how the daemon was reached.
	Route Route

	// Address is what was dialed: the daemon's "host:port" for a direct
	// connection, the shared_port server's for a shared-port one, and the
	// daemon's sinful string for CCB, where the broker that answered is not
	// recorded.
	Address string

	// SharedPortID is the daemon's shared-port socket name, for RouteSharedPort,
	// and for RouteCCB when the daemon sits behind a shared port server.
	SharedPortID string

	// Duration is the time Connect took: the TCP connection, plus the
	// shared-port hand-off or the CCB request and reversal.
	Duration time.Duration

	// CCB is how a RouteCCB dial went: the winning broker, the mode, and the
	// time to the broker's reply and to the reverse connection.
	CCB ccb.DialInfo

	// Attempts is how many connections ConnectAndAuthenticateWithConfig
	// opened: 2 when a cached session failed to resume and a full handshake
	// followed on a new connection. Connect alone leaves it 0.
	Attempts int
}

// DialInfo returns how the last Connect reached the daemon. It is the zero
// value before Connect.
func (c *HTCondorClient) DialInfo() DialInfo { return c.dial }

// BytesSent returns the bytes written to the daemon over this connection,
// counted as stream.Stream.BytesSent counts them; 0 before Connect.
func (c *HTCondorClient) BytesSent() uint64 {
	if c.stream == nil {
		return 0
	}
	return c.stream.BytesSent()
}

// BytesReceived returns the bytes read from the daemon over this connection;
// 0 before Connect.
func (c *HTCondorClient) BytesReceived() uint64 {
	if c.stream == nil {
		return 0
	}
	return c.stream.BytesReceived()
}

// TracedCommand describes a command ConnectAndAuthenticateWithConfig is about
// to send, for ClientConfig.TraceCommand.
type TracedCommand struct {
	// Command is the command the handshake carries (SecurityConfig.Command),
	// or security.NoCommand for no security config.
	Command int
	// Address is ClientConfig.Address.
	Address string
}

// TraceResult is what a traced command did, passed to the function
// ClientConfig.TraceCommand returned.
type TraceResult struct {
	// Class is the outcome; Err is the error behind it, nil for ErrorNone.
	Class rpctrace.ErrorClass
	Err   error

	// Dial is how the daemon was reached; see DialInfo. For a command that
	// failed to connect its Route and Address are the ones tried.
	Dial DialInfo

	// Negotiation is the security handshake's outcome -- whether the session
	// was resumed, the authentication method, the handshake time, the trace
	// context sent -- or nil when the handshake did not complete or there was
	// no security config.
	Negotiation *security.SecurityNegotiation

	// BytesSent and BytesReceived count the bytes exchanged over the last
	// connection, from the handshake to Close.
	BytesSent     uint64
	BytesReceived uint64
}

// classifyClientError is the ErrorClass of an error ConnectAndAuthenticate
// returned. dialed reports whether the connection was made.
func classifyClientError(ctx context.Context, err error, dialed bool) rpctrace.ErrorClass {
	switch {
	case err == nil:
		return rpctrace.ErrorNone
	case ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return rpctrace.ErrorCanceled
	case !dialed:
		return rpctrace.ErrorDial
	}
	var denied *security.AuthorizationError
	if errors.As(err, &denied) {
		return rpctrace.ErrorDenied
	}
	return rpctrace.ErrorHandshake
}

// result is the TraceResult for this client as it stands.
func (c *HTCondorClient) result(class rpctrace.ErrorClass, err error) TraceResult {
	return TraceResult{
		Class:         class,
		Err:           err,
		Dial:          c.dial,
		Negotiation:   c.negotiation,
		BytesSent:     c.BytesSent(),
		BytesReceived: c.BytesReceived(),
	}
}
