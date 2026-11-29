# Per-command tracing

cedar can carry a caller's trace context across a CEDAR command, so that a
trace started in one process (an API server, say) continues through the
command into the daemon that serves it: a schedd, a collector, a CCB broker,
htcondordb. The client records one span per command and the server one per
command it handles, and the server's span is the child of the client's.

cedar does not import OpenTelemetry. It carries a W3C trace context in its own
type, reports what each command did in plain structs, and calls hooks the
embedding program sets. The program owns the tracing dependency and turns those
into spans. This is the same split the classad repository's dbrpc uses for its
frame extensions.

## Where the context rides

**In the client security ad, as the string attribute `TraceParent`.** Its value
is a W3C traceparent, version 00:

```
TraceParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
```

Every authenticated CEDAR command opens with `DC_AUTHENTICATE` followed by a
ClassAd: on a full handshake it carries the command, the authentication and
crypto methods, the ECDH key and so on; on a session resumption it carries the
command, `UseSession = "YES"`, the session id and a nonce. cedar adds
`TraceParent` to both, so a resumed command, which is the common case for a
daemon talking to a peer it already knows, carries it as well as a fresh one.

### Why a C++ HTCondor daemon accepts it

Checked against the HTCondor source (htcondor main, 144300c0a3):

- The server reads the ad with `getPODClassAd`
  (`src/condor_daemon_core.V6/daemon_command.cpp:657`). That reader accepts any
  attribute whose value is a single literal and refuses expressions, lists and
  nested ads; it caps an ad at 100 attributes
  (`src/condor_utils/classad_oldnew.cpp:114-188`, cap at `:116`, literal check
  at `:166`). `TraceParent` is a quoted string literal, and cedar's ads carry
  about twenty attributes.
- Everything after that looks attributes up by name: `RemoteVersion`, `Command`
  and `AuthCommand` (`daemon_command.cpp:677-689`), `Cookie` (`:721`),
  `UseSession`, `Sid` and `Nonce` on resumption (`:741-752`), `CryptoMethods`
  (`:845`), `NewSession` and `ECDHPublicKey` (`:962-972`), `Enact` (`:1057`).
  Nothing iterates the ad.
- The negotiated policy is not the client's ad. `ReconcileSecurityPolicyAds`
  (`src/condor_io/condor_secman.cpp:830-1000`) builds a new ad from a fixed set
  of attributes of the two peers' ads, and the policy cached with the session
  takes only named attributes from the client's ad: `Subsystem`,
  `ServerCommandSock`, `ParentUniqueID`, `ServerPid`, `RemoteVersion`
  (`daemon_command.cpp:1749-1755`). An unknown attribute reaches neither.
- Nothing signs, hashes or compares the ad as a ClassAd. The one thing that
  covers it is the AES-GCM handshake digest, and that is a SHA-256 of the raw
  frame bytes each side sent or received before encryption started
  (`src/condor_io/reli_sock.cpp:955`, `:985`, folded into the AAD at
  `:1008-1035`; cedar's `stream.Stream` does the same). Both peers hash the
  same bytes, `TraceParent` included, so the digests still agree. It also means
  that on an encrypted session a `TraceParent` altered in transit makes the
  first encrypted frame fail to verify.
- A session is found by its id (`daemon_command.cpp:756`), and cedar's client
  cache by its tag, the peer address and the command. A token session's tag is
  `sha256(token)` (`security/client_session.go`). `TraceParent` is in none of
  these keys, and has no part in deciding whether a cached session may be
  resumed.

`TestTraceParentAcceptedByCppCollector` (`security/trace_cpp_integration_test.go`)
checks this against a real collector started by `internal/condortest`, with
encryption required: a full handshake and then a resumed session each carry a
`TraceParent`, the collector's `D_SECURITY:2` log shows it received both, and a
query over each encrypted connection succeeds.

Older cedar servers read the ad by name too, and refuse an ad over 4 KiB;
`TraceParent` adds about 70 bytes.

### What can and cannot carry it

| Command | Carries a trace context? |
|---|---|
| Authenticated TCP command, full handshake | Yes |
| Authenticated TCP command, resumed session | Yes |
| `DC_SEC_QUERY` (condor_ping), `DC_AUTHENTICATE` | Yes |
| CCB: the request to the broker | Yes. The broker leg is its own handshake, and `SecurityConfig.TraceContext` is carried to it (`ccb/brokerconfig.go`) |
| CCB: the request forwarded from the broker to the target | Only from a broker that adds it. The registration connection carries many requests after one handshake, so a broker that wants the target to see the requester's context writes `CCBTraceParent` into the forwarded ad. golang-ccb's broker does; the C++ broker builds a fresh ad and drops it (`ccb_server.cpp:1195-1208`), and a C++ target ignores it (`ccb_listener.cpp:440-466`). See "CCB" below |
| CCB: the reversed connection from the target | No. The target opens it with a raw command; the client's command to the target then rides it with its own handshake, which carries the context |
| Follow-on command on a kept-alive connection | No. See below |
| Raw command (no `DC_AUTHENTICATE`, e.g. `CCB_REVERSE_CONNECT`) | No. There is no ad, and adding a field would change the command's payload, which C++ reads positionally |
| UDP (SafeSock) without a session | No: a bare command integer |
| UDP (SafeSock) with a session | Not from cedar, which has no UDP transport. A C++ client sends a resumption ad here too, cut down to the resume projection (`condor_secman.cpp:1983`), so a C++ implementation would have to add the attribute to that projection |
| Commands a C++ client sends | No: C++ HTCondor does not send it today |

### Follow-on commands

A handler can keep a connection open for more commands on the same session
(`Conn.KeepAlive`), which is how a C++ daemon streams several updates down one
socket. Each follow-on is a bare command integer on the established, usually
encrypted, stream: there is no handshake and no ad, and its payload is read
positionally by C++ and cedar handlers alike. **A follow-on command cannot carry
a trace context of its own**, and adding one would be a protocol change C++
would misparse.

So "one server span per client span, linked as parent and child" holds for the
first command on a connection only. The server still calls its hook for each
follow-on, with `FollowOn` set and `Sequence` counting from 1, and reports the
connection's context in `TracedCommand.Trace`, but it does not put that context
on the follow-on's ctx: it belongs to whatever span opened the connection,
which the follow-on's span should link to rather than claim as its parent.
(cedar's own client keeps its span open until `Close`, so for it every command
on the connection did happen inside that span; a C++ client sends no context at
all.)

### The alternative considered

The other place a context could go is a new message after the handshake, or a
prefix to the command's payload. Either is a protocol change: a C++ daemon
reads the command's payload positionally and would misparse it, and an extra
message would need a capability exchange first. The ad needs neither, because
unknown attributes are already ignored on both C++ and cedar servers. So the ad
it is, and the residue is the table above.

## API

### `rpctrace`

```go
type TraceContext struct {
	TraceID [16]byte
	SpanID  [8]byte
	Flags   byte // bit 0: sampled
}
func (TraceContext) IsValid() bool
func (TraceContext) Sampled() bool
func (TraceContext) TraceParent() string
func ParseTraceParent(string) (TraceContext, bool)

func ContextWithTraceContext(context.Context, TraceContext) context.Context
func TraceContextFromContext(context.Context) (TraceContext, bool)

type ErrorClass uint8 // ErrorNone, ErrorDial, ErrorHandshake, ErrorDenied, ErrorCanceled, ErrorHandler
```

`TraceContext` has OpenTelemetry's `TraceID`/`SpanID`/`TraceFlags` layout, so
converting is an array copy.

### Sending: `security.SecurityConfig.TraceContext`

```go
TraceContext func(context.Context) (rpctrace.TraceContext, bool)
```

Called once per handshake with the handshake's ctx. What it returns is sent
only when it is valid and sampled; otherwise the ad is unchanged. The check is
cedar's, so an unsampled command costs nothing whatever the function does. A
process that both serves and calls CEDAR commands forwards a trusted incoming
context with `TraceContext: rpctrace.TraceContextFromContext`.

### Per-command facts: `security.SecurityNegotiation`

The negotiation golang-htcondor already reads for its `cedar.dial` span
(`SessionResumed`, `NegotiatedAuth`) gains:

- `Trace`: the context sent (client) or received (server).
- `HandshakeStart` and `HandshakeDuration`: from the opening ad to the end of
  the handshake, negotiated or resumed.

### Client: `client.ClientConfig.TraceCommand`

```go
TraceCommand func(ctx context.Context, cmd TracedCommand) (context.Context, func(TraceResult))
```

`ConnectAndAuthenticateWithConfig` calls it before connecting and dials and
handshakes under the context it returns, so a hook that starts a span and
returns `ctx` with it, together with a `Security.TraceContext` that reads the
span back, makes the server's span its child. The returned function is called
once: by `ConnectAndAuthenticateWithConfig` on failure, or by the first `Close`,
so it covers the whole exchange.

```go
type TraceResult struct {
	Class         rpctrace.ErrorClass
	Err           error
	Dial          DialInfo                      // Route (direct, shared_port, ccb), Address, SharedPortID, Duration, Attempts, CCB
	Negotiation   *security.SecurityNegotiation // resumed?, method, handshake time, trace sent
	BytesSent     uint64
	BytesReceived uint64
}
```

`DialInfo.CCB` is `ccb.DialInfo`: the broker whose attempt won, the mode
(standard, streaming, nested), how many brokers were tried, and the time to
connect to the broker, to its reply, and (standard mode) to accept the
target's reverse connection. `ccb.Dial` fills it through `DialOptions.Info`.

The same facts are readable without the hook: `HTCondorClient.DialInfo()`,
`BytesSent()`, `BytesReceived()` and `GetSecurityNegotiation()`.
`stream.Stream` counts the bytes (`BytesSent`, `BytesReceived`), frame headers
included, as they go over the wire.

### Server: `server.Server.TraceCommand`

```go
TraceCommand func(ctx context.Context, cmd TracedCommand) (context.Context, func(TraceResult))

type TracedCommand struct {
	Command     int
	Peer        string
	Raw         bool
	FollowOn    bool
	Sequence    int                           // 0 for the handshake's command, n for the nth follow-on
	Negotiation *security.SecurityNegotiation // resumed?, method, authenticated, encrypted, user, handshake start and duration
	Trace       rpctrace.TraceContext
	Trusted     bool
}
type TraceResult struct {
	Class         rpctrace.ErrorClass // ok, denied, canceled, handler
	KeptOpen      bool                // the handler took the connection over (KeepOpen)
	KeepAlive     bool                // the handler asked for a follow-on command
	FinishedEarly bool                // the handler called Conn.FinishTrace
	BytesSent     uint64              // during the command, handshake excluded
	BytesReceived uint64
}
```

The result carries no error text: a handler's error can quote what the peer
sent, and a span is exported off the host.

It is called for every command dispatched, raw, authenticated or follow-on,
whether or not a context arrived. This differs from dbrpc, whose hook runs only
for requests that carry one: dbrpc's clients are all Go and opt in, while most
CEDAR peers are C++ daemons that never send a context, and a server that traced
only what arrived with one would never see its C++ traffic. The embedder's
sampler decides whether an untraced command gets a root span.

A command the session may not run is reported as `ErrorDenied`, whether the full
handshake refused it (answering `DENIED` or `CMD_NOT_FOUND`) or dispatch did, on
a resumed or kept-alive session. The hook is called after the refusal rather
than before authorization, so a denied command's span starts late; the hook can
start it at `Negotiation.HandshakeStart`. A handshake that fails before that, in
negotiation or authentication, reaches no command and is not reported.

A handler that serves its connection for as long as it lives (a CCB
registration lasts days) ends the command early with `Conn.FinishTrace()`. It
reports the command as succeeded, once: later calls, and the report the server
would make when the handler returns, do nothing.

**The hook's context becomes the handler's, but it may only add values.** This
is where cedar departs from dbrpc, whose hook cannot choose the handler's
context at all. A server span is most useful when the handler's own work (a
query to htcondordb, a forwarded CCB request) nests under it, which needs the
span on the handler's ctx. dbrpc forbade it because handlers read their
context's end as the connection closing and stop without replying, so a hook
that returned a cancellable context could leave a client waiting for an answer
that never comes. cedar keeps that guarantee by enforcement rather than by
leaving the context out: a returned context whose `Done` channel is not the
one cedar passed in (a deadline, a cancel, `context.WithoutCancel`) is ignored,
and the handler gets cedar's context. A context made by `context.WithValue`,
as `trace.ContextWithSpan` makes one, shares its parent's `Done` channel and is
used. The trace context cedar puts on ctx is still the peer's; a hook that
wants handlers to forward its own span instead sets it with
`rpctrace.ContextWithTraceContext`.

## Trust

A trace context costs nothing to forge. A peer that sets one chooses which trace
the server's span joins and whether it is sampled, which is both pollution of
someone else's trace and a way to make the server record (and export) spans it
would otherwise drop.

cedar's rule: **the server honours a context as its parent only when the session
authenticated its peer and is encrypted.** Authentication says who chose the
context; encryption, which with AES-GCM also binds the cleartext handshake into
the session's integrity check, says nobody changed it on the way. A resumed
session counts as what the session it resumes was. `TracedCommand.Trusted` is
that decision, and only a
trusted context is put on the hook's and the handler's contexts (and only for
the command its handshake carried), so a handler forwarding
`TraceContextFromContext` never passes an untrusted one on.

An untrusted context is still reported in `TracedCommand.Trace`. The hook should
record it as a span link, not a parent, which is what golang-htcondor's HTTP
server does with an external `traceparent`. The hook may also be stricter than
cedar, for instance trusting only daemon identities, using `Negotiation.User`
and `Negotiation.AuthorizationLimits`.

The decision is made once per command, before the hook is called, and the
hook may only narrow it.

## CCB

A CCB dial is a command to the broker (`CCB_REQUEST`), which carries the
caller's context in its handshake like any other. What the target sees depends
on the broker:

- `ccb.AttrCCBTraceParent` (`"CCBTraceParent"`) is the attribute a broker adds
  to the request it forwards over the registration connection, with
  `ccb.SetTraceParent` and `ccb.TraceParentFromAd` to write and read it.
  `SetTraceParent` writes only a valid, sampled context.
- cedar's `ccb.Listener`, on the target, reads it into `InboundMeta.Trace`,
  with `InboundMeta.TraceProtected` saying whether the registration connection
  is encrypted, and reports each reverse connection to
  `ListenerConfig.TraceReverseConnect`: the dial time, whether the hello was
  written and how long it took, and the outcome. The hook's ctx carries the
  forwarded context only when it is protected. Whether to trust the broker to
  name a parent is the hook's call: the target chose to register with it, but
  the context is the broker's word for what the requester sent.
- The requester's own command to the target then runs its own handshake over
  the reversed connection, carrying the requester's context directly. That is
  the parent of the target's server span whatever the broker does.

## Cost when no hook is set

CEDAR is on hot paths: a collector takes updates by the thousand per second. An
OpenTelemetry span costs 40-150 ns and 1-4 allocations even with tracing off,
against a few nanoseconds for a nil-checked hook, so the untraced path must add
no allocation.

- Client: one nil check of `SecurityConfig.TraceContext` per handshake, and the
  `DialInfo` fields Connect fills from strings it already holds.
- Server: one nil check of `TraceCommand` per command, and `TraceParent` is not
  even looked up (`Authenticator.WantTraceContext` stays false).
- Both: two `time.Now` calls per handshake and atomic byte counters per frame.

`TestNoHookAddsNoAllocations` and `TestOutgoingTraceNoAllocations` check the
trace sites with `testing.AllocsPerRun`. `BenchmarkRawDispatch`,
`BenchmarkResumedDispatch` and `BenchmarkClientResumed`
(`server/dispatch_bench_test.go`) run unchanged against the previous release
and show the same allocation counts per command.
