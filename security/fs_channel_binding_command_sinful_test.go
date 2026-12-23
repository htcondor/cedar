// Copyright 2026 Morgridge Institute for Research
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package security

import (
	"context"
	"fmt"
	"net"
	"os/user"
	"testing"
	"time"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/stream"
)

// The server below always listens on loopback, so its local address is
// 127.0.0.1:<ephemeral>. These are the addresses it advertises instead, as a
// daemon behind TCP_FORWARDING_HOST does: a public address on port 9618 that
// is not its local one, and a private address.
const (
	cmdSinfulPublicHost = "203.0.113.5"
	cmdSinfulPrivate    = "10.0.0.7:9618"
)

// TestVerifyServerChannelBindingExtCommandSinful checks the extension against
// the daemon's own command sinful when it does not name the local address,
// case by case against Sinful::addressPointsToMe.
func TestVerifyServerChannelBindingExtCommandSinful(t *testing.T) {
	clientConn, serverConn := dialLoopbackPair(t)
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	local := serverConn.LocalAddr().(*net.TCPAddr)
	if local.Port == 9618 {
		t.Skip("ephemeral port collided with 9618")
	}

	// A shared-port daemon behind TCP_FORWARDING_HOST, as condor_master
	// writes one: public address, PrivAddr carrying the same sock, PrivNet,
	// addrs, alias, noUDP.
	forwarded := "<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9618?sock=collector%3e" +
		"&PrivNet=cm-pod&addrs=203.0.113.5-9618+[2001-db8--5]-9618&alias=cm.example.org&noUDP&sock=collector>"

	cases := []struct {
		name       string
		sinful     string
		ourID      string // SecurityConfig.SharedPortID
		defaultID  string // SecurityConfig.SharedPortDefaultID
		ext        string
		wantAccept bool
	}{
		// The address the client dialed is the one we advertise.
		{"public addr, no sock", forwarded, "collector", "", "203.0.113.5:9618", true},
		{"public addr, our sock", forwarded, "collector", "", "203.0.113.5:9618?sock=collector", true},
		{"public addr, other sock", forwarded, "collector", "", "203.0.113.5:9618?sock=schedd_1_ab", false},
		{"public addr, other sock, our id unset", forwarded, "", "", "203.0.113.5:9618?sock=schedd_1_ab", false},
		{"public addr, wrong port", forwarded, "collector", "", "203.0.113.5:9619", false},
		{"other host", forwarded, "collector", "", "203.0.113.6:9618", false},

		// addrs= lists the IPv6 address too.
		{"addrs entry", forwarded, "collector", "", "[2001:db8::5]:9618", true},
		{"addrs host, wrong port", forwarded, "collector", "", "[2001:db8::5]:9619", false},
		{"not in addrs", forwarded, "collector", "", "[2001:db8::6]:9618", false},

		// The private address, which is not this connection's local address
		// either (the client reached us some other way).
		{"private addr, no sock", forwarded, "collector", "", cmdSinfulPrivate, true},
		{"private addr, our sock", forwarded, "collector", "", cmdSinfulPrivate + "?sock=collector", true},
		{"private addr, wrong port", forwarded, "collector", "", "10.0.0.7:9619", false},

		// A loopback address on our public port is ours.
		{"loopback on our port", forwarded, "collector", "", "127.0.0.2:9618", true},
		{"loopback on another port", forwarded, "collector", "", "127.0.0.2:9619", false},

		// The sock id: a client that reports none matches us by address
		// alone; one that reports one must report ours.
		{
			"non-default sock, client reports none", "<203.0.113.5:9618?sock=schedd_1_ab>",
			"schedd_1_ab", "", "203.0.113.5:9618", true,
		},
		// Only the top-level sock is cleared when the client reports none.
		// A PrivAddr sock that is not the default id then fails to match,
		// as it does in C++.
		{
			"non-default sock on PrivAddr, client reports none",
			"<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9618?sock=schedd_1_ab%3e&sock=schedd_1_ab>",
			"schedd_1_ab", "", cmdSinfulPrivate, false,
		},
		{
			"non-default sock on PrivAddr, client reports it",
			"<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9618?sock=schedd_1_ab%3e&sock=schedd_1_ab>",
			"schedd_1_ab", "", cmdSinfulPrivate + "?sock=schedd_1_ab", true,
		},

		// Without shared port, a client that names the default id still
		// reaches us.
		{"no shared port, client names default id", "<203.0.113.5:9618>", "", "", "203.0.113.5:9618?sock=collector", true},
		{"no shared port, client names other id", "<203.0.113.5:9618>", "", "", "203.0.113.5:9618?sock=schedd_1_ab", false},
		{"no shared port, configured default id", "<203.0.113.5:9618>", "", "cm", "203.0.113.5:9618?sock=cm", true},
		{"no shared port, configured default id, client names collector", "<203.0.113.5:9618>", "", "cm", "203.0.113.5:9618?sock=collector", false},

		// An IPv4-mapped loopback address is not loopback to C++
		// (IN6_IS_ADDR_LOOPBACK); ::1 is.
		{"IPv4-mapped loopback on our port", forwarded, "collector", "", "[::ffff:127.0.0.1]:9618", false},
		{"IPv6 loopback on our port", forwarded, "collector", "", "[::1]:9618", true},

		// The loopback rule applies against the public sinful only, so a
		// PrivAddr on another port does not extend it to that port.
		{
			"loopback on the PrivAddr's port",
			"<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9620?sock=collector%3e&sock=collector>",
			"collector", "", "127.0.0.2:9620", false,
		},
		{
			"loopback on the public port, PrivAddr on another",
			"<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9620?sock=collector%3e&sock=collector>",
			"collector", "", "127.0.0.2:9618", true,
		},

		// addrs= is consulted only once the primary port matches, and its
		// entries are compared with their own ports.
		{
			"addrs entry on a port other than the primary's",
			"<203.0.113.5:9618?addrs=203.0.113.5-9618+[2001-db8--5]-9700&sock=collector>",
			"collector", "", "[2001:db8::5]:9700", false,
		},
		{
			"addrs host on the primary port, entry on another",
			"<203.0.113.5:9618?addrs=203.0.113.5-9618+[2001-db8--5]-9700&sock=collector>",
			"collector", "", "[2001:db8::5]:9618", false,
		},

		// Only "ip:port" and "ip:port?sock=ID", as the C++ client writes
		// them and from_ip_and_port_string reads them.
		{"other parameter", forwarded, "collector", "", "203.0.113.5:9618?alias=x", false},
		{"text after the port", forwarded, "collector", "", "203.0.113.5:9618>junk", false},
		{"upper-case sock key", forwarded, "collector", "", "203.0.113.5:9618?SOCK=collector", false},
		{"sock then another parameter", forwarded, "collector", "", "203.0.113.5:9618?sock=collector&alias=x", false},
		{"port with a leading zero", forwarded, "collector", "", "203.0.113.5:09618", false},
		{"port out of range", forwarded, "collector", "", "203.0.113.5:70000", false},
		{
			"upper-case sock key naming the default id", "<203.0.113.5:9618?sock=schedd_x>",
			"schedd_x", "", "203.0.113.5:9618?SOCK=collector", false,
		},
		{
			"upper-case sock key naming the default id, our id unset", "<203.0.113.5:9618?sock=schedd_x>",
			"", "", "203.0.113.5:9618?SOCK=collector", false,
		},

		// No command sinful: the local address is all there is.
		{"no command sinful", "", "collector", "", "203.0.113.5:9618", false},
		{"unparseable command sinful", "<203.0.113.5:9618?sock=%zz>", "", "", "203.0.113.5:9618", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAuthenticator(&SecurityConfig{
				SharedPortID:        tc.ourID,
				CommandSinful:       tc.sinful,
				SharedPortDefaultID: tc.defaultID,
			}, stream.NewStream(serverConn))
			err := a.verifyServerChannelBindingExt(tc.ext)
			if tc.wantAccept && err != nil {
				t.Errorf("extension %q rejected: %v", tc.ext, err)
			}
			if !tc.wantAccept && err == nil {
				t.Errorf("extension %q accepted, want rejected", tc.ext)
			}
		})
	}

	// The local address is still accepted whatever the command sinful says.
	a := NewAuthenticator(&SecurityConfig{CommandSinful: forwarded, SharedPortID: "collector"}, stream.NewStream(serverConn))
	if err := a.verifyServerChannelBindingExt(fmt.Sprintf("%s:%d", local.IP, local.Port)); err != nil {
		t.Errorf("local address rejected: %v", err)
	}
}

// TestVerifyServerChannelBindingExtLocalSock covers an extension that names
// the local address and carries a sock: C++ requires the id to equal its own
// command sinful's sock, with no default-id rule. Without a SharedPortID the
// expected id comes from CommandSinful.
func TestVerifyServerChannelBindingExtLocalSock(t *testing.T) {
	clientConn, serverConn := dialLoopbackPair(t)
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	local := serverConn.LocalAddr().String()
	forwarded := "<203.0.113.5:9618?PrivAddr=%3c10.0.0.7:9618?sock=collector%3e&PrivNet=cm-pod&noUDP&sock=collector>"

	cases := []struct {
		name       string
		sinful     string
		ourID      string
		ext        string
		wantAccept bool
	}{
		{"command sinful sock matches", forwarded, "", local + "?sock=collector", true},
		{"command sinful sock differs", forwarded, "", local + "?sock=schedd", false},
		{"command sinful has no sock", "<203.0.113.5:9618>", "", local + "?sock=collector", false},
		{"unparseable command sinful", "<203.0.113.5:9618?sock=%zz>", "", local + "?sock=collector", false},
		{"no sock reported", forwarded, "", local, true},
		{"SharedPortID wins over command sinful", forwarded, "schedd", local + "?sock=schedd", true},
		{"neither known: accepted on ip:port", "", "", local + "?sock=collector", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAuthenticator(&SecurityConfig{
				SharedPortID:  tc.ourID,
				CommandSinful: tc.sinful,
			}, stream.NewStream(serverConn))
			err := a.verifyServerChannelBindingExt(tc.ext)
			if tc.wantAccept && err != nil {
				t.Errorf("extension %q rejected: %v", tc.ext, err)
			}
			if !tc.wantAccept && err == nil {
				t.Errorf("extension %q accepted, want rejected", tc.ext)
			}
		})
	}
}

// TestFSAuthServerForwardedClient runs cedar's FS server against the wire
// exchange of an HTCondor client that dialed the address the server
// advertises through TCP_FORWARDING_HOST, which is not the server's local
// address: the C++ client binds the marker to the address it dialed.
func TestFSAuthServerForwardedClient(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	cases := []struct {
		name   string
		sinful string
		accept bool
	}{
		{"command sinful names the forwarded address", "<203.0.113.5:9618?addrs=203.0.113.5-9618&noUDP&sock=collector>", true},
		{"no command sinful", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := dialLoopbackPair(t)
			defer func() { _ = clientConn.Close() }()
			defer func() { _ = serverConn.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			serverConfig := &SecurityConfig{
				AuthMethods:    []AuthMethod{AuthFS},
				Authentication: SecurityRequired,
				SharedPortID:   "collector",
				CommandSinful:  tc.sinful,
				UIDDomain:      "UID.Example",
			}
			serverNeg := &SecurityNegotiation{Command: commands.DC_AUTHENTICATE, ServerConfig: serverConfig}
			srvErr := make(chan error, 1)
			go func() {
				srvErr <- NewAuthenticator(serverConfig, stream.NewStream(serverConn)).
					performFSAuthenticationServer(ctx, serverNeg, false)
			}()

			ext := cmdSinfulPublicHost + ":9618"
			verdict := cppFSClient(ctx, t, clientConn, ext)
			err := <-srvErr

			if tc.accept {
				if verdict != 0 || err != nil {
					t.Fatalf("extension %q: verdict %d, server error %v; want authenticated", ext, verdict, err)
				}
				if want := cur.Username + "@uid.example"; serverNeg.User != want {
					t.Errorf("authenticated user = %q, want %q", serverNeg.User, want)
				}
				return
			}
			if verdict == 0 || err == nil {
				t.Fatalf("extension %q: verdict %d, server error %v; want rejected", ext, verdict, err)
			}
		})
	}
}

func TestParseCCBSafeAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" = rejected
	}{
		{"192.0.2.1-9618", "192.0.2.1:9618"},
		{"[2001-db8--1]-9618", "[2001:db8::1]:9618"},
		{"2001-db8--1-9618", "[2001:db8::1]:9618"},
		{"192.0.2.1", ""},
		{"192.0.2.1-", ""},
		{"192.0.2.1-96x18", ""},
		{"192.0.2.1-70000", ""},
		{"host.example.org-9618", ""},
	}
	for _, tc := range cases {
		ap, ok := parseCCBSafeAddr(tc.in)
		got := ""
		if ok {
			got = ap.String()
		}
		if got != tc.want {
			t.Errorf("parseCCBSafeAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
