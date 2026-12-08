// Copyright 2025 Morgridge Institute for Research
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
	"bytes"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/stream"
)

// Two containers in one pod share a hostname and can both run as PID 1, so
// two processes there can mint an id in the same second with the same counter
// value. The ids must still differ.
func TestGenerateSessionIDDiffersForSameCounter(t *testing.T) {
	for range 100 {
		a, b := GenerateSessionID(1), GenerateSessionID(1)
		if a == b {
			t.Fatalf("two ids minted with the same counter are equal: %q", a)
		}
	}
}

// A process that is both a client and a server keeps both kinds of session
// in one cache. When the id its server mints is one a peer's server already
// handed its client, the server must not replace the client's session:
// replacing it gives the client the wrong key for every later resumption.
func TestStoreSessionKeepsALiveSessionUnderItsID(t *testing.T) {
	GetSessionCache().Clear()
	t.Cleanup(func() { GetSessionCache().Clear() })

	const sid = "pod:1:1765166825:1"
	clientKey := bytes.Repeat([]byte{0xC1}, 32)
	clientSide := NewSessionEntry(sid, "<127.0.0.1:9618>", &KeyInfo{Data: clientKey, Protocol: string(CryptoAES)},
		classad.New(), time.Now().Add(time.Hour), time.Hour, "")
	GetSessionCache().Store(clientSide)

	cfg := &SecurityConfig{
		Authentication: SecurityRequired,
		Encryption:     SecurityRequired,
		Integrity:      SecurityRequired,
	}
	s := stream.NewStream(nil)
	s.SetPeerAddr("<127.0.0.1:41000>")
	neg := &SecurityNegotiation{
		ServerConfig:     cfg,
		NegotiatedAuth:   AuthFS,
		NegotiatedCrypto: CryptoAES,
		SessionId:        sid,
		Authentication:   true,
		User:             "condor@local",
	}
	neg.setSharedSecret(bytes.Repeat([]byte{0x5E}, 32))

	NewAuthenticator(cfg, s).storeSession(neg, sid, 3600, 3600)

	got, ok := GetSessionCache().LookupNonExpired(sid)
	if !ok || got != clientSide {
		t.Fatal("the server replaced the client's live session under the same id")
	}
	if !bytes.Equal(got.KeyInfo().Data, clientKey) {
		t.Fatal("the client's session key changed")
	}
}

// The other end of a connection this process made to itself holds the same
// key, so the server's entry may take its place.
func TestStoreSessionReplacesItsOwnOtherEnd(t *testing.T) {
	GetSessionCache().Clear()
	t.Cleanup(func() { GetSessionCache().Clear() })

	const sid = "self:1:1765166825:1"
	key := bytes.Repeat([]byte{0x77}, 32)
	clientSide := NewSessionEntry(sid, "<127.0.0.1:9620>", &KeyInfo{Data: key, Protocol: string(CryptoAES)},
		classad.New(), time.Now().Add(time.Hour), time.Hour, "")
	GetSessionCache().Store(clientSide)

	cfg := &SecurityConfig{Authentication: SecurityRequired, Encryption: SecurityRequired}
	s := stream.NewStream(nil)
	s.SetPeerAddr("<127.0.0.1:41001>")
	neg := &SecurityNegotiation{ServerConfig: cfg, NegotiatedAuth: AuthFS, NegotiatedCrypto: CryptoAES,
		SessionId: sid, Authentication: true, User: "condor@local"}
	neg.setSharedSecret(key)

	NewAuthenticator(cfg, s).storeSession(neg, sid, 3600, 3600)

	got, ok := GetSessionCache().LookupNonExpired(sid)
	if !ok || got == clientSide {
		t.Fatal("the server's entry for its own session was not stored")
	}
}
