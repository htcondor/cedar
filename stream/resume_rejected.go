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

package stream

import (
	"errors"
	"fmt"
	"io"
	"syscall"
)

// ErrResumedSessionRejected marks an I/O error on a connection that resumed a
// cached session: the peer closed it after receiving our first encrypted
// message and before sending one we could decrypt. Resuming a session proves
// nothing about its key, since the server's resumption reply is in the clear,
// so this is how a server that cannot decrypt with the session's key shows up
// at the client.
//
// The peer never ran the request, so a caller may retry it once on a new
// connection. When the stream was set up with OnResumedSessionRejected, the
// cached session is gone by the time this error is returned, and the new
// connection authenticates afresh.
var ErrResumedSessionRejected = errors.New("the peer closed a resumed session's connection without answering")

// OnResumedSessionRejected arranges for fn to run, at most once, when the peer
// closes the connection as ErrResumedSessionRejected describes. fn runs on the
// goroutine whose read or write saw the close. It is cleared once a frame from
// the peer decrypts, since the session's key is then known to be good.
func (s *Stream) OnResumedSessionRejected(fn func()) {
	if fn == nil {
		s.resumeRejected.Store(nil)
		return
	}
	s.resumeRejected.Store(&fn)
}

// FirstFrameUndecryptable reports whether the peer's first encrypted frame on
// this stream failed AES-GCM authentication: the peer is not using this
// stream's key.
func (s *Stream) FirstFrameUndecryptable() bool {
	return s.firstFrameUndecryptable.Load()
}

// checkResumeRejected returns err, marked with ErrResumedSessionRejected and
// with the stream's OnResumedSessionRejected callback run, when err is the
// peer closing the connection after we sent an encrypted frame and before any
// of its frames decrypted.
func (s *Stream) checkResumeRejected(err error) error {
	if s.resumeRejected.Load() == nil || !s.sentEncrypted.Load() || s.recvDecrypted.Load() || !peerClosed(err) {
		return err
	}
	fn := s.resumeRejected.Swap(nil)
	if fn == nil {
		return err
	}
	(*fn)()
	return fmt.Errorf("%w: %w", ErrResumedSessionRejected, err)
}

// peerClosed reports whether err is the peer closing or resetting the
// connection. Our own close, a timeout or a cancelled context say nothing
// about the session, so they do not count.
func peerClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
