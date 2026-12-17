package security

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// processRemoteVersion is the version set by SetDefaultRemoteVersion, or nil.
var processRemoteVersion atomic.Pointer[string]

// SetDefaultRemoteVersion sets the RemoteVersion this process advertises on
// every handshake whose SecurityConfig names none, in place of
// DefaultRemoteVersion. A program built on a library that implements a
// given HTCondor release calls it once at startup with that release, so
// every connection it opens or accepts reports the same version.
//
// v must be a complete "$CondorVersion: X.Y.Z ... $" string that a C++
// peer can parse (CondorVersionInfo::string_to_VersionData), at 9.9.0 or
// later; see DefaultRemoteVersion. An empty v restores DefaultRemoteVersion.
func SetDefaultRemoteVersion(v string) error {
	if v == "" {
		processRemoteVersion.Store(nil)
		return nil
	}
	if err := checkAdvertisableVersion(v); err != nil {
		return err
	}
	processRemoteVersion.Store(&v)
	return nil
}

// defaultRemoteVersion is the version advertised when a SecurityConfig
// names none.
func defaultRemoteVersion() string {
	if p := processRemoteVersion.Load(); p != nil {
		return *p
	}
	return DefaultRemoteVersion
}

// checkAdvertisableVersion applies the checks a C++ peer makes when it
// parses our version: the "$CondorVersion: " prefix, three numeric fields
// with major >= 6 and minor, sub <= 99, and the " $" terminator, which C++
// erases with std::string::erase(find(" $")) and so throws without. It also
// requires 9.9.0 or later, below which C++ sends private attributes the
// legacy way.
func checkAdvertisableVersion(v string) error {
	const prefix = "$CondorVersion: "
	if !strings.HasPrefix(v, prefix) {
		return fmt.Errorf("remote version %q does not start with %q", v, prefix)
	}
	if !strings.HasSuffix(v, " $") {
		return fmt.Errorf("remote version %q does not end with \" $\"", v)
	}
	var maj, minor, sub int
	if n, _ := fmt.Sscanf(v[len(prefix):], "%d.%d.%d ", &maj, &minor, &sub); n != 3 {
		return fmt.Errorf("remote version %q has no X.Y.Z after %q", v, prefix)
	}
	if maj < 6 || minor > 99 || sub > 99 {
		return fmt.Errorf("remote version %q is out of the range HTCondor accepts", v)
	}
	if maj < 9 || (maj == 9 && minor < 9) {
		return fmt.Errorf("remote version %q is older than 9.9.0", v)
	}
	return nil
}
