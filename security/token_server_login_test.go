package security

import "testing"

func TestTokenServerLogin(t *testing.T) {
	const (
		v26 = "$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 RC $"
		v23 = "$CondorVersion: 23.9.0 2024-07-01 BuildID: 1 $"
		v22 = "$CondorVersion: 23.8.1 2024-06-01 BuildID: 1 $"
	)
	tests := []struct {
		name, remoteVersion, uidDomain, want string
		noClientConfig                       bool
	}{
		{name: "26.2 client", remoteVersion: v26, uidDomain: "uid.example", want: "condor@password"},
		{name: "23.9.0 client", remoteVersion: v23, want: "condor@password"},
		{name: "23.8 client", remoteVersion: v22, uidDomain: "uid.example", want: "condor_pool@uid.example"},
		{name: "23.8 client, no UID_DOMAIN", remoteVersion: v22, want: "condor_pool@trust.example"},
		{name: "unversioned client", uidDomain: "uid.example", want: "condor_pool@uid.example"},
		{name: "no client config", noClientConfig: true, uidDomain: "uid.example", want: "condor_pool@uid.example"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			neg := &SecurityNegotiation{
				ServerConfig: &SecurityConfig{TrustDomain: "trust.example", UIDDomain: tc.uidDomain},
			}
			if !tc.noClientConfig {
				neg.ClientConfig = &SecurityConfig{RemoteVersion: tc.remoteVersion}
			}
			if got := tokenServerLogin(neg); got != tc.want {
				t.Errorf("tokenServerLogin = %q, want %q", got, tc.want)
			}
		})
	}
}
