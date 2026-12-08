package security

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// signingKeyLocations returns where config's token signing keys live: the pool
// key file (key ID POOL) and the directory of named keys. Each falls back to
// its environment variable when the config leaves it empty.
func signingKeyLocations(config *SecurityConfig) (poolKeyFile, keyDir string) {
	if config != nil {
		poolKeyFile = config.TokenPoolSigningKeyFile
		keyDir = config.TokenSigningKeyDir
	}
	if poolKeyFile == "" {
		poolKeyFile = os.Getenv("SEC_TOKEN_POOL_SIGNING_KEY_FILE")
	}
	if keyDir == "" {
		keyDir = os.Getenv("SEC_PASSWORD_DIRECTORY")
	}
	return poolKeyFile, keyDir
}

// issuerKeyNames is the IssuerKeys a server advertises: the IDs of the signing
// keys it verifies tokens with, sorted and joined with ", ". A client holding
// several tokens offers one signed by a listed key.
//
// As HTCondor's IssuerKeyNameCache::NameList: POOL when the pool key file can
// be read, and each readable file in the key directory, skipping directories
// and hidden files. It returns "" when the key directory cannot be listed, and
// HTCondor then advertises nothing either: clients withhold tokens whose key
// is not listed, so a partial list would refuse tokens this server accepts.
func issuerKeyNames(config *SecurityConfig) string {
	poolKeyFile, keyDir := signingKeyLocations(config)
	var keys []string
	if poolKeyFile != "" && readableSigningKey(config, poolKeyFile) {
		keys = append(keys, "POOL")
	}
	if keyDir != "" {
		entries, err := config.readCredentialDir(keyDir)
		if err != nil {
			slog.Debug("IssuerKeys not advertised: cannot list the signing key directory",
				"dir", keyDir, "error", err, "destination", "cedar")
			return ""
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || strings.HasPrefix(name, ".") || slices.Contains(keys, name) {
				continue
			}
			if readableSigningKey(config, filepath.Join(keyDir, name)) {
				keys = append(keys, name)
			}
		}
	}
	slices.Sort(keys)
	return strings.Join(keys, ", ")
}

// readableSigningKey reports whether path reads as a non-empty file through
// config's credential reader, the way loadSigningKey reads it to verify.
func readableSigningKey(config *SecurityConfig, path string) bool {
	data, err := config.readCredential(path)
	return err == nil && len(data) > 0
}

// offersTokenAuth reports whether methods include IDTOKENS, under any of its
// names. HTCondor adds IssuerKeys to its policy ad only then
// (SecMan::UpdateAuthenticationMetadata).
func offersTokenAuth(methods []AuthMethod) bool {
	for _, m := range methods {
		if wireAuthMethod(m) == AuthToken {
			return true
		}
	}
	return false
}
