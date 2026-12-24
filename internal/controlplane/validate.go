package controlplane

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"rootseal/internal/kms"
)

const dsnSpaces = " \t\n\r\v\f"

// ValidateDatabaseDSN requires a PostgreSQL connection string (URI or
// keyword/value) that verifies the server certificate. Errors never include the
// connection string, which may hold a password.
func ValidateDatabaseDSN(dsn string) error {
	var mode string
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return errors.New("database URL is not valid")
		}
		mode = u.Query().Get("sslmode")
	} else {
		settings, err := parseKeywordValueDSN(dsn)
		if err != nil {
			return err
		}
		mode = settings["sslmode"]
	}

	if !strings.EqualFold(mode, "verify-ca") && !strings.EqualFold(mode, "verify-full") {
		return errors.New("database connection must set sslmode=verify-ca or sslmode=verify-full")
	}
	return nil
}

// parseKeywordValueDSN splits a libpq keyword/value connection string the way
// pgx does, so that a quoted value cannot smuggle in another setting.
func parseKeywordValueDSN(s string) (map[string]string, error) {
	invalid := errors.New("database connection string is not valid")
	unescape := strings.NewReplacer(`\\`, `\`, `\'`, `'`)
	settings := make(map[string]string)

	for s = strings.Trim(s, dsnSpaces); s != ""; s = strings.TrimLeft(s, dsnSpaces) {
		key, rest, found := strings.Cut(s, "=")
		key = strings.Trim(key, dsnSpaces)
		if !found || key == "" {
			return nil, invalid
		}
		s = strings.TrimLeft(rest, dsnSpaces)

		quoted := strings.HasPrefix(s, "'")
		if quoted {
			s = s[1:]
		}
		end := 0
		for ; end < len(s); end++ {
			if quoted && s[end] == '\'' || !quoted && strings.IndexByte(dsnSpaces, s[end]) >= 0 {
				break
			}
			if s[end] == '\\' {
				end++
			}
		}
		if end > len(s) || quoted && end == len(s) {
			return nil, invalid
		}
		settings[key] = unescape.Replace(s[:end])
		if end < len(s) {
			end++
		}
		s = s[end:]
	}
	return settings, nil
}

// ValidateEndpointTLS requires endpoint to be an https URL.
func ValidateEndpointTLS(name, endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("%s must be an https:// URL", name)
	}
	return nil
}

func validateKMSEndpoints(cfg *kms.Config) error {
	if cfg == nil {
		return nil
	}
	endpoints := make(map[string]string)
	if cfg.Vault != nil {
		endpoints["KMS Vault address"] = cfg.Vault.Address
	}
	if cfg.AWS != nil {
		endpoints["KMS AWS endpoint"] = cfg.AWS.Endpoint
	}
	if cfg.Azure != nil {
		endpoints["KMS Azure vault URL"] = cfg.Azure.VaultURL
	}
	if cfg.Fortanix != nil {
		endpoints["KMS Fortanix endpoint"] = cfg.Fortanix.Endpoint
	}
	for name, endpoint := range endpoints {
		if endpoint == "" {
			continue
		}
		if err := ValidateEndpointTLS(name, endpoint); err != nil {
			return err
		}
	}
	return nil
}
