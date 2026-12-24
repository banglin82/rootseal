package controlplane

import (
	"strings"
	"testing"

	"rootseal/internal/kms"
)

// productionConfig returns a configuration that passes production validation.
func productionConfig() ServerConfig {
	return ServerConfig{
		Production:       true,
		DatabaseURL:      "postgres://u:p@db/rootseal?sslmode=verify-full",
		VaultAddr:        "https://vault:8200",
		VaultRoleID:      "role",
		VaultSecretID:    "secret",
		TLS:              &TLSConfig{ClientAuth: true, CAFile: "ca.crt"},
		RequiredPCRs:     "0,7",
		EnforcePCRValues: true,
		EKCertCAFile:     "ek-ca.pem",
		EKVerifyStrict:   true,
	}
}

func TestValidateDatabaseDSN(t *testing.T) {
	accepted := []string{
		"postgres://u:p@db/rootseal?sslmode=verify-full",
		"postgresql://u:p@db/rootseal?connect_timeout=5&sslmode=verify-ca",
		"postgres://u:p@db/rootseal?sslmode=VERIFY-FULL",
		"host=db user=u sslmode=verify-full",
		"host=db sslmode = 'verify-ca' dbname=rootseal  ",
		`password='a \' quote' sslmode=verify-full`,
		"sslmode=disable sslmode=verify-full",
	}
	for _, dsn := range accepted {
		if err := ValidateDatabaseDSN(dsn); err != nil {
			t.Errorf("%q: unexpected error: %v", dsn, err)
		}
	}

	rejected := []string{
		"",
		"postgres://u:p@db/rootseal",
		"postgres://u:p@db/rootseal?sslmode=disable",
		"postgres://u:p@db/rootseal?sslmode=allow",
		"postgres://u:p@db/rootseal?sslmode=prefer",
		"postgres://u:p@db/rootseal?sslmode=require",
		"postgres://u:p@db/rootseal?SSLMode=verify-full",
		"postgres://u:p@db/rootseal?sslmode=disable&sslmode=verify-full",
		"host=db",
		"host=db sslmode=require",
		"sslmode=verify-full sslmode=disable",
		"host=db password='x sslmode=verify-full'",
		`host=db password=x\ sslmode=verify-full`,
		"host=db password='unterminated sslmode=verify-full",
		"not a dsn",
	}
	for _, dsn := range rejected {
		if err := ValidateDatabaseDSN(dsn); err == nil {
			t.Errorf("%q: expected error", dsn)
		}
	}
}

func TestValidateDatabaseDSN_ErrorOmitsPassword(t *testing.T) {
	err := ValidateDatabaseDSN("postgres://u:hunter2@db:bad port/rootseal")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateEndpointTLS(t *testing.T) {
	for _, endpoint := range []string{"https://vault:8200", "HTTPS://vault"} {
		if err := ValidateEndpointTLS("vault", endpoint); err != nil {
			t.Errorf("%q: unexpected error: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"", "http://vault:8200", "vault:8200", "https://", "unix:///run/vault.sock"} {
		if err := ValidateEndpointTLS("vault", endpoint); err == nil {
			t.Errorf("%q: expected error", endpoint)
		}
	}
}

func TestConfigValidate_Production(t *testing.T) {
	if err := productionConfig().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	cases := map[string]func(*ServerConfig){
		"database without verification": func(c *ServerConfig) { c.DatabaseURL = "postgres://db/r?sslmode=require" },
		"database URL missing":          func(c *ServerConfig) { c.DatabaseURL = "" },
		"plaintext Vault":               func(c *ServerConfig) { c.VaultAddr = "http://vault:8200" },
		"static token": func(c *ServerConfig) {
			c.VaultRoleID, c.VaultSecretID, c.VaultToken = "", "", "root"
		},
		"static token beside AppRole": func(c *ServerConfig) { c.VaultToken = "root" },
		"no role ID":                  func(c *ServerConfig) { c.VaultRoleID = "" },
		"no secret ID":                func(c *ServerConfig) { c.VaultSecretID = "" },
		"EK verification not strict":  func(c *ServerConfig) { c.EKVerifyStrict = false },
		"no EK CA file":               func(c *ServerConfig) { c.EKCertCAFile = "" },
		"plaintext KMS Vault": func(c *ServerConfig) {
			c.KMSConfig = &kms.Config{Vault: &kms.VaultConfig{Address: "http://vault"}}
		},
		"plaintext AWS endpoint": func(c *ServerConfig) {
			c.KMSConfig = &kms.Config{AWS: &kms.AWSConfig{Endpoint: "http://kms"}}
		},
		"plaintext Azure URL": func(c *ServerConfig) {
			c.KMSConfig = &kms.Config{Azure: &kms.AzureConfig{VaultURL: "http://kv"}}
		},
		"plaintext Fortanix endpoint": func(c *ServerConfig) {
			c.KMSConfig = &kms.Config{Fortanix: &kms.FortanixConfig{Endpoint: "http://sdkms"}}
		},
	}
	for name, mutate := range cases {
		cfg := productionConfig()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}

	cfg := productionConfig()
	cfg.KMSConfig = &kms.Config{AWS: &kms.AWSConfig{Region: "us-east-1"}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("default AWS endpoint rejected: %v", err)
	}
}
