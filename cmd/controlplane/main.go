package main

import (
	"fmt"
	"log"
	"os"

	"rootseal/internal/controlplane"
	"rootseal/internal/kms"

	// Import KMS providers to register them via init()
	_ "rootseal/internal/kms/aws-kms"
	_ "rootseal/internal/kms/azure-key-vault"
	_ "rootseal/internal/kms/fortanix-sdkms"
	_ "rootseal/internal/kms/vault"
)

// Set at build time with -ldflags "-X main.version=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	// Admin subcommands operate out-of-band against the database (mint
	// single-use enrollment tokens, revoke a host). They are intentionally
	// separate from the network-facing server surface.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Printf("rootseal-controlplane %s (commit %s, built %s)\n", version, commit, date)
			return
		case "mint-enrollment-token":
			runMintEnrollmentToken(os.Args[2:])
			return
		case "revoke-host":
			runRevokeHost(os.Args[2:])
			return
		}
	}

	// Get configuration from environment variables
	dbConnStr := os.Getenv("DATABASE_URL")
	if dbConnStr == "" {
		dbConnStr = "postgres://rootseal:rootseal@localhost:5432/rootseal?sslmode=verify-full" // #nosec G101 -- dev default, not a production credential
	}

	vaultAddr := os.Getenv("VAULT_ADDR")
	if vaultAddr == "" {
		vaultAddr = "https://127.0.0.1:8200"
	}

	vaultToken := os.Getenv("VAULT_TOKEN")
	vaultRoleID := os.Getenv("VAULT_ROLE_ID")
	vaultSecretID := os.Getenv("VAULT_SECRET_ID")
	if vaultRoleID == "" && vaultToken == "" {
		log.Fatal("vault auth required: set VAULT_ROLE_ID+VAULT_SECRET_ID or VAULT_TOKEN")
	}

	// TPM PCR policy configuration
	requiredPCRs := os.Getenv("TPM_REQUIRED_PCRS")
	enforcePCRValues := os.Getenv("TPM_ENFORCE_PCR_VALUES") == "true"

	// KMS provider configuration
	// KMS_PROVIDER: "vault" (default), "aws-kms", "azure-keyvault", "fortanix-sdkms"
	kmsProvider := os.Getenv("KMS_PROVIDER")
	if kmsProvider == "" {
		kmsProvider = "vault"
	}

	var kmsCfg *kms.Config
	switch kmsProvider {
	case "vault":
		kmsCfg = &kms.Config{
			Provider: "vault",
			Vault: &kms.VaultConfig{
				Address:     vaultAddr,
				Token:       vaultToken,
				TransitPath: getEnvOrDefault("KMS_VAULT_TRANSIT_PATH", "transit"),
				KeyName:     getEnvOrDefault("KMS_VAULT_KEY_NAME", "recovery-key"),
				Namespace:   os.Getenv("KMS_VAULT_NAMESPACE"),
			},
		}
	case "aws-kms":
		kmsCfg = &kms.Config{
			Provider: "aws-kms",
			AWS: &kms.AWSConfig{
				Region:          getEnvOrDefault("AWS_REGION", "us-east-1"),
				KeyID:           os.Getenv("KMS_AWS_KEY_ID"),
				AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
				SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
				SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
				Endpoint:        os.Getenv("KMS_AWS_ENDPOINT"),
			},
		}
	case "azure-keyvault":
		kmsCfg = &kms.Config{
			Provider: "azure-keyvault",
			Azure: &kms.AzureConfig{
				VaultURL:   os.Getenv("KMS_AZURE_VAULT_URL"),
				KeyName:    os.Getenv("KMS_AZURE_KEY_NAME"),
				KeyVersion: os.Getenv("KMS_AZURE_KEY_VERSION"),
				TenantID:   os.Getenv("AZURE_TENANT_ID"),
				ClientID:   os.Getenv("AZURE_CLIENT_ID"),
			},
		}
	case "fortanix-sdkms":
		kmsCfg = &kms.Config{
			Provider: "fortanix-sdkms",
			Fortanix: &kms.FortanixConfig{
				Endpoint: os.Getenv("KMS_FORTANIX_ENDPOINT"),
				APIKey:   os.Getenv("KMS_FORTANIX_API_KEY"),
				KeyID:    os.Getenv("KMS_FORTANIX_KEY_ID"),
				GroupID:  os.Getenv("KMS_FORTANIX_GROUP_ID"),
			},
		}
	default:
		log.Fatalf("unknown KMS provider: %q", kmsProvider) // #nosec G706 -- %q escapes control characters
	}

	// TLS configuration
	var tlsCfg *controlplane.TLSConfig
	tlsCert := os.Getenv("TLS_CERT_FILE")
	tlsKey := os.Getenv("TLS_KEY_FILE")
	tlsCA := os.Getenv("TLS_CA_FILE")
	if tlsCert != "" && tlsKey != "" {
		tlsCfg = &controlplane.TLSConfig{
			CertFile:   tlsCert,
			KeyFile:    tlsKey,
			CAFile:     tlsCA,
			ClientAuth: os.Getenv("TLS_CLIENT_AUTH") != "false", // default: require mTLS
		}
	} else {
		log.Println("WARNING: TLS_CERT_FILE / TLS_KEY_FILE not set — running WITHOUT TLS (insecure)")
	}

	production := os.Getenv("ROOTSEAL_PRODUCTION") != "false"

	cfg := controlplane.ServerConfig{
		DatabaseURL:      dbConnStr,
		VaultAddr:        vaultAddr,
		VaultToken:       vaultToken,
		VaultRoleID:      vaultRoleID,
		VaultSecretID:    vaultSecretID,
		RequiredPCRs:     requiredPCRs,
		EnforcePCRValues: enforcePCRValues,
		EKCertCAFile:     os.Getenv("EK_CERT_CA_FILE"),
		EKVerifyStrict:   ekVerifyStrictFromEnv(production),
		KMSProvider:      kmsProvider,
		KMSConfig:        kmsCfg,
		TLS:              tlsCfg,
		Debug:            os.Getenv("ROOTSEAL_DEBUG") == "true",

		// Secure-by-default operating mode. Production (the default) requires
		// mTLS, attestation, a non-empty enforced PCR policy, and Vault auth;
		// the server refuses to start otherwise. Set ROOTSEAL_PRODUCTION=false
		// for an explicit, loudly-warned dev mode.
		Production:             production,
		AllowInsecure:          os.Getenv("ROOTSEAL_ALLOW_INSECURE") == "true",
		AllowUnattestedGetKey:  os.Getenv("ROOTSEAL_ALLOW_UNATTESTED_GETKEY") == "true",
		RequireEnrollmentToken: os.Getenv("ROOTSEAL_REQUIRE_ENROLLMENT_TOKEN") != "false",
	}

	if err := controlplane.NewServerWithConfig(cfg); err != nil {
		log.Fatalf("failed to start server: %v", err)
	}
}

// ekVerifyStrictFromEnv defaults EK_VERIFY_STRICT to on in production.
func ekVerifyStrictFromEnv(production bool) bool {
	value := os.Getenv("EK_VERIFY_STRICT")
	return value == "true" || (production && value == "")
}

func getEnvOrDefault(key, defaultValue string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultValue
}
