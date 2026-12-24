// Package vault provides a HashiCorp Vault KMS provider
package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	openbao "github.com/openbao/openbao/api/v2"

	"rootseal/internal/kms"
)

func init() {
	kms.RegisterProvider("vault", func(cfg *kms.Config) (kms.Provider, error) {
		return NewProvider(cfg)
	})
}

// Provider implements kms.Provider using HashiCorp Vault Transit
type Provider struct {
	client      *openbao.Client
	transitPath string
	keyName     string
}

// NewProvider creates a new Vault KMS provider
func NewProvider(cfg *kms.Config) (kms.Provider, error) {
	if cfg.Vault == nil {
		return nil, fmt.Errorf("vault configuration is required")
	}

	baoCfg := openbao.DefaultConfig()
	baoCfg.Address = cfg.Vault.Address
	baoCfg.Timeout = 30 * time.Second
	client, err := openbao.NewClient(baoCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create vault client: %w", err)
	}

	if cfg.Vault.Token != "" {
		client.SetToken(cfg.Vault.Token)
	}

	if cfg.Vault.Namespace != "" {
		client.SetNamespace(cfg.Vault.Namespace)
	}

	return &Provider{
		client:      client,
		transitPath: cfg.Vault.TransitPath,
		keyName:     cfg.Vault.KeyName,
	}, nil
}

// NewProviderWithClient creates a provider with an existing Vault client
func NewProviderWithClient(client *openbao.Client, transitPath, keyName string) *Provider {
	return &Provider{
		client:      client,
		transitPath: transitPath,
		keyName:     keyName,
	}
}

// Name returns the provider name
func (p *Provider) Name() string {
	return "vault"
}

// WrapKey encrypts a key using Vault Transit
func (p *Provider) WrapKey(ctx context.Context, plaintext []byte) (*kms.WrapResult, error) {
	encoded := base64.StdEncoding.EncodeToString(plaintext)

	path := fmt.Sprintf("%s/encrypt/%s", strings.Trim(p.transitPath, "/"), p.keyName)
	resp, err := p.client.Logical().WriteWithContext(ctx, path, map[string]any{"plaintext": encoded})
	if err != nil {
		return nil, fmt.Errorf("vault transit encrypt failed: %w", err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from vault transit encrypt")
	}

	ciphertext, ok := resp.Data["ciphertext"].(string)
	if !ok {
		return nil, fmt.Errorf("ciphertext not found in vault response")
	}

	keyVersion := parseKeyVersion(resp.Data["key_version"])

	return &kms.WrapResult{
		Ciphertext: []byte(ciphertext),
		KeyID:      p.keyName,
		KeyVersion: keyVersion,
		Algorithm:  "aes256-gcm96",
		Provider:   "vault",
		Extra: map[string]string{
			"transit_path": p.transitPath,
		},
	}, nil
}

// UnwrapKey decrypts a key using Vault Transit
func (p *Provider) UnwrapKey(ctx context.Context, wrapped *kms.WrappedKey) ([]byte, error) {
	path := fmt.Sprintf("%s/decrypt/%s", strings.Trim(p.transitPath, "/"), p.keyName)
	resp, err := p.client.Logical().WriteWithContext(ctx, path, map[string]any{"ciphertext": string(wrapped.Ciphertext)})
	if err != nil {
		return nil, fmt.Errorf("vault transit decrypt failed: %w", err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from vault transit decrypt")
	}

	plaintextStr, ok := resp.Data["plaintext"].(string)
	if !ok {
		return nil, fmt.Errorf("plaintext not found in vault response")
	}

	plaintext, err := base64.StdEncoding.DecodeString(plaintextStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode plaintext: %w", err)
	}

	return plaintext, nil
}

// GenerateDataKey generates a new data key and wraps it
func (p *Provider) GenerateDataKey(ctx context.Context, keySize int) (*kms.DataKey, error) {
	// Generate random key locally
	plaintext := make([]byte, keySize)
	if _, err := rand.Read(plaintext); err != nil {
		return nil, fmt.Errorf("failed to generate random key: %w", err)
	}

	// Wrap the key
	wrapped, err := p.WrapKey(ctx, plaintext)
	if err != nil {
		// Zero out plaintext on error
		for i := range plaintext {
			plaintext[i] = 0
		}
		return nil, err
	}

	return &kms.DataKey{
		Plaintext: plaintext,
		Wrapped:   wrapped,
	}, nil
}

// Close releases resources
func (p *Provider) Close() error {
	return nil
}

// parseKeyVersion extracts key version from various types
func parseKeyVersion(v interface{}) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case float32:
		return int(val)
	case int:
		return val
	case int32:
		return int(val)
	case int64:
		return int(val)
	case json.Number:
		i, _ := val.Int64()
		return int(i)
	default:
		return 1
	}
}
