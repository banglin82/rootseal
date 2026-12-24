package controlplane

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	openbao "github.com/openbao/openbao/api/v2"
)

// VaultService handles Vault operations
type VaultService struct {
	client      *openbao.Client
	transitPath string
	keyName     string
	kvPath      string
}

// NewVaultService creates a new Vault service
func NewVaultService(client *openbao.Client, transitPath, keyName, kvPath string) *VaultService {
	return &VaultService{
		client:      client,
		transitPath: transitPath,
		keyName:     keyName,
		kvPath:      kvPath,
	}
}

// EncryptResponse represents the response from Vault Transit encrypt
type EncryptResponse struct {
	Ciphertext string
	KeyVersion int
}

// WrapKey encrypts a key using Vault Transit
func (v *VaultService) WrapKey(ctx context.Context, plaintext []byte) (*EncryptResponse, error) {
	// Base64 encode the plaintext as required by Vault Transit
	encoded := base64.StdEncoding.EncodeToString(plaintext)

	path := fmt.Sprintf("%s/encrypt/%s", strings.Trim(v.transitPath, "/"), v.keyName)
	resp, err := v.client.Logical().WriteWithContext(ctx, path, map[string]any{"plaintext": encoded})
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key with Vault Transit: %w", err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from Vault Transit encrypt")
	}

	ciphertext, ok := resp.Data["ciphertext"].(string)
	if !ok {
		return nil, fmt.Errorf("ciphertext not found in response")
	}

	keyVersion, err := parseKeyVersion(resp.Data["key_version"])
	if err != nil {
		return nil, err
	}

	return &EncryptResponse{
		Ciphertext: ciphertext,
		KeyVersion: keyVersion,
	}, nil
}

// UnwrapKey decrypts a key using Vault Transit
func (v *VaultService) UnwrapKey(ctx context.Context, ciphertext string) ([]byte, error) {
	path := fmt.Sprintf("%s/decrypt/%s", strings.Trim(v.transitPath, "/"), v.keyName)
	resp, err := v.client.Logical().WriteWithContext(ctx, path, map[string]any{"ciphertext": ciphertext})
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key with Vault Transit: %w", err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from Vault Transit decrypt")
	}

	// Base64 decode the plaintext
	plaintextStr, ok := resp.Data["plaintext"].(string)
	if !ok {
		return nil, fmt.Errorf("plaintext not found in response")
	}

	plaintext, err := base64.StdEncoding.DecodeString(plaintextStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode plaintext from Vault: %w", err)
	}

	return plaintext, nil
}

// StoreKeyMetadata stores key metadata in Vault KV
func (v *VaultService) StoreKeyMetadata(ctx context.Context, path string, metadata map[string]interface{}) error {
	_, err := v.client.KVv2(v.kvPath).Put(ctx, path, metadata)
	if err != nil {
		return fmt.Errorf("failed to store key metadata in Vault KV: %w", err)
	}

	return nil
}

// parseKeyVersion converts the key_version field from a Vault Transit response
// into an int. Vault may return it as float64, int variants, json.Number, or nil.
func parseKeyVersion(v interface{}) (int, error) {
	switch kv := v.(type) {
	case float64:
		return int(kv), nil
	case float32:
		return int(kv), nil
	case int:
		return kv, nil
	case int32:
		return int(kv), nil
	case int64:
		return int(kv), nil
	case json.Number:
		i, err := kv.Int64()
		if err != nil {
			return 0, fmt.Errorf("failed to parse key_version as int: %w", err)
		}
		return int(i), nil
	case nil:
		return 1, nil
	default:
		return 0, fmt.Errorf("key_version unexpected type %T (value: %v) in response", v, v)
	}
}

// GetKeyMetadata retrieves key metadata from Vault KV
func (v *VaultService) GetKeyMetadata(ctx context.Context, path string) (map[string]interface{}, error) {
	secret, err := v.client.KVv2(v.kvPath).Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("failed to read key metadata from Vault KV: %w", err)
	}
	if secret == nil {
		return nil, fmt.Errorf("empty response from Vault KV")
	}

	return secret.Data, nil
}
