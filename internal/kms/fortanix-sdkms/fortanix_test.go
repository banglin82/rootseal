package fortanix

import (
	"context"
	"testing"

	"rootseal/internal/kms"
)

func newTestProvider(t *testing.T) kms.Provider {
	t.Helper()
	p, err := NewProvider(&kms.Config{
		Provider: "fortanix-sdkms",
		Fortanix: &kms.FortanixConfig{Endpoint: "http://127.0.0.1:0", APIKey: "test", KeyID: "k"},
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	return p
}

func TestUnwrapKey_RejectsNegativeIVOrTagLen(t *testing.T) {
	p := newTestProvider(t)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("UnwrapKey panicked on negative iv_len: %v", r)
		}
	}()

	_, err := p.UnwrapKey(context.Background(), &kms.WrappedKey{
		Ciphertext: make([]byte, 32),
		Extra:      map[string]string{"iv_len": "-1", "tag_len": "16"},
	})
	if err == nil {
		t.Fatal("UnwrapKey: expected error for negative iv_len, got nil")
	}
}

func TestNewProvider_HasHTTPTimeout(t *testing.T) {
	p := newTestProvider(t)
	if timeout := p.(*Provider).client.Timeout; timeout <= 0 {
		t.Fatalf("http client timeout: got %v want > 0", timeout)
	}
}
