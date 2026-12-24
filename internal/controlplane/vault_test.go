package controlplane

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	openbao "github.com/openbao/openbao/api/v2"
)

// newFakeVault returns a client for a fake server that checks each request's
// method and path and replies with status and body. The decoded request body is
// stored in got.
func newFakeVault(t *testing.T, method, path string, status int, body string, got *map[string]any) *openbao.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method || r.URL.Path != path {
			t.Errorf("request: got %s %s want %s %s", r.Method, r.URL.Path, method, path)
		}
		if got != nil {
			if err := json.NewDecoder(r.Body).Decode(got); err != nil {
				t.Errorf("decode request: %v", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	cfg := openbao.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 0
	client, err := openbao.NewClient(cfg)
	if err != nil {
		t.Fatalf("openbao.NewClient: %v", err)
	}
	return client
}

// Failure replies shared by the error-path tests.
var vaultFailures = map[string]struct {
	status int
	body   string
}{
	"server error": {http.StatusInternalServerError, `{"errors":["boom"]}`},
	"forbidden":    {http.StatusForbidden, `{"errors":["permission denied"]}`},
	"not found":    {http.StatusNotFound, `{"errors":[]}`},
	"no content":   {http.StatusNoContent, ""},
	"empty data":   {http.StatusOK, `{"data":{}}`},
}

func TestVaultService_WrapKey(t *testing.T) {
	var got map[string]any
	client := newFakeVault(t, http.MethodPut, "/v1/transit/encrypt/recovery-key", http.StatusOK,
		`{"data":{"ciphertext":"vault:v3:abc","key_version":3}}`, &got)

	// Slashes around the mount path must not reach the request path.
	resp, err := NewVaultService(client, "/transit/", "recovery-key", "kv").WrapKey(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	if resp.Ciphertext != "vault:v3:abc" || resp.KeyVersion != 3 {
		t.Errorf("response: got %+v", resp)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("secret")); got["plaintext"] != want {
		t.Errorf("plaintext: got %v want %s", got["plaintext"], want)
	}
}

func TestVaultService_UnwrapKey(t *testing.T) {
	var got map[string]any
	client := newFakeVault(t, http.MethodPut, "/v1/transit/decrypt/recovery-key", http.StatusOK,
		`{"data":{"plaintext":"c2VjcmV0"}}`, &got)

	plaintext, err := NewVaultService(client, "transit", "recovery-key", "kv").UnwrapKey(context.Background(), "vault:v1:abc")
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if string(plaintext) != "secret" || got["ciphertext"] != "vault:v1:abc" {
		t.Errorf("got plaintext %q, request %v", plaintext, got)
	}
}

func TestVaultService_TransitErrors(t *testing.T) {
	for name, reply := range vaultFailures {
		t.Run(name, func(t *testing.T) {
			wrap := newFakeVault(t, http.MethodPut, "/v1/transit/encrypt/k", reply.status, reply.body, nil)
			if _, err := NewVaultService(wrap, "transit", "k", "kv").WrapKey(context.Background(), []byte("s")); err == nil {
				t.Error("WrapKey: expected error")
			}
			unwrap := newFakeVault(t, http.MethodPut, "/v1/transit/decrypt/k", reply.status, reply.body, nil)
			if _, err := NewVaultService(unwrap, "transit", "k", "kv").UnwrapKey(context.Background(), "c"); err == nil {
				t.Error("UnwrapKey: expected error")
			}
		})
	}
}

func TestVaultService_StoreKeyMetadata(t *testing.T) {
	var got map[string]any
	client := newFakeVault(t, http.MethodPut, "/v1/kv/data/volumes/u/v1", http.StatusOK,
		`{"data":{"version":1,"created_time":"2026-01-01T00:00:00Z","deletion_time":"","destroyed":false}}`, &got)

	err := NewVaultService(client, "transit", "k", "kv").StoreKeyMetadata(context.Background(), "volumes/u/v1",
		map[string]interface{}{"hostname": "h1"})
	if err != nil {
		t.Fatalf("StoreKeyMetadata: %v", err)
	}
	if data, ok := got["data"].(map[string]any); !ok || data["hostname"] != "h1" {
		t.Errorf("request body: got %v", got)
	}
}

func TestVaultService_GetKeyMetadata(t *testing.T) {
	client := newFakeVault(t, http.MethodGet, "/v1/kv/data/volumes/u/v1", http.StatusOK,
		`{"data":{"data":{"hostname":"h1"},"metadata":{"version":1,"created_time":"2026-01-01T00:00:00Z","deletion_time":"","destroyed":false}}}`, nil)

	data, err := NewVaultService(client, "transit", "k", "kv").GetKeyMetadata(context.Background(), "volumes/u/v1")
	if err != nil {
		t.Fatalf("GetKeyMetadata: %v", err)
	}
	if data["hostname"] != "h1" {
		t.Errorf("data: got %v", data)
	}
}

func TestVaultService_KVErrors(t *testing.T) {
	for _, name := range []string{"server error", "forbidden", "not found"} {
		t.Run(name, func(t *testing.T) {
			reply := vaultFailures[name]
			put := newFakeVault(t, http.MethodPut, "/v1/kv/data/p", reply.status, reply.body, nil)
			if err := NewVaultService(put, "transit", "k", "kv").StoreKeyMetadata(context.Background(), "p", nil); err == nil {
				t.Error("StoreKeyMetadata: expected error")
			}
			get := newFakeVault(t, http.MethodGet, "/v1/kv/data/p", reply.status, reply.body, nil)
			if _, err := NewVaultService(get, "transit", "k", "kv").GetKeyMetadata(context.Background(), "p"); err == nil {
				t.Error("GetKeyMetadata: expected error")
			}
		})
	}
}

func TestAppRoleLogin(t *testing.T) {
	var got map[string]any
	client := newFakeVault(t, http.MethodPut, "/v1/auth/approle/login", http.StatusOK,
		`{"auth":{"client_token":"tok","lease_duration":3600}}`, &got)

	auth, err := appRoleLogin(context.Background(), client, "role", "secret")
	if err != nil {
		t.Fatalf("appRoleLogin: %v", err)
	}
	if auth.ClientToken != "tok" || auth.LeaseDuration != 3600 {
		t.Errorf("auth: got %+v", auth)
	}
	if got["role_id"] != "role" || got["secret_id"] != "secret" {
		t.Errorf("request body: got %v", got)
	}
}

func TestAppRoleLogin_Errors(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"bad credentials": {http.StatusBadRequest, `{"errors":["invalid role or secret ID"]}`},
		"no content":      {http.StatusNoContent, ""},
		"no auth":         {http.StatusOK, `{"data":{}}`},
		"empty token":     {http.StatusOK, `{"auth":{"client_token":""}}`},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			client := newFakeVault(t, http.MethodPut, "/v1/auth/approle/login", reply.status, reply.body, nil)
			if _, err := appRoleLogin(context.Background(), client, "role", "secret"); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestParseKeyVersion_Float64(t *testing.T) {
	v, err := parseKeyVersion(float64(3))
	if err != nil || v != 3 {
		t.Errorf("float64: got (%d, %v) want (3, nil)", v, err)
	}
}

func TestParseKeyVersion_Float32(t *testing.T) {
	v, err := parseKeyVersion(float32(5))
	if err != nil || v != 5 {
		t.Errorf("float32: got (%d, %v) want (5, nil)", v, err)
	}
}

func TestParseKeyVersion_Int(t *testing.T) {
	v, err := parseKeyVersion(int(7))
	if err != nil || v != 7 {
		t.Errorf("int: got (%d, %v) want (7, nil)", v, err)
	}
}

func TestParseKeyVersion_Int32(t *testing.T) {
	v, err := parseKeyVersion(int32(2))
	if err != nil || v != 2 {
		t.Errorf("int32: got (%d, %v) want (2, nil)", v, err)
	}
}

func TestParseKeyVersion_Int64(t *testing.T) {
	v, err := parseKeyVersion(int64(10))
	if err != nil || v != 10 {
		t.Errorf("int64: got (%d, %v) want (10, nil)", v, err)
	}
}

func TestParseKeyVersion_JsonNumber(t *testing.T) {
	v, err := parseKeyVersion(json.Number("4"))
	if err != nil || v != 4 {
		t.Errorf("json.Number: got (%d, %v) want (4, nil)", v, err)
	}
}

func TestParseKeyVersion_JsonNumber_Invalid(t *testing.T) {
	_, err := parseKeyVersion(json.Number("notanumber"))
	if err == nil {
		t.Error("expected error for invalid json.Number")
	}
}

func TestParseKeyVersion_Nil(t *testing.T) {
	v, err := parseKeyVersion(nil)
	if err != nil || v != 1 {
		t.Errorf("nil: got (%d, %v) want (1, nil)", v, err)
	}
}

func TestParseKeyVersion_UnknownType(t *testing.T) {
	_, err := parseKeyVersion("a string")
	if err == nil {
		t.Error("expected error for unknown type")
	}
}
