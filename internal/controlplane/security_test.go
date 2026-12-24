package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"rootseal/pkg/api"
)

// ctxWithCN returns a context carrying a verified mTLS client CN, mirroring
// what MTLSInterceptor installs in production.
func ctxWithCN(cn string) context.Context {
	return context.WithValue(context.Background(), peerCNKey{}, cn)
}

// --- F1: unattested GetKey path disabled by default ---

func TestGetKey_UnattestedPathDisabled(t *testing.T) {
	s := &server{allowUnattestedGetKey: false}
	_, err := s.GetKey(context.Background(), &api.KeyRequest{VolumeUuid: "v1"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code: got %v want FailedPrecondition", status.Code(err))
	}
}

// --- F2/F8: per-host authorization bound to mTLS identity ---

func newAuthzServer(agent *Agent, getAgentErr error) *server {
	return &server{
		requireAuth: true,
		db: &mockDB{
			getAgent: func(_ context.Context, _ uuid.UUID) (*Agent, error) {
				if getAgentErr != nil {
					return nil, getAgentErr
				}
				return agent, nil
			},
		},
	}
}

func TestAuthorizeVolume_AllowedForBoundIdentity(t *testing.T) {
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := newAuthzServer(&Agent{ID: vol.AgentID, AuthorizedCN: "host-a", Revoked: false}, nil)
	if err := s.authorizeVolume(ctxWithCN("host-a"), "unlock", vol); err != nil {
		t.Fatalf("expected authorization to succeed, got %v", err)
	}
}

func TestAuthorizeVolume_CrossHostDenied(t *testing.T) {
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := newAuthzServer(&Agent{ID: vol.AgentID, AuthorizedCN: "host-a"}, nil)
	// host-b presents a valid cert but is not the bound identity for this volume.
	err := s.authorizeVolume(ctxWithCN("host-b"), "unlock", vol)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}

func TestAuthorizeVolume_NoIdentityDenied(t *testing.T) {
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := newAuthzServer(&Agent{ID: vol.AgentID, AuthorizedCN: "host-a"}, nil)
	err := s.authorizeVolume(context.Background(), "unlock", vol) // no CN
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}

func TestAuthorizeVolume_RevokedHostDenied(t *testing.T) {
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := newAuthzServer(&Agent{ID: vol.AgentID, AuthorizedCN: "host-a", Revoked: true}, nil)
	err := s.authorizeVolume(ctxWithCN("host-a"), "unlock", vol)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}

func TestAuthorizeVolume_UnboundVolumeDenied(t *testing.T) {
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := newAuthzServer(&Agent{ID: vol.AgentID, AuthorizedCN: ""}, nil)
	err := s.authorizeVolume(ctxWithCN("host-a"), "unlock", vol)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}

func TestAuthorizeVolume_SkippedWhenAuthDisabled(t *testing.T) {
	// Explicit insecure dev mode (requireAuth=false) skips the check.
	vol := &Volume{ID: uuid.New(), AgentID: uuid.New(), UUID: "v1"}
	s := &server{requireAuth: false}
	if err := s.authorizeVolume(context.Background(), "unlock", vol); err != nil {
		t.Fatalf("expected nil when requireAuth=false, got %v", err)
	}
}

// --- F7: enrollment token enforcement ---

func TestPostImaging_EnrollmentTokenMissing(t *testing.T) {
	s := &server{requireEnrollmentToken: true}
	_, err := s.PostImaging(context.Background(), &api.PostImagingRequest{
		Hostname:       "h1",
		DevicePath:     "/dev/sda2",
		NewRecoveryKey: []byte("k"),
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code: got %v want Unauthenticated", status.Code(err))
	}
}

func TestPostImaging_EnrollmentTokenReused(t *testing.T) {
	// ConsumeEnrollmentToken fails closed when the token was already used.
	s := &server{
		requireEnrollmentToken: true,
		db: &mockDB{
			consumeEnrollmentTok: func(_ context.Context, _ []byte, _ string) error {
				return status.Error(codes.PermissionDenied, "already used")
			},
		},
	}
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(enrollmentTokenMDKey, "reused-token"))
	_, err := s.PostImaging(ctx, &api.PostImagingRequest{
		Hostname:       "h1",
		DevicePath:     "/dev/sda2",
		NewRecoveryKey: []byte("k"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}

func TestEnrollmentTokenFromContext(t *testing.T) {
	if got := enrollmentTokenFromContext(context.Background()); got != "" {
		t.Fatalf("expected empty token, got %q", got)
	}
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(enrollmentTokenMDKey, "abc123"))
	if got := enrollmentTokenFromContext(ctx); got != "abc123" {
		t.Fatalf("token: got %q want abc123", got)
	}
}

// --- F6: PCR pinning serialization + comparison ---

func TestPCRPinningRoundTrip(t *testing.T) {
	pcrs := []*api.PCRValue{
		{Index: 0, Digest: []byte{0x01, 0x02}},
		{Index: 7, Digest: []byte{0xaa, 0xbb}},
	}
	pinned, err := pcrsToPinned(pcrs)
	if err != nil {
		t.Fatalf("pcrsToPinned: %v", err)
	}

	match, err := pcrsMatchPinned(pinned, pcrs)
	if err != nil {
		t.Fatalf("pcrsMatchPinned: %v", err)
	}
	if !match {
		t.Fatal("expected identical PCRs to match pinned values")
	}
}

func TestPCRPinningMismatch(t *testing.T) {
	orig := []*api.PCRValue{
		{Index: 0, Digest: []byte{0x01, 0x02}},
		{Index: 7, Digest: []byte{0xaa, 0xbb}},
	}
	pinned, err := pcrsToPinned(orig)
	if err != nil {
		t.Fatalf("pcrsToPinned: %v", err)
	}

	tampered := []*api.PCRValue{
		{Index: 0, Digest: []byte{0x01, 0x02}},
		{Index: 7, Digest: []byte{0xde, 0xad}}, // changed
	}
	match, err := pcrsMatchPinned(pinned, tampered)
	if err != nil {
		t.Fatalf("pcrsMatchPinned: %v", err)
	}
	if match {
		t.Fatal("expected tampered PCRs not to match pinned values")
	}
}

// --- F13: secure-by-default config validation ---

func TestConfigValidate_ProductionRequiresMTLS(t *testing.T) {
	cfg := ServerConfig{Production: true, RequiredPCRs: "0,7", EnforcePCRValues: true, VaultRoleID: "r"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production without mTLS to be rejected")
	}
}

func TestConfigValidate_ProductionRequiresPCRPolicy(t *testing.T) {
	cfg := ServerConfig{
		Production:       true,
		TLS:              &TLSConfig{ClientAuth: true, CAFile: "ca.crt"},
		EnforcePCRValues: true,
		VaultRoleID:      "r",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production without PCR policy to be rejected")
	}
}

func TestConfigValidate_ProductionForbidsUnattestedGetKey(t *testing.T) {
	cfg := ServerConfig{
		Production:            true,
		TLS:                   &TLSConfig{ClientAuth: true, CAFile: "ca.crt"},
		RequiredPCRs:          "0,7",
		EnforcePCRValues:      true,
		VaultRoleID:           "r",
		AllowUnattestedGetKey: true,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production with unattested GetKey to be rejected")
	}
}

func TestConfigValidate_ProductionHappyPath(t *testing.T) {
	cfg := ServerConfig{
		Production:       true,
		TLS:              &TLSConfig{ClientAuth: true, CAFile: "ca.crt"},
		RequiredPCRs:     "0,2,4,7",
		EnforcePCRValues: true,
		VaultRoleID:      "r",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid production config, got %v", err)
	}
}

func TestConfigValidate_NonProdRefusesNoTLSUnlessOptIn(t *testing.T) {
	if err := (ServerConfig{Production: false}).Validate(); err == nil {
		t.Fatal("expected non-production without TLS to be rejected unless AllowInsecure")
	}
	if err := (ServerConfig{Production: false, AllowInsecure: true}).Validate(); err != nil {
		t.Fatalf("expected AllowInsecure to permit no-TLS dev mode, got %v", err)
	}
}

// newAKPublic returns a marshaled TPM2B_PUBLIC for a fresh, well-formed AK.
func newAKPublic(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	return tpm2.Marshal(tpm2.New2B(tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Scheme: tpm2.TPMTRSAScheme{
				Scheme: tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
			KeyBits: 2048,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()}),
	}))
}

// --- AK rebind must be rejected before any key material is written ---

func TestPostImaging_RejectsAKRebindBeforeKeyVersionCreation(t *testing.T) {
	agent := &Agent{ID: uuid.New(), Hostname: "h1"}
	vol := &Volume{ID: uuid.New(), AgentID: agent.ID, UUID: "v1"}
	var createdKeyVersion, storedMetadata bool

	s := &server{
		db: &mockDB{
			upsertAgent:           func(_ context.Context, _, _, _ string, _ json.RawMessage) (*Agent, error) { return agent, nil },
			getVolumeByDevicePath: func(_ context.Context, _ uuid.UUID, _ string) (*Volume, error) { return vol, nil },
			getLatestKeyVersion: func(_ context.Context, _ uuid.UUID) (*KeyVersion, error) {
				return &KeyVersion{Version: 1}, nil
			},
			getTPMEnrollment: func(_ context.Context, _ uuid.UUID) (*TPMEnrollment, error) {
				return &TPMEnrollment{AKPublic: []byte("original-ak")}, nil
			},
			createKeyVersion: func(_ context.Context, _ uuid.UUID, version int, _, _ string) (*KeyVersion, error) {
				createdKeyVersion = true
				return &KeyVersion{Version: version}, nil
			},
			createTPMEnrollment: func(_ context.Context, _ uuid.UUID, _, _, _, _ []byte) (*TPMEnrollment, error) {
				return nil, ErrAKRebind
			},
		},
		vaultService: &mockKeyStore{
			wrapKey: func(_ context.Context, _ []byte) (*EncryptResponse, error) {
				return &EncryptResponse{Ciphertext: "c", KeyVersion: 1}, nil
			},
			storeKeyMetadata: func(_ context.Context, _ string, _ map[string]interface{}) error {
				storedMetadata = true
				return nil
			},
		},
	}

	_, err := s.PostImaging(context.Background(), &api.PostImagingRequest{
		Hostname:       "h1",
		DevicePath:     "/dev/sda2",
		NewRecoveryKey: []byte("k"),
		TpmEnrollment:  &api.TPMEnrollment{AkPublic: newAKPublic(t)},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("code: got %v want PermissionDenied", status.Code(err))
	}
	if createdKeyVersion {
		t.Error("CreateKeyVersion was called for a rejected AK rebind")
	}
	if storedMetadata {
		t.Error("StoreKeyMetadata was called for a rejected AK rebind")
	}
}

func TestPostImaging_ProductionRequiresTPMEnrollment(t *testing.T) {
	agent := &Agent{ID: uuid.New(), Hostname: "h1"}
	vol := &Volume{ID: uuid.New(), AgentID: agent.ID, UUID: "v1"}

	s := &server{
		requireAuth:            true,
		requireEnrollmentToken: true,
		enforcePCRValues:       true,
		db: &mockDB{
			upsertAgent:           func(_ context.Context, _, _, _ string, _ json.RawMessage) (*Agent, error) { return agent, nil },
			getVolumeByDevicePath: func(_ context.Context, _ uuid.UUID, _ string) (*Volume, error) { return nil, nil },
			upsertVolume:          func(_ context.Context, _ uuid.UUID, _, _ string) (*Volume, error) { return vol, nil },
			createKeyVersion: func(_ context.Context, _ uuid.UUID, version int, _, _ string) (*KeyVersion, error) {
				return &KeyVersion{Version: version}, nil
			},
		},
		vaultService: &mockKeyStore{
			wrapKey: func(_ context.Context, _ []byte) (*EncryptResponse, error) {
				return &EncryptResponse{Ciphertext: "c", KeyVersion: 1}, nil
			},
			storeKeyMetadata: func(_ context.Context, _ string, _ map[string]interface{}) error { return nil },
		},
	}

	ctx := metadata.NewIncomingContext(ctxWithCN("h1"), metadata.Pairs(enrollmentTokenMDKey, "token"))
	_, err := s.PostImaging(ctx, &api.PostImagingRequest{
		Hostname:       "h1",
		DevicePath:     "/dev/sda2",
		NewRecoveryKey: []byte("k"),
		TpmEnrollment:  nil,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code: got %v want InvalidArgument", status.Code(err))
	}
}

func TestPCRPinning_RejectsEmptyPinnedMap(t *testing.T) {
	match, err := pcrsMatchPinned([]byte("{}"), []*api.PCRValue{{Index: 0, Digest: make([]byte, 32)}})
	if match && err == nil {
		t.Error("pcrsMatchPinned: empty pinned map matched arbitrary PCRs")
	}
	if _, err := pcrsToPinned(nil); err == nil {
		t.Error("pcrsToPinned(nil): expected error, got nil")
	}
}

func TestAttest_DisabledInProduction(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Attest panicked instead of returning Unimplemented: %v", r)
		}
	}()

	s := &server{requireAuth: true}
	_, err := s.Attest(ctxWithCN("host-a"), &api.AttestationRequest{RoleId: "r", SecretId: "s"})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("code: got %v want Unimplemented", status.Code(err))
	}
}

func TestConfigValidate_ProductionRejectsSSLModeDisable(t *testing.T) {
	cfg := ServerConfig{
		Production:       true,
		DatabaseURL:      "postgres://u:p@db/rootseal?sslmode=disable",
		TLS:              &TLSConfig{ClientAuth: true, CAFile: "ca.crt"},
		RequiredPCRs:     "0,7",
		EnforcePCRValues: true,
		VaultRoleID:      "r",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production with sslmode=disable to be rejected")
	}
}

func TestGetNonce_NoVolumeEnumeration(t *testing.T) {
	s := &server{
		requireAuth: true,
		db: &mockDB{
			getVolumeByUUID: func(_ context.Context, _ string) (*Volume, error) {
				return nil, errors.New("volume not found")
			},
		},
	}
	_, err := s.GetNonce(ctxWithCN("host-a"), &api.NonceRequest{VolumeUuid: "nonexistent"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code: got %v want PermissionDenied", status.Code(err))
	}
}
