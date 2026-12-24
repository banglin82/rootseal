package controlplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"rootseal/internal/kms"
	"rootseal/internal/tpm2"
	"rootseal/pkg/api"

	"github.com/google/uuid"
	openbao "github.com/openbao/openbao/api/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
)

// DBStore is the subset of *DB methods used by server handlers.
type DBStore interface {
	GetVolumeByUUID(ctx context.Context, volumeUUID string) (*Volume, error)
	GetKeyVersion(ctx context.Context, volumeID uuid.UUID, version int) (*KeyVersion, error)
	CreateNonce(ctx context.Context, volumeID uuid.UUID, nonce []byte) error
	ValidateAndConsumeNonce(ctx context.Context, volumeID uuid.UUID, nonce []byte) error
	GetTPMEnrollment(ctx context.Context, volumeID uuid.UUID) (*TPMEnrollment, error)
	UpsertAgent(ctx context.Context, hostname, serial, authorizedCN string, labels json.RawMessage) (*Agent, error)
	GetAgent(ctx context.Context, agentID uuid.UUID) (*Agent, error)
	GetVolumeByDevicePath(ctx context.Context, agentID uuid.UUID, devicePath string) (*Volume, error)
	GetLatestKeyVersion(ctx context.Context, volumeID uuid.UUID) (*KeyVersion, error)
	UpsertVolume(ctx context.Context, agentID uuid.UUID, devicePath, volumeUUID string) (*Volume, error)
	CreateKeyVersion(ctx context.Context, volumeID uuid.UUID, version int, vaultKeyID, wrappedKey string) (*KeyVersion, error)
	CreateTPMEnrollment(ctx context.Context, volumeID uuid.UUID, ekPublic, ekCert, akPublic, akName []byte) (*TPMEnrollment, error)
	PinTPMEnrollmentPCRs(ctx context.Context, volumeID uuid.UUID, pinnedPCRs []byte) error
	ConsumeEnrollmentToken(ctx context.Context, tokenHash []byte, cn string) error
}

// KeyStore wraps key encryption/decryption operations.
type KeyStore interface {
	WrapKey(ctx context.Context, plaintext []byte) (*EncryptResponse, error)
	UnwrapKey(ctx context.Context, ciphertext string) ([]byte, error)
	StoreKeyMetadata(ctx context.Context, path string, metadata map[string]interface{}) error
}

// QuoteVerifier verifies TPM quotes during attestation.
type QuoteVerifier interface {
	VerifyQuote(akPublicBytes []byte, nonce []byte, quote *api.TPMQuote) error
}

// server is used to implement api.LuksManagerServer.
type server struct {
	api.UnimplementedLuksManagerServer
	api.UnimplementedAgentServiceServer
	vaultClient    *openbao.Client
	vaultService   KeyStore
	kmsProvider    kms.Provider
	db             DBStore
	pcrPolicy      *tpm2.PCRPolicy
	quoteVerifier  QuoteVerifier
	ekTrustStore   *x509.CertPool // Trusted TPM manufacturer CA certs for EK verification
	ekVerifyStrict bool           // If true, reject enrollments without a valid EK cert

	// Security policy (set from ServerConfig; secure-by-default).
	production             bool // Running with ServerConfig.Production
	requireAuth            bool // Enforce per-volume mTLS-identity authorization on key access
	allowUnattestedGetKey  bool // Allow the legacy GetKey path that returns a key without TPM attestation
	requireEnrollmentToken bool // Require a valid single-use enrollment token for PostImaging
	enforcePCRValues       bool // Pin and enforce per-volume PCR digests on attestation
}

// Attest implements api.LuksManagerServer.
// The server validates the AppRole credentials against Vault but does NOT
// return the raw Vault token to the caller. Instead it returns a short-lived,
// opaque server-side session identifier that the agent can present in
// subsequent RPCs if needed.  Keeping the Vault token server-side prevents
// agents from having direct Vault access.
func (s *server) Attest(ctx context.Context, in *api.AttestationRequest) (*api.AttestationResponse, error) {
	slog.Info("received attestation request")

	if s.production || s.requireAuth || s.vaultClient == nil {
		return nil, status.Error(codes.Unimplemented, "Attest RPC is disabled")
	}

	_, err := appRoleLogin(ctx, s.vaultClient, in.GetRoleId(), in.GetSecretId())
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "vault AppRole login failed")
	}

	// Generate a random opaque token instead of returning the Vault token.
	sessionToken := make([]byte, 32)
	if _, err := rand.Read(sessionToken); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to generate session token")
	}

	return &api.AttestationResponse{Token: fmt.Sprintf("rs-%x", sessionToken)}, nil
}

// GetKey implements api.LuksManagerServer - retrieves wrapped key for NBDE unlock
func (s *server) GetKey(ctx context.Context, in *api.KeyRequest) (*api.KeyResponse, error) {
	slog.Info("received key request", "volume_uuid", in.GetVolumeUuid(), "hostname", in.GetHostname(), "version", in.GetVersion())

	volumeUUID := in.GetVolumeUuid()
	if volumeUUID == "" {
		return nil, status.Errorf(codes.InvalidArgument, "volume_uuid is required")
	}

	// The unattested key path returns a disk key with no proof the requester is
	// running on the enrolled, measured host. It is disabled by default and may
	// only be enabled in an explicit, non-production dev mode.
	if !s.allowUnattestedGetKey {
		auditDeny("unlock", volumeUUID, "", "unattested GetKey disabled; use GetKeyWithAttestation")
		return nil, status.Errorf(codes.FailedPrecondition, "TPM attestation required: use GetKeyWithAttestation")
	}

	// Look up the volume in the database
	volume, err := s.db.GetVolumeByUUID(ctx, volumeUUID)
	if err != nil {
		return nil, s.volumeLookupError(volumeUUID, err)
	}

	// Enforce per-host authorization bound to the enrolled mTLS identity.
	if err := s.authorizeVolume(ctx, "unlock", volume); err != nil {
		return nil, err
	}

	// Get the requested key version (0 = latest)
	requestedVersion := int(in.GetVersion())
	keyVersion, err := s.db.GetKeyVersion(ctx, volume.ID, requestedVersion)
	if err != nil {
		slog.Error("failed to get key version", "volume_id", volume.ID, "version", requestedVersion, "error", err)
		return nil, status.Error(codes.NotFound, "key version not found")
	}

	// Unwrap the key using Vault Transit
	plaintext, err := s.vaultService.UnwrapKey(ctx, keyVersion.WrappedKey)
	if err != nil {
		slog.Error("failed to unwrap key", "volume_uuid", volumeUUID, "error", err)
		return nil, status.Error(codes.Internal, "failed to unwrap key")
	}

	cn, _ := PeerCNFromContext(ctx)
	auditAllow("unlock", volumeUUID, cn)
	slog.Info("key retrieved", "volume_uuid", volumeUUID, "version", keyVersion.Version)

	return &api.KeyResponse{
		WrappedKey:  plaintext,
		KeyVersion:  int32(keyVersion.Version), // #nosec G115 -- key version is a small DB-incremented integer
		VaultKvPath: keyVersion.VaultKeyID,
	}, nil
}

// volumeLookupError hides whether a volume exists from callers when per-host
// authorization is enforced, matching the authorizeVolume denial.
func (s *server) volumeLookupError(volumeUUID string, err error) error {
	slog.Error("failed to find volume", "volume_uuid", volumeUUID, "error", err)
	if s.requireAuth {
		return status.Error(codes.PermissionDenied, "not authorized")
	}
	return status.Error(codes.NotFound, "volume not found")
}

// GetNonce generates a nonce for TPM attestation challenge
func (s *server) GetNonce(ctx context.Context, in *api.NonceRequest) (*api.NonceResponse, error) {
	volumeUUID := in.GetVolumeUuid()
	if volumeUUID == "" {
		return nil, status.Errorf(codes.InvalidArgument, "volume_uuid is required")
	}

	// Look up the volume to get its ID
	volume, err := s.db.GetVolumeByUUID(ctx, volumeUUID)
	if err != nil {
		return nil, s.volumeLookupError(volumeUUID, err)
	}

	// A host may only obtain a challenge nonce for a volume it is authorized for.
	if err := s.authorizeVolume(ctx, "nonce", volume); err != nil {
		return nil, err
	}

	// Generate 32-byte random nonce
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		slog.Error("failed to generate nonce", "error", err)
		return nil, status.Error(codes.Internal, "failed to generate nonce")
	}

	// Store nonce for later validation
	if err := s.db.CreateNonce(ctx, volume.ID, nonce); err != nil {
		slog.Error("failed to store nonce", "volume_uuid", volumeUUID, "error", err)
		return nil, status.Error(codes.Internal, "failed to store nonce")
	}

	slog.Info("generated attestation nonce", "volume_uuid", volumeUUID)

	// Nonce expires in 5 minutes
	expiresAt := time.Now().Add(5 * time.Minute)

	return &api.NonceResponse{
		Nonce:     nonce,
		ExpiresAt: expiresAt.Unix(),
	}, nil
}

// GetKeyWithAttestation returns the decryption key after verifying TPM attestation
func (s *server) GetKeyWithAttestation(ctx context.Context, in *api.AttestationKeyRequest) (*api.KeyResponse, error) {
	volumeUUID := in.GetVolumeUuid()
	if volumeUUID == "" {
		return nil, status.Errorf(codes.InvalidArgument, "volume_uuid is required")
	}

	slog.Info("received attested key request", "volume_uuid", volumeUUID)

	// Look up the volume
	volume, err := s.db.GetVolumeByUUID(ctx, volumeUUID)
	if err != nil {
		return nil, s.volumeLookupError(volumeUUID, err)
	}

	// Enforce per-host authorization bound to the enrolled mTLS identity.
	if err := s.authorizeVolume(ctx, "unlock", volume); err != nil {
		return nil, err
	}

	// Get TPM enrollment for this volume
	enrollment, err := s.db.GetTPMEnrollment(ctx, volume.ID)
	if err != nil {
		slog.Error("failed to get TPM enrollment", "volume_uuid", volumeUUID, "error", err)
		return nil, status.Error(codes.Internal, "failed to get TPM enrollment")
	}
	if enrollment == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "no TPM enrollment found for volume")
	}

	// Verify the request's AK public matches the enrolled AK
	if reqAK := in.GetAkPublic(); len(reqAK) > 0 {
		if !bytes.Equal(reqAK, enrollment.AKPublic) {
			slog.Warn("AK public key mismatch", "volume_uuid", volumeUUID)
			return nil, status.Errorf(codes.Unauthenticated, "AK public key does not match enrollment")
		}
	}

	// Validate and consume the nonce (prevents replay attacks)
	if err := s.db.ValidateAndConsumeNonce(ctx, volume.ID, in.GetNonce()); err != nil {
		slog.Warn("nonce validation failed", "volume_uuid", volumeUUID, "error", err)
		auditDeny("unlock", volumeUUID, "", "nonce invalid, expired, or replayed")
		return nil, status.Error(codes.Unauthenticated, "nonce validation failed")
	}

	// Verify the TPM quote using the ENROLLED AK (not the one from the request)
	if err := s.quoteVerifier.VerifyQuote(enrollment.AKPublic, in.GetNonce(), in.GetQuote()); err != nil {
		slog.Warn("TPM quote verification failed", "volume_uuid", volumeUUID, "error", err)
		auditDeny("unlock", volumeUUID, "", "quote verification failed")
		return nil, status.Error(codes.Unauthenticated, "TPM attestation failed")
	}

	// Verify PCR policy if configured (required-PCR presence + selection).
	if s.pcrPolicy != nil {
		if err := s.pcrPolicy.Verify(in.GetQuote().GetPcrs()); err != nil {
			slog.Warn("PCR policy verification failed", "volume_uuid", volumeUUID, "error", err)
			auditDeny("unlock", volumeUUID, "", "PCR policy mismatch")
			return nil, status.Error(codes.Unauthenticated, "PCR policy check failed")
		}
		slog.Info("PCR policy verified", "volume_uuid", volumeUUID)
	}

	// Enforce per-volume PCR values (trust-on-first-use). On the first
	// successful attestation the observed PCR digests are pinned; every
	// subsequent unlock must reproduce exactly those digests. This binds the
	// authorization decision to the measured boot state, not merely to PCR
	// presence.
	if s.enforcePCRValues {
		if len(enrollment.PinnedPCRs) == 0 {
			pinned, err := pcrsToPinned(in.GetQuote().GetPcrs())
			if err != nil {
				return nil, status.Error(codes.Internal, "failed to pin PCR values")
			}
			if err := s.db.PinTPMEnrollmentPCRs(ctx, volume.ID, pinned); err != nil {
				return nil, status.Error(codes.Internal, "failed to persist PCR pin")
			}
			slog.Info("PCR values pinned on first attestation", "volume_uuid", volumeUUID)
		} else {
			match, err := pcrsMatchPinned(enrollment.PinnedPCRs, in.GetQuote().GetPcrs())
			if err != nil {
				return nil, status.Error(codes.Internal, "failed to compare PCR values")
			}
			if !match {
				slog.Warn("pinned PCR value mismatch", "volume_uuid", volumeUUID)
				auditDeny("unlock", volumeUUID, "", "pinned PCR value mismatch")
				return nil, status.Error(codes.Unauthenticated, "PCR value check failed")
			}
		}
	}

	cn, _ := PeerCNFromContext(ctx)
	auditAllow("unlock", volumeUUID, cn)
	slog.Info("TPM attestation verified", "volume_uuid", volumeUUID)

	// Get the key version
	keyVersion, err := s.db.GetKeyVersion(ctx, volume.ID, 0) // Latest
	if err != nil {
		slog.Error("failed to get key version", "volume_uuid", volumeUUID, "error", err)
		return nil, status.Error(codes.NotFound, "key version not found")
	}

	// Unwrap the key
	plaintext, err := s.vaultService.UnwrapKey(ctx, keyVersion.WrappedKey)
	if err != nil {
		slog.Error("failed to unwrap key", "volume_uuid", volumeUUID, "error", err)
		return nil, status.Error(codes.Internal, "failed to unwrap key")
	}

	slog.Info("returning key after TPM attestation", "volume_uuid", volumeUUID, "version", keyVersion.Version)

	return &api.KeyResponse{
		WrappedKey:  plaintext,
		KeyVersion:  int32(keyVersion.Version), // #nosec G115 -- key version is a small DB-incremented integer
		VaultKvPath: keyVersion.VaultKeyID,
	}, nil
}

// ServerConfig holds configuration for the control plane server
type ServerConfig struct {
	DatabaseURL      string
	VaultAddr        string
	VaultToken       string // Static token (dev only; prefer AppRole)
	VaultRoleID      string // AppRole role_id (preferred over static token)
	VaultSecretID    string // AppRole secret_id
	RequiredPCRs     string // Comma-separated list of PCR indices (e.g., "0,2,7,11")
	EnforcePCRValues bool   // If true, reject quotes with unexpected PCR values

	// TLS configuration
	TLS *TLSConfig // When nil the server runs without TLS (insecure, dev-only)

	// Production requires the full set of secure controls (mTLS with client
	// auth, TPM attestation, a non-empty PCR policy, Vault auth, enrollment
	// tokens) and refuses to start otherwise. This is the default operating
	// mode; insecure dev behavior must be explicitly opted into.
	Production bool

	// AllowInsecure must be explicitly set to run without TLS. It is only
	// honored when Production is false and exists so that insecure mode cannot
	// be enabled by accident (e.g. by merely omitting TLS config).
	AllowInsecure bool

	// AllowUnattestedGetKey enables the legacy GetKey path that returns a disk
	// key without TPM attestation. It is refused in production and disabled by
	// default everywhere.
	AllowUnattestedGetKey bool

	// RequireEnrollmentToken requires a valid single-use enrollment token for
	// PostImaging. Always enforced in production.
	RequireEnrollmentToken bool

	// Debug mode (enables gRPC reflection)
	Debug bool

	// TPM EK verification
	EKCertCAFile   string // Path to PEM file with trusted TPM manufacturer CAs
	EKVerifyStrict bool   // If true, reject enrollments without a valid EK certificate

	// KMS configuration
	KMSProvider string // "vault", "aws-kms", "azure-keyvault", "fortanix-sdkms"
	KMSConfig   *kms.Config
}

// Validate enforces secure-by-default invariants. In production mode it
// requires mTLS with client-certificate verification, a non-empty PCR policy,
// PCR value enforcement, and refuses insecure conveniences (no-TLS, debug
// reflection, the unattested GetKey path). Outside production it still refuses
// to run without TLS unless AllowInsecure is explicitly set, so insecure mode
// can never be enabled merely by omitting configuration.
func (cfg ServerConfig) Validate() error {
	if cfg.Production {
		if cfg.TLS == nil || !cfg.TLS.ClientAuth {
			return fmt.Errorf("production mode requires mTLS with client certificate verification (TLS.ClientAuth)")
		}
		if cfg.TLS.CAFile == "" {
			return fmt.Errorf("production mode requires a client CA (TLS.CAFile) for mTLS")
		}
		if cfg.RequiredPCRs == "" {
			return fmt.Errorf("production mode requires a non-empty PCR policy (TPM_REQUIRED_PCRS)")
		}
		if !cfg.EnforcePCRValues {
			return fmt.Errorf("production mode requires PCR value enforcement (TPM_ENFORCE_PCR_VALUES)")
		}
		if cfg.VaultToken != "" {
			return fmt.Errorf("production mode rejects static VAULT_TOKEN (dev only); use AppRole")
		}
		if cfg.VaultRoleID == "" || cfg.VaultSecretID == "" {
			return fmt.Errorf("production mode requires Vault AppRole (VAULT_ROLE_ID and VAULT_SECRET_ID)")
		}
		if cfg.AllowUnattestedGetKey {
			return fmt.Errorf("production mode forbids the unattested GetKey path")
		}
		if cfg.Debug {
			return fmt.Errorf("production mode forbids debug gRPC reflection")
		}
		if err := ValidateDatabaseDSN(cfg.DatabaseURL); err != nil {
			return fmt.Errorf("production mode: %w", err)
		}
		if err := ValidateEndpointTLS("VAULT_ADDR", cfg.VaultAddr); err != nil {
			return fmt.Errorf("production mode: %w", err)
		}
		if err := validateKMSEndpoints(cfg.KMSConfig); err != nil {
			return fmt.Errorf("production mode: %w", err)
		}
		if !cfg.EKVerifyStrict || cfg.EKCertCAFile == "" {
			return fmt.Errorf("production mode requires EK certificate verification (EK_CERT_CA_FILE and EK_VERIFY_STRICT)")
		}
		return nil
	}

	if cfg.TLS == nil && !cfg.AllowInsecure {
		return fmt.Errorf("refusing to start without TLS: set AllowInsecure for explicit dev mode or configure TLS")
	}
	return nil
}

// NewServer creates and starts a new gRPC server with graceful shutdown (uses defaults).
func NewServer(dbConnStr, vaultAddr, vaultToken string) error {
	return NewServerWithConfig(ServerConfig{
		DatabaseURL: dbConnStr,
		VaultAddr:   vaultAddr,
		VaultToken:  vaultToken,
	})
}

// NewServerWithConfig creates and starts a new gRPC server with the given configuration.
func NewServerWithConfig(cfg ServerConfig) error {
	// Initialize structured logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	// Fail closed on insecure configuration before doing anything else.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("insecure configuration rejected: %w", err)
	}
	if cfg.Production {
		// In production all PCR values are enforced and enrollment is gated.
		cfg.EnforcePCRValues = true
		cfg.RequireEnrollmentToken = true
		slog.Info("starting in PRODUCTION mode (mTLS + attestation + PCR enforcement required)")
	} else {
		slog.Warn("starting in NON-PRODUCTION mode — do not use for real key material")
	}

	// Initialize database
	db, err := NewDB(cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}

	// Initialize Vault client
	vaultCfg := openbao.DefaultConfig()
	vaultCfg.Address = cfg.VaultAddr
	vaultCfg.Timeout = 30 * time.Second
	vaultClient, err := openbao.NewClient(vaultCfg)
	if err != nil {
		return fmt.Errorf("failed to initialize vault client: %w", err)
	}

	// Authenticate to Vault: prefer AppRole, fall back to static token
	if cfg.VaultRoleID != "" {
		auth, err := appRoleLogin(context.Background(), vaultClient, cfg.VaultRoleID, cfg.VaultSecretID)
		if err != nil {
			return fmt.Errorf("vault AppRole login failed: %w", err)
		}
		vaultClient.SetToken(auth.ClientToken)
		slog.Info("vault authenticated via AppRole")

		// Renew the token periodically in the background
		go renewVaultToken(vaultClient, cfg.VaultRoleID, cfg.VaultSecretID, auth.LeaseDuration)
	} else if cfg.VaultToken != "" {
		vaultClient.SetToken(cfg.VaultToken)
		slog.Warn("vault authenticated via static token (prefer VAULT_ROLE_ID/VAULT_SECRET_ID)")
	} else {
		return fmt.Errorf("vault auth required: set VAULT_ROLE_ID+VAULT_SECRET_ID or VAULT_TOKEN")
	}

	// Initialize Vault service for metadata storage
	// Uses 'recovery-key' and 'kv' to match deploy/compose/vault-init.sh
	vaultService := NewVaultService(vaultClient, "transit", "recovery-key", "kv")

	// Initialize KMS provider
	var kmsProvider kms.Provider
	if cfg.KMSConfig != nil {
		var err error
		kmsProvider, err = kms.NewProvider(cfg.KMSConfig)
		if err != nil {
			return fmt.Errorf("failed to initialize KMS provider: %w", err)
		}
		slog.Info("KMS provider initialized", "provider", cfg.KMSConfig.Provider)
	} else {
		// Default to Vault KMS using the existing config
		kmsProvider, err = kms.NewProvider(&kms.Config{
			Provider: "vault",
			Vault: &kms.VaultConfig{
				Address:     cfg.VaultAddr,
				Token:       cfg.VaultToken,
				TransitPath: "transit",
				KeyName:     "recovery-key",
			},
		})
		if err != nil {
			return fmt.Errorf("failed to initialize default Vault KMS: %w", err)
		}
		slog.Info("KMS provider initialized", "provider", "vault (default)")
	}

	// Parse PCR policy from config
	requiredPCRs, err := tpm2.ParsePCRList(cfg.RequiredPCRs)
	if err != nil {
		return fmt.Errorf("failed to parse TPM_REQUIRED_PCRS: %w", err)
	}
	pcrPolicy := tpm2.NewPCRPolicy(requiredPCRs, !cfg.EnforcePCRValues)
	slog.Info("TPM PCR policy configured", "required_pcrs", requiredPCRs, "enforce_values", cfg.EnforcePCRValues)

	// Load EK certificate trust store if configured
	var ekTrustStore *x509.CertPool
	if cfg.EKCertCAFile != "" {
		caPEM, err := os.ReadFile(cfg.EKCertCAFile) // #nosec G304 -- path from operator-controlled config
		if err != nil {
			return fmt.Errorf("failed to read EK CA file: %w", err)
		}
		ekTrustStore = x509.NewCertPool()
		if !ekTrustStore.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("failed to parse any certificates from EK CA file")
		}
		slog.Info("EK certificate trust store loaded", "file", cfg.EKCertCAFile, "strict", cfg.EKVerifyStrict)
	} else if cfg.EKVerifyStrict {
		return fmt.Errorf("EK_VERIFY_STRICT is set but EK_CERT_CA_FILE is not configured")
	}

	lis, err := net.Listen("tcp", ":50051") // #nosec G102 -- server intentionally binds to all interfaces
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}

	// Build gRPC server options. Order matters: recover from panics first, then
	// bound request time and rate before authentication and logging.
	interceptors := []grpc.UnaryServerInterceptor{
		RecoveryInterceptor(),
		TimeoutInterceptor(30 * time.Second),
	}
	streamInterceptors := []grpc.StreamServerInterceptor{RecoveryStreamInterceptor()}

	grpcOpts := []grpc.ServerOption{grpc.MaxRecvMsgSize(1 << 20)}
	if cfg.TLS != nil {
		creds, err := NewServerTransportCredentials(*cfg.TLS)
		if err != nil {
			return fmt.Errorf("failed to load TLS credentials: %w", err)
		}
		grpcOpts = append(grpcOpts, grpc.Creds(creds))
		interceptors = append(interceptors, MTLSInterceptor())
		streamInterceptors = append(streamInterceptors, MTLSStreamInterceptor())
		slog.Info("TLS enabled", "cert", cfg.TLS.CertFile, "client_auth", cfg.TLS.ClientAuth)
	} else {
		slog.Warn("TLS is DISABLED — running in insecure mode (dev only)")
	}

	// After MTLSInterceptor so that rate limits apply per client CN.
	interceptors = append(interceptors, RateLimitInterceptor(50, 100), LoggingInterceptor())
	grpcOpts = append(grpcOpts,
		grpc.ChainUnaryInterceptor(interceptors...),
		grpc.ChainStreamInterceptor(streamInterceptors...),
	)
	s := grpc.NewServer(grpcOpts...)

	srv := &server{
		vaultClient:            vaultClient,
		vaultService:           vaultService,
		kmsProvider:            kmsProvider,
		db:                     db,
		production:             cfg.Production,
		pcrPolicy:              pcrPolicy,
		quoteVerifier:          tpm2.NewVerifier(),
		ekTrustStore:           ekTrustStore,
		ekVerifyStrict:         cfg.EKVerifyStrict,
		requireAuth:            cfg.TLS != nil && cfg.TLS.ClientAuth,
		allowUnattestedGetKey:  cfg.AllowUnattestedGetKey && !cfg.Production,
		requireEnrollmentToken: cfg.RequireEnrollmentToken,
		enforcePCRValues:       cfg.EnforcePCRValues,
	}
	api.RegisterLuksManagerServer(s, srv)
	api.RegisterAgentServiceServer(s, srv)

	// Register health service
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(s, healthServer)
	healthServer.SetServingStatus("api.LuksManager", healthpb.HealthCheckResponse_SERVING)
	healthServer.SetServingStatus("api.AgentService", healthpb.HealthCheckResponse_SERVING)

	// Only register reflection when debug mode is explicitly enabled
	if cfg.Debug {
		reflection.Register(s)
		slog.Warn("gRPC reflection enabled (debug mode)")
	}

	// Graceful shutdown handler
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		slog.Info("received shutdown signal", "signal", sig)
		healthServer.SetServingStatus("api.LuksManager", healthpb.HealthCheckResponse_NOT_SERVING)
		healthServer.SetServingStatus("api.AgentService", healthpb.HealthCheckResponse_NOT_SERVING)
		s.GracefulStop()
		if err := db.Close(); err != nil {
			slog.Error("failed to close database", "error", err)
		}
	}()

	// Start background nonce cleanup (every 5 minutes)
	go startNonceCleanup(db, 5*time.Minute)

	slog.Info("server listening", "address", lis.Addr())
	return s.Serve(lis)
}

// appRoleLogin authenticates with AppRole and returns the issued token.
func appRoleLogin(ctx context.Context, client *openbao.Client, roleID, secretID string) (*openbao.SecretAuth, error) {
	resp, err := client.Logical().WriteWithContext(ctx, "auth/approle/login", map[string]any{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Auth == nil || resp.Auth.ClientToken == "" {
		return nil, errors.New("AppRole login returned no client token")
	}
	return resp.Auth, nil
}

// renewVaultToken periodically renews the Vault token before it expires, and
// logs in again with AppRole once it can no longer be renewed.
func renewVaultToken(client *openbao.Client, roleID, secretID string, leaseDurationSec int) {
	// Renew at half the lease duration to avoid last-minute races
	renewInterval := func(leaseSec int) time.Duration {
		return max(time.Duration(leaseSec)*time.Second/2, 30*time.Second)
	}

	ticker := time.NewTicker(renewInterval(leaseDurationSec))
	defer ticker.Stop()

	for range ticker.C {
		resp, err := client.Auth().Token().RenewSelfWithContext(context.Background(), 0)
		if err == nil && resp != nil && resp.Auth != nil {
			slog.Info("vault token renewed", "lease_duration", resp.Auth.LeaseDuration)
			// The lease shrinks as the token approaches token_max_ttl.
			ticker.Reset(renewInterval(resp.Auth.LeaseDuration))
			continue
		}
		slog.Error("failed to renew vault token", "error", err)

		auth, err := appRoleLogin(context.Background(), client, roleID, secretID)
		if err != nil {
			slog.Error("vault AppRole re-login failed", "error", err)
			continue
		}
		client.SetToken(auth.ClientToken)
		slog.Info("vault re-authenticated via AppRole")
		ticker.Reset(renewInterval(auth.LeaseDuration))
	}
}

// startNonceCleanup runs CleanupExpiredNonces periodically.
func startNonceCleanup(db *DB, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		deleted, err := db.CleanupExpiredNonces(ctx)
		cancel()
		if err != nil {
			slog.Error("nonce cleanup failed", "error", err)
		} else if deleted > 0 {
			slog.Info("expired nonces cleaned up", "count", deleted)
		}
	}
}

// internalError logs err and returns an Internal status that does not expose it.
func internalError(msg string, err error) error {
	slog.Error(msg, "error", err)
	return status.Error(codes.Internal, msg)
}

func denyAKRebind(volumeUUID, hostname, cn string) error {
	slog.Warn("rejected TPM AK rebind", "volume_uuid", volumeUUID)
	auditDeny("enrollment", hostname, cn, "AK rebind attempt")
	return status.Error(codes.PermissionDenied, "TPM AK rebind not allowed")
}

// validateTPMEnrollment checks the AK and EK certificate of an enrollment.
// Enrollment is mandatory in production.
func (s *server) validateTPMEnrollment(tpmEnroll *api.TPMEnrollment) error {
	if tpmEnroll == nil {
		if s.production || (s.requireAuth && s.enforcePCRValues) {
			return status.Error(codes.InvalidArgument, "tpm_enrollment is required")
		}
		return nil
	}

	if _, err := tpm2.ValidateAKPublic(tpmEnroll.GetAkPublic()); err != nil {
		slog.Warn("rejected AK public", "error", err)
		return status.Error(codes.InvalidArgument, "invalid AK public key")
	}

	// Verify EK certificate if a trust store is configured
	if ekCert := tpmEnroll.GetEkCert(); len(ekCert) > 0 {
		if err := tpm2.NewVerifier().VerifyEKCertificate(ekCert, s.ekTrustStore); err != nil {
			slog.Warn("EK certificate verification failed", "error", err)
			if s.ekVerifyStrict {
				return status.Error(codes.Unauthenticated, "EK certificate verification failed")
			}
			slog.Warn("EK verification non-strict: accepting enrollment despite invalid EK cert")
		} else if s.ekTrustStore == nil {
			slog.Warn("EK certificate verification skipped: no trust store configured")
		} else {
			slog.Info("EK certificate verified")
		}
	} else if s.ekVerifyStrict {
		return status.Error(codes.InvalidArgument, "EK certificate required but not provided")
	}
	return nil
}

// PostImaging implements api.AgentServiceServer
func (s *server) PostImaging(ctx context.Context, in *api.PostImagingRequest) (*api.PostImagingResponse, error) {
	slog.Info("received post-imaging request", "device", in.GetDevicePath(), "hostname", in.GetHostname())

	// Validate required fields
	if in.GetHostname() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "hostname is required")
	}
	if in.GetDevicePath() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "device_path is required")
	}
	if len(in.GetNewRecoveryKey()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "new_recovery_key is required")
	}

	// The mTLS client identity (if any) is bound to the agent at enrollment and
	// later required for key release.
	cn, _ := PeerCNFromContext(ctx)

	// Reject bad TPM material before consuming the token or persisting anything.
	tpmEnroll := in.GetTpmEnrollment()
	if err := s.validateTPMEnrollment(tpmEnroll); err != nil {
		return nil, err
	}

	// Require a valid single-use enrollment token to prevent rogue
	// self-enrollment. The token is supplied out-of-band via gRPC metadata,
	// hashed, and atomically consumed; reuse, expiry, or binding mismatch all
	// fail closed.
	if s.requireEnrollmentToken {
		token := enrollmentTokenFromContext(ctx)
		if token == "" {
			auditDeny("enrollment", in.GetHostname(), cn, "missing enrollment token")
			return nil, status.Error(codes.Unauthenticated, "enrollment token required")
		}
		if err := s.db.ConsumeEnrollmentToken(ctx, HashEnrollmentToken(token), cn); err != nil {
			auditDeny("enrollment", in.GetHostname(), cn, "enrollment token rejected")
			return nil, status.Error(codes.PermissionDenied, "enrollment token invalid")
		}
		auditAllow("enrollment", in.GetHostname(), cn)
	}

	// Parse labels if provided
	var labels json.RawMessage
	if len(in.GetLabels()) > 0 {
		labelsBytes, err := json.Marshal(in.GetLabels())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "failed to marshal labels: %v", err)
		}
		labels = json.RawMessage(labelsBytes)
	} else {
		labels = json.RawMessage("{}")
	}

	// Upsert agent record, binding it to the authenticated client identity.
	agent, err := s.db.UpsertAgent(ctx, in.GetHostname(), in.GetSerial(), cn, labels)
	if err != nil {
		if errors.Is(err, ErrAgentRevoked) || errors.Is(err, ErrCNRebind) {
			auditDeny("enrollment", in.GetHostname(), cn, err.Error())
			return nil, status.Error(codes.PermissionDenied, "not authorized")
		}
		return nil, internalError("failed to upsert agent", err)
	}
	slog.Info("agent record upserted", "hostname", agent.Hostname, "agent_id", agent.ID)

	// Check if volume already exists for idempotency
	existingVolume, err := s.db.GetVolumeByDevicePath(ctx, agent.ID, in.GetDevicePath())
	if err != nil {
		return nil, internalError("failed to check existing volume", err)
	}

	var volume *Volume
	nextVersion := 1

	if existingVolume != nil {
		// Volume exists, check latest key version for idempotency
		volume = existingVolume

		// Refuse an AK rebind before any key material is written.
		if tpmEnroll != nil {
			enrolled, err := s.db.GetTPMEnrollment(ctx, volume.ID)
			if err != nil {
				return nil, internalError("failed to get TPM enrollment", err)
			}
			if enrolled != nil && !bytes.Equal(enrolled.AKPublic, tpmEnroll.GetAkPublic()) {
				return nil, denyAKRebind(volume.UUID, in.GetHostname(), cn)
			}
		}
		latestKey, err := s.db.GetLatestKeyVersion(ctx, volume.ID)
		if err != nil {
			return nil, internalError("failed to get latest key version", err)
		}
		if latestKey != nil {
			nextVersion = latestKey.Version + 1
		}
		slog.Info("existing volume found", "volume_uuid", volume.UUID, "next_version", nextVersion)
	} else {
		// Create new volume record
		volumeUUID := uuid.New().String()
		volume, err = s.db.UpsertVolume(ctx, agent.ID, in.GetDevicePath(), volumeUUID)
		if err != nil {
			return nil, internalError("failed to create volume", err)
		}
		slog.Info("created new volume", "volume_uuid", volume.UUID)
	}

	// Wrap the recovery key using Vault Transit
	encryptResp, err := s.vaultService.WrapKey(ctx, in.GetNewRecoveryKey())
	if err != nil {
		return nil, internalError("failed to wrap recovery key", err)
	}
	slog.Debug("recovery key wrapped with vault transit")

	// Generate Vault KV path for metadata
	kvPath := fmt.Sprintf("volumes/%s/v%d", volume.UUID, nextVersion)

	// Store key metadata in Vault KV
	metadata := map[string]interface{}{
		"volume_id":   volume.ID.String(),
		"volume_uuid": volume.UUID,
		"device_path": in.GetDevicePath(),
		"hostname":    in.GetHostname(),
		"serial":      in.GetSerial(),
		"version":     nextVersion,
		"luks_uuid":   "", // LUKS UUID not available in PostImagingRequest
		"created_at":  time.Now().UTC().Format(time.RFC3339),
		"key_version": encryptResp.KeyVersion,
	}

	err = s.vaultService.StoreKeyMetadata(ctx, kvPath, metadata)
	if err != nil {
		return nil, internalError("failed to store key metadata", err)
	}
	slog.Debug("key metadata stored", "kv_path", kvPath)

	// Store key version in database
	vaultKeyID := fmt.Sprintf("%s/v%d", volume.UUID, nextVersion)
	keyVersion, err := s.db.CreateKeyVersion(ctx, volume.ID, nextVersion, vaultKeyID, encryptResp.Ciphertext)
	if err != nil {
		return nil, internalError("failed to create key version", err)
	}
	slog.Info("key version created", "version", keyVersion.Version, "volume_uuid", volume.UUID)

	// Store TPM enrollment if provided
	if tpmEnroll != nil {
		_, err := s.db.CreateTPMEnrollment(ctx, volume.ID,
			tpmEnroll.GetEkPublic(),
			tpmEnroll.GetEkCert(),
			tpmEnroll.GetAkPublic(),
			tpmEnroll.GetAkName(),
		)
		if errors.Is(err, ErrAKRebind) {
			// Refuse to rebind an already-enrolled volume to a different TPM AK;
			// this blocks rogue re-enrollment that would hijack trust.
			return nil, denyAKRebind(volume.UUID, in.GetHostname(), cn)
		}
		if err != nil {
			return nil, internalError("failed to store TPM enrollment", err)
		}
		slog.Info("TPM enrollment stored", "volume_uuid", volume.UUID)
	}

	// Convert wrapped key to bytes for response
	ciphertextBytes := []byte(encryptResp.Ciphertext)

	return &api.PostImagingResponse{
		Wrapped: &api.WrappedKey{
			Ciphertext:  ciphertextBytes,
			KeyVersion:  int32(encryptResp.KeyVersion), // #nosec G115 -- key version from Vault, bounded to small integer
			VaultKvPath: kvPath,
		},
		Version: &api.Version{
			Value: int32(nextVersion), // #nosec G115 -- nextVersion is a DB-incremented counter, bounded well below int32 max
		},
		Volume: &api.Volume{
			Uuid:     volume.UUID,
			LuksUuid: "", // LUKS UUID not available in PostImagingRequest
		},
	}, nil
}
