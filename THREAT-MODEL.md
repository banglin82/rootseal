# Threat model: Rootseal
<!-- threat-model-format: 1 -->

## System
Rootseal is a network-bound disk encryption (NBDE) agent (`rootseal`) and gRPC control plane (`rootseal-controlplane`) for TPM 2.0-attested, OpenBao/Vault-backed unlocking of Linux LUKS volumes during early boot (initramfs/dracut) and post-imaging enrollment.
Operators deploy `rootseal-controlplane` internally with PostgreSQL, OpenBao/Vault (or cloud KMS), and a private mTLS CA; Linux hosts run the `rootseal` binary via dracut/initramfs and systemd.
Documentation (`docs/`), local Docker Compose dev stack (`deploy/compose/`), and `*_test.go` files do not ship in production binaries/RPMs.

## Principals
- P1 Network attacker: reachable on the management/boot network (assumed internal corporate/datacenter VLAN). Controls: raw TCP/TLS/gRPC traffic to the control plane. Trusted for: nothing.
- P2 Compromised or malicious enrolled host: holds a valid per-host mTLS client certificate (`CN`) and optionally a stolen or replayed enrollment token or TPM quote. Controls: gRPC request payloads (`PostImaging`, `GetNonce`, `GetKeyWithAttestation`, `GetKey`, `Attest`), gRPC metadata (`x-rootseal-enrollment-token`), and TPM quote/PCR/AK/EK bytes. Trusted for: unlocking only its own non-revoked volumes when its measured-boot PCRs match policy and pinned values.
- P3 Physical / evil-maid attacker on a host: has physical access to an enrolled machine's disk, firmware/bootloader, or discrete TPM bus (SPI/LPC), or steals the drive without the host's mTLS/TPM state. Controls: disk contents, initramfs/bootloader (affecting PCRs), and TPM bus observation. Trusted for: nothing.
- P4 Provisioning / control-plane operator: runs `rootseal-controlplane` admin subcommands (`mint-enrollment-token`, `revoke-host`), manages OpenBao/Vault, PostgreSQL, and mTLS PKI. Controls: server configuration, environment variables, database, and PKI. Trusted for: host enrollment authorization, revocation, and infrastructure secrets.

## Assets
- A1 LUKS recovery keys (plaintext and wrapped): disclosure decrypts a host's root/data disk offline; unauthorized release bypasses disk encryption.
- A2 Enrollment trust & host identity bindings (`Agent.AuthorizedCN`, `TPMEnrollment.AKPublic`, `TPMEnrollment.PinnedPCRs`, single-use enrollment tokens): tampering allows rogue enrollment, host/volume takeover, or measured-boot bypass.
- A3 Control-plane credentials (OpenBao/Vault AppRole/token, KMS credentials, PostgreSQL credentials, mTLS server key): compromise enables fleet-wide key unwrapping or impersonation.
- A4 Host boot availability: denial of service against the control plane or initramfs unlock path prevents hosts from booting.

## Wanted
- W1 Unauthorized LUKS key release across hosts, for revoked hosts, or without valid TPM attestation and PCR verification. Where: S1, S2. Why: directly exposes A1.
- W2 Bypass of TPM quote, AK attribute, nonce freshness, EK certificate, or TOFU PCR pinning checks. Where: S1, S2. Why: breaks measured-boot enforcement (A1, A2).
- W3 Rogue enrollment, host/volume takeover, or AK/CN rebinding via `PostImaging` or enrollment tokens. Where: S1. Why: compromises A2 and A1.
- W4 Plaintext key leakage via TPM bus transfer, logs, error responses, argv/env, disk files, or unzeroed agent memory. Where: S1, S2, S3, S5. Why: exposes A1 or A3.
- W5 KMS / OpenBao authentication, TLS, or unwrap bugs (e.g., token expiry/renewal failure, TLS bypass, panic on malformed ciphertext). Where: S1, S4. Why: breaks A1, A3, or A4.
- W6 Unauthenticated or single-peer DoS against the control plane or initramfs/dracut boot unlock path. Where: S1, S5. Why: breaks A4 (assumed).

## Not wanted
- N1 Single fleet Transit key allowing a fully compromised control-plane server to unwrap all volumes.
  Reason: accepted risk (documented residual risk for lab/pilot). Source: `SECURITY.md`.
- N2 Absence of TPM `MakeCredential`/`ActivateCredential` linking AK residency to EK.
  Reason: accepted risk (documented residual risk). Source: `SECURITY.md`.
- N3 Insecure dev-only behavior when `ROOTSEAL_PRODUCTION=false` or in `deploy/compose/` lab configs.
  Reason: explicitly opt-in dev/lab mode. Source: `SECURITY.md`.

## Validation
- V1 A finding must name the principal (P1-P4), the concrete entry point and code path (file and symbol), the bypassed or missing check, and the security outcome on A1-A4.
- V2 Findings against S1 must hold under production defaults (`ROOTSEAL_PRODUCTION=true`, mTLS enabled, PCR enforcement on).
- V3 Go unit tests (`go test ./internal/...`) and TPM 2.0 simulator tests (`go test -tags tpmsimulator ./internal/tpm2/...`) are the project's verification harnesses.

## Surfaces
### S1 Control plane gRPC API & database
- paths: `internal/controlplane/**`, `cmd/controlplane/**`, `pkg/api/agent.proto`
- reached by: P1, P2, P4
- input: gRPC unary/stream requests, mTLS client certificates, `x-rootseal-enrollment-token` metadata, server environment variables, and admin CLI flags
- invariants:
  - I1 Production startup fails closed unless mTLS, non-empty `TPM_REQUIRED_PCRS`, PCR value enforcement, Vault AppRole auth (static `VAULT_TOKEN` rejected), DB `sslmode=verify-ca`/`verify-full` (also for admin subcommands), `https://` Vault/KMS endpoints, `EK_CERT_CA_FILE` with `EK_VERIFY_STRICT`, and disabled `GetKey`/reflection are configured. Enforced: `internal/controlplane/server.go` `ServerConfig.Validate`; `internal/controlplane/validate.go` `ValidateDatabaseDSN`, `ValidateEndpointTLS`; `cmd/controlplane/admin.go` `adminDSN`.
  - I2 Every gRPC call authenticates a non-empty mTLS client CN and enforces per-peer + global rate limits and a 1 MiB max receive message size. Enforced: `internal/controlplane/interceptors.go` `MTLSInterceptor`, `MTLSStreamInterceptor`, `RateLimitInterceptor`; `internal/controlplane/server.go` `NewServerWithConfig`.
  - I3 Key release and nonce issuance authorize the peer CN in constant time against the volume's non-revoked agent `AuthorizedCN`, masking unknown volumes as permission denied. Enforced: `internal/controlplane/authz.go` `authorizeVolume`; `internal/controlplane/server.go` `volumeLookupError`.
  - I4 `GetKeyWithAttestation` atomically consumes a fresh single-use nonce, verifies the TPM quote against the enrolled AK, enforces required PCR policy, and atomically pins/checks per-volume PCR digests. Enforced: `internal/controlplane/server.go` `GetKeyWithAttestation`; `internal/controlplane/database.go` `ValidateAndConsumeNonce`, `PinTPMEnrollmentPCRs`; `internal/controlplane/authz.go` `pcrsMatchPinned`.
  - I5 `PostImaging` requires a single-use enrollment token (hashed with SHA-256, optional CN binding) in production, validates TPM enrollment before mutating state, and rejects revoked hosts, CN rebinding, and AK rebinding. Enforced: `internal/controlplane/server.go` `PostImaging`, `validateTPMEnrollment`; `internal/controlplane/database.go` `ConsumeEnrollmentToken`, `UpsertAgent`, `CreateTPMEnrollment`.
- sinks: OpenBao/Vault Transit unwrap returning plaintext LUKS key, PostgreSQL agent/volume/enrollment writes, gRPC error responses.

### S2 TPM 2.0 attestation, verification, and sealing
- paths: `internal/tpm2/**`
- reached by: P2, P3
- input: serialized AK/sealed blobs, TPM quotes (`TPMS_ATTEST`, signatures, PCR digest slices), EK certificates, and TPM bus responses
- invariants:
  - I6 AK public areas must be TPM-generated RSA >= 2048-bit (`E=65537`, RSASSA-SHA256) with `FixedTPM`, `FixedParent`, `SensitiveDataOrigin`, `Restricted`, `SignEncrypt`, and `!Decrypt`. Enforced: `internal/tpm2/verify.go` `ValidateAKPublic`.
  - I7 `VerifyQuote` checks `TPM_GENERATED_VALUE`, nonce match, SHA-256 PCR bank, non-empty selection without duplicates, 32-byte digests, and exact 1:1 match between signed `PCRSelect` and supplied `quote.Pcrs`. Enforced: `internal/tpm2/verify.go` `VerifyQuote`.
  - I8 `Seal` and `Unseal` protect key material on the TPM bus with AES-128 parameter encryption and validate blob length bounds safely. Enforced: `internal/tpm2/seal.go` `Seal`, `Unseal`, `UnmarshalSealedBlob`; `internal/tpm2/attestation.go` `UnmarshalAKBlob`.
- sinks: quote/AK verification verdict, plaintext unsealed key bytes, TPM commands.

### S3 Agent CLI & LUKS operations
- paths: `cmd/rootseal/**`, `internal/agentcli/**`, `internal/agent/**`
- reached by: P3, P4
- input: CLI flags, environment variables, local sealed/AK blobs, LUKS block devices, and gRPC responses from the control plane
- invariants:
  - I9 Recovery keys and passphrases are wiped from memory after use and are not sent unnecessarily (e.g. `CurrentPassword` omitted from `PostImagingRequest`) or logged, and passphrases and enrollment tokens are not accepted in argv. Enforced: `internal/agentcli/unlock.go`, `internal/agentcli/postimaging.go`, `internal/agentcli/unseal.go`.
  - I10 LUKS key rotation validates key replacement/add-remove operations without leaving unauthenticated or unintended slots. Enforced: `internal/agent/luks_ops.go` `ReplaceKeyInPlace`, `AddNewAndRemoveOld`.
- sinks: `cryptsetup`/LUKS keyslot mutations, stdout key output (`--key-only`), local `/etc/rootseal` key/blob files.

### S4 KMS & OpenBao/Vault providers
- paths: `internal/kms/**`
- reached by: P2 (indirectly via wrapped ciphertext/metadata), P4
- input: wrapped key blobs, KMS configuration, and remote KMS/OpenBao HTTP responses
- invariants:
  - I11 KMS HTTP clients enforce TLS 1.2+ and timeouts, validate ciphertext/IV/tag bounds before slicing, and avoid leaking raw upstream error bodies. Enforced: `internal/kms/fortanix-sdkms/fortanix.go`; `internal/kms/vault/vault.go`.
- sinks: external KMS wrap/unwrap API calls, plaintext DEK/recovery key buffers.

### S5 Boot integration, packaging, and certificate scripts
- paths: `deploy/**`, `packaging/**`, `scripts/**`, `build/**`, `configs/**`, `Makefile`
- reached by: P3, P4
- input: initramfs/dracut boot environment, systemd units, RPM install/upgrade scriptlets, and PKI generation arguments
- invariants:
  - I12 Initramfs/dracut askpass invokes `/usr/bin/rootseal` with `--tpm` when enrolled and clears shell variables holding plaintext passphrases. Enforced: `deploy/dracut/90rootseal/rootseal-askpass`.
  - I13 Generated leaf certificates carry `basicConstraints=CA:FALSE` and explicit `serverAuth`/`clientAuth` EKUs. Enforced: `scripts/mkcerts.sh`.
- sinks: `systemd-reply-password` socket, RPM root scriptlets, initramfs image contents, generated private keys/certs.

## Global invariants
- G1 Production mode is enabled by default and fails closed on missing TLS, mTLS, PCR policy, or auth configuration. Enforced: `internal/controlplane/server.go` `ServerConfig.Validate`.
- G2 Plaintext disk recovery keys are never written to logs, argv, or error strings. Enforced: `internal/controlplane/server.go` `internalError`; `internal/agentcli/unlock.go`; `internal/agentcli/unseal.go`.
