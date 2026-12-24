//go:build tpmsimulator

// End-to-end tests against the Microsoft TPM 2.0 reference simulator. They
// require CGO and the OpenSSL headers:
//
//	go test -tags tpmsimulator ./internal/tpm2/...

package tpm2

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"rootseal/pkg/api"
)

// newSimulator returns the simulator and a transport to it. Only one simulator
// can be open at a time, so these tests must not run in parallel.
func newSimulator(t *testing.T) (*simulator.Simulator, transport.TPMCloser) {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		t.Fatalf("open TPM simulator: %v", err)
	}
	tpm := transport.FromReadWriteCloser(sim)
	t.Cleanup(func() {
		if err := tpm.Close(); err != nil {
			t.Errorf("close TPM simulator: %v", err)
		}
	})
	return sim, tpm
}

// extendPCR extends a SHA-256 PCR with the hash of data and returns that hash.
func extendPCR(t *testing.T, tpm transport.TPM, pcr int, data string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(data))
	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{
			Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: digest[:]}},
		},
	}.Execute(tpm)
	if err != nil {
		t.Fatalf("extend PCR %d: %v", pcr, err)
	}
	return digest[:]
}

func TestSimulator_CreateLoadAKAndVerifyQuote(t *testing.T) {
	sim, tpm := newSimulator(t)
	extendPCR(t, tpm, 0, "firmware")
	extendPCR(t, tpm, 7, "secure boot")

	creator := &Attestor{tpm: tpm}
	if err := creator.CreateAK(); err != nil {
		t.Fatalf("CreateAK: %v", err)
	}
	enrollment, err := creator.GetEnrollment()
	if err != nil {
		t.Fatalf("GetEnrollment: %v", err)
	}
	blob, err := creator.MarshalAK()
	if err != nil {
		t.Fatalf("MarshalAK: %v", err)
	}
	if _, err := ValidateAKPublic(enrollment.GetAkPublic()); err != nil {
		t.Fatalf("ValidateAKPublic: %v", err)
	}

	// Simulate a reboot: transient objects are gone, the hierarchy seeds stay.
	if err := sim.Reset(); err != nil {
		t.Fatalf("reset simulator: %v", err)
	}
	a := &Attestor{tpm: tpm}
	if err := a.LoadAK(blob); err != nil {
		t.Fatalf("LoadAK: %v", err)
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	quote, err := a.GenerateQuote(nonce, DefaultRequiredPCRs)
	if err != nil {
		t.Fatalf("GenerateQuote: %v", err)
	}

	v := NewVerifier()
	if err := v.VerifyQuote(enrollment.GetAkPublic(), nonce, quote); err != nil {
		t.Fatalf("VerifyQuote: %v", err)
	}

	wrongNonce := bytes.Clone(nonce)
	wrongNonce[0] ^= 0xff
	if err := v.VerifyQuote(enrollment.GetAkPublic(), wrongNonce, quote); err == nil {
		t.Error("VerifyQuote accepted a wrong nonce")
	}

	original := quote.Pcrs[0].Digest
	quote.Pcrs[0].Digest = bytes.Repeat([]byte{0xaa}, sha256.Size)
	if err := v.VerifyQuote(enrollment.GetAkPublic(), nonce, quote); err == nil {
		t.Error("VerifyQuote accepted a tampered PCR digest")
	}
	quote.Pcrs[0].Digest = original

	quote.Pcrs = append(quote.Pcrs, &api.PCRValue{Index: 4, Digest: make([]byte, sha256.Size)})
	if err := v.VerifyQuote(enrollment.GetAkPublic(), nonce, quote); err == nil {
		t.Error("VerifyQuote accepted an unquoted PCR")
	}
}

func TestSimulator_ReadPCRs_All24AndUnsorted(t *testing.T) {
	_, tpm := newSimulator(t)

	// The expected value of a zeroed PCR after one extend.
	want := make(map[int][]byte)
	for pcr, data := range map[int]string{16: "sixteen", 23: "twenty-three"} {
		digest := extendPCR(t, tpm, pcr, data)
		value := sha256.Sum256(append(make([]byte, sha256.Size), digest...))
		want[pcr] = value[:]
	}

	all := make([]int, 24)
	for i := range all {
		all[i] = i
	}
	full, err := ReadPCRs(tpm, all)
	if err != nil {
		t.Fatalf("ReadPCRs(all): %v", err)
	}
	subset := []int{23, 0, 16, 7}
	partial, err := ReadPCRs(tpm, subset)
	if err != nil {
		t.Fatalf("ReadPCRs(%v): %v", subset, err)
	}

	if len(full) != len(all) || len(partial) != len(subset) {
		t.Fatalf("got %d and %d values, want %d and %d", len(full), len(partial), len(all), len(subset))
	}
	for _, pcr := range all {
		if len(full[pcr]) != sha256.Size {
			t.Errorf("PCR %d: digest length %d", pcr, len(full[pcr]))
		}
	}
	for _, pcr := range subset {
		if !bytes.Equal(partial[pcr], full[pcr]) {
			t.Errorf("PCR %d: subset read %x, full read %x", pcr, partial[pcr], full[pcr])
		}
	}
	for pcr, value := range want {
		if !bytes.Equal(full[pcr], value) || !bytes.Equal(partial[pcr], value) {
			t.Errorf("PCR %d: got %x and %x, want %x", pcr, full[pcr], partial[pcr], value)
		}
	}
}

func TestSimulator_SealUnseal_WithAndWithoutPCRPolicy(t *testing.T) {
	_, tpm := newSimulator(t)
	a := &Attestor{tpm: tpm}
	secret := []byte("simulated-recovery-key-0123456789")

	roundTrip := func(pcrs []int) []byte {
		t.Helper()
		blob, err := a.Seal(secret, pcrs)
		if err != nil {
			t.Fatalf("Seal(%v): %v", pcrs, err)
		}
		got, err := a.Unseal(blob, pcrs)
		if err != nil {
			t.Fatalf("Unseal(%v): %v", pcrs, err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("Unseal(%v): got %q want %q", pcrs, got, secret)
		}
		return blob
	}

	roundTrip(nil)

	pcrs := []int{0, 16}
	blob := roundTrip(pcrs)
	extendPCR(t, tpm, 16, "tampered")
	if _, err := a.Unseal(blob, pcrs); !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("Unseal after PCR change: got %v, want TPM_RC_POLICY_FAIL", err)
	}
}

func TestSimulator_GetEnrollment_ReadsEKCertificate(t *testing.T) {
	_, tpm := newSimulator(t)
	a := &Attestor{tpm: tpm}
	if err := a.CreateAK(); err != nil {
		t.Fatalf("CreateAK: %v", err)
	}

	enrollment, err := a.GetEnrollment()
	if err != nil {
		t.Fatalf("GetEnrollment: %v", err)
	}
	if enrollment.GetEkCert() != nil {
		t.Fatalf("unprovisioned TPM returned an EK certificate")
	}

	// A DER value spanning several NV reads, in a zero-padded index.
	cert, err := asn1.Marshal(bytes.Repeat([]byte{0x5a}, 1500))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	contents := append(bytes.Clone(cert), make([]byte, 100)...)

	const index = tpm2.TPMHandle(0x01C00002)
	public := tpm2.TPMSNVPublic{
		NVIndex:    index,
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, NT: tpm2.TPMNTOrdinary, NoDA: true},
		DataSize:   uint16(len(contents)),
	}
	define := tpm2.NVDefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		PublicInfo: tpm2.New2B(public),
	}
	if _, err := define.Execute(tpm); err != nil {
		t.Fatalf("NVDefineSpace: %v", err)
	}
	for offset := 0; offset < len(contents); offset += 512 {
		read, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
		if err != nil {
			t.Fatalf("NVReadPublic: %v", err)
		}
		write := tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: index, Name: read.NVName, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: read.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: contents[offset:min(offset+512, len(contents))]},
			Offset:     uint16(offset),
		}
		if _, err := write.Execute(tpm); err != nil {
			t.Fatalf("NVWrite: %v", err)
		}
	}

	enrollment, err = a.GetEnrollment()
	if err != nil {
		t.Fatalf("GetEnrollment: %v", err)
	}
	if !bytes.Equal(enrollment.GetEkCert(), cert) {
		t.Fatalf("EK certificate: got %d bytes, want %d", len(enrollment.GetEkCert()), len(cert))
	}
}
