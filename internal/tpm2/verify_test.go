package tpm2

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"rootseal/pkg/api"
)

// akOptions controls the attributes of the synthetic AK public built for tests.
type akOptions struct {
	fixedTPM    bool
	fixedParent bool
	restricted  bool
	sign        bool
	decrypt     bool

	sensitiveDataOrigin bool
	keyBits             tpm2.TPMKeyBits
}

func defaultAKOptions() akOptions {
	return akOptions{
		fixedTPM: true, fixedParent: true, restricted: true, sign: true, decrypt: false,
		sensitiveDataOrigin: true, keyBits: 2048,
	}
}

// buildAKPublic constructs a marshaled TPM2B_PUBLIC for an RSA AK whose modulus
// matches key, with the requested object attributes.
func buildAKPublic(t *testing.T, key *rsa.PrivateKey, opts akOptions) []byte {
	t.Helper()
	tmpl := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            opts.fixedTPM,
			FixedParent:         opts.fixedParent,
			SensitiveDataOrigin: opts.sensitiveDataOrigin,
			UserWithAuth:        true,
			Restricted:          opts.restricted,
			SignEncrypt:         opts.sign,
			Decrypt:             opts.decrypt,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Scheme: tpm2.TPMTRSAScheme{
				Scheme: tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
			KeyBits: opts.keyBits,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{
			Buffer: key.N.Bytes(),
		}),
	}
	pub := tpm2.New2B(tmpl)
	return tpm2.Marshal(pub)
}

// buildQuote constructs a TPM quote signed by key over the given nonce and PCR
// set. When magicOK is false the magic field is set to an invalid value.
func buildQuote(t *testing.T, key *rsa.PrivateKey, nonce []byte, pcrIndices []int, pcrDigests map[int][]byte, magicOK bool) *api.TPMQuote {
	t.Helper()
	return buildQuoteWithBank(t, key, nonce, pcrIndices, pcrDigests, magicOK, tpm2.TPMAlgSHA256)
}

// buildQuoteWithBank is buildQuote with a configurable PCR selection bank.
func buildQuoteWithBank(t *testing.T, key *rsa.PrivateKey, nonce []byte, pcrIndices []int, pcrDigests map[int][]byte, magicOK bool, bank tpm2.TPMAlgID) *api.TPMQuote {
	t.Helper()

	mask, err := createPCRSelector(pcrIndices)
	if err != nil {
		t.Fatalf("createPCRSelector: %v", err)
	}

	pcrDigest := ComputePCRDigest(pcrDigests, pcrIndices)

	magic := tpm2.TPMGeneratedValue
	if !magicOK {
		magic = tpm2.TPMGenerated(0x11223344)
	}

	attest := tpm2.TPMSAttest{
		Magic:     magic,
		Type:      tpm2.TPMSTAttestQuote,
		ExtraData: tpm2.TPM2BData{Buffer: nonce},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{
					{Hash: bank, PCRSelect: mask},
				},
			},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest},
		}),
	}

	attest2b := tpm2.New2B(attest)
	wire := tpm2.Marshal(attest2b)

	hashed := sha256.Sum256(attest2b.Bytes())
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	apiPCRs := make([]*api.PCRValue, 0, len(pcrDigests))
	for _, idx := range pcrIndices {
		apiPCRs = append(apiPCRs, &api.PCRValue{
			Index:  int32(idx),
			Digest: pcrDigests[idx],
		})
	}

	return &api.TPMQuote{Quote: wire, Signature: sig, Pcrs: apiPCRs}
}

func testNonce() []byte {
	n := make([]byte, 32)
	for i := range n {
		n[i] = byte(i + 1)
	}
	return n
}

func testPCRs() ([]int, map[int][]byte) {
	idx := []int{0, 7}
	digests := map[int][]byte{
		0: sha256.New().Sum([]byte("pcr0"))[:32],
		7: sha256.New().Sum([]byte("pcr7"))[:32],
	}
	// Normalize to exactly 32 bytes.
	for k, v := range digests {
		d := sha256.Sum256(v)
		digests[k] = d[:]
	}
	return idx, digests
}

func TestVerifyQuote_Valid(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err != nil {
		t.Fatalf("VerifyQuote: unexpected error: %v", err)
	}
}

func TestVerifyQuote_BadNonce(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	akPub := buildAKPublic(t, key, defaultAKOptions())
	idx, digests := testPCRs()
	q := buildQuote(t, key, testNonce(), idx, digests, true)

	v := NewVerifier()
	wrongNonce := make([]byte, 32) // all-zero, differs from testNonce
	if err := v.VerifyQuote(akPub, wrongNonce, q); err == nil {
		t.Fatal("VerifyQuote: expected nonce mismatch error, got nil")
	}
}

func TestVerifyQuote_EmptyNonce(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	akPub := buildAKPublic(t, key, defaultAKOptions())
	idx, digests := testPCRs()
	q := buildQuote(t, key, []byte{}, idx, digests, true)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, []byte{}, q); err == nil {
		t.Fatal("VerifyQuote: expected empty-nonce rejection, got nil")
	}
}

func TestVerifyQuote_WrongPCRDigest(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	// Tamper a reported PCR digest after signing; recomputed digest will differ.
	q.Pcrs[0].Digest = make([]byte, 32)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected PCR digest mismatch, got nil")
	}
}

func TestVerifyQuote_BadSignature(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)
	q.Signature[0] ^= 0xff // corrupt signature

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected signature failure, got nil")
	}
}

func TestVerifyQuote_WrongKey(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	// AK public advertises `other`, but the quote is signed by `key`.
	akPub := buildAKPublic(t, other, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected verification failure with mismatched AK, got nil")
	}
}

func TestVerifyQuote_NonRestrictedAK(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	opts := defaultAKOptions()
	opts.restricted = false // a non-restricted "AK" must be rejected
	akPub := buildAKPublic(t, key, opts)
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of non-restricted AK, got nil")
	}
}

func TestVerifyQuote_NonFixedTPMAK(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	opts := defaultAKOptions()
	opts.fixedTPM = false // a software/duplicable key must be rejected
	akPub := buildAKPublic(t, key, opts)
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of non-fixedTPM AK, got nil")
	}
}

func TestVerifyQuote_BadMagic(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, false) // invalid magic

	v := NewVerifier()
	if err := v.VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of non-TPM_GENERATED magic, got nil")
	}
}

func TestVerifyQuote_RejectsUnquotedExtraPCR(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	_, digests := testPCRs()
	q := buildQuote(t, key, nonce, []int{0}, digests, true)
	q.Pcrs = append(q.Pcrs, &api.PCRValue{Index: 7, Digest: make([]byte, 32)})

	if err := NewVerifier().VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of PCR not covered by the quote, got nil")
	}
}

func TestVerifyQuote_RejectsEmptyPCRSelection(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	_, digests := testPCRs()
	q := buildQuote(t, key, nonce, []int{}, digests, true)
	q.Pcrs = []*api.PCRValue{
		{Index: 0, Digest: digests[0]},
		{Index: 7, Digest: digests[7]},
	}

	if err := NewVerifier().VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of empty PCR selection, got nil")
	}
}

func TestVerifyQuote_RejectsNonSHA256PCRBank(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	akPub := buildAKPublic(t, key, defaultAKOptions())
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuoteWithBank(t, key, nonce, idx, digests, true, tpm2.TPMAlgSHA1)

	if err := NewVerifier().VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of non-SHA256 PCR bank, got nil")
	}
}

func TestVerifyQuote_RejectsMissingSensitiveDataOrigin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	opts := defaultAKOptions()
	opts.sensitiveDataOrigin = false
	akPub := buildAKPublic(t, key, opts)
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	if err := NewVerifier().VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of AK without sensitiveDataOrigin, got nil")
	}
}

func TestVerifyQuote_RejectsWeakRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	opts := defaultAKOptions()
	opts.keyBits = 1024
	akPub := buildAKPublic(t, key, opts)
	nonce := testNonce()
	idx, digests := testPCRs()
	q := buildQuote(t, key, nonce, idx, digests, true)

	if err := NewVerifier().VerifyQuote(akPub, nonce, q); err == nil {
		t.Fatal("VerifyQuote: expected rejection of 1024-bit AK, got nil")
	}
}

func TestCreatePCRSelector_RejectsNegativeIndex(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("createPCRSelector panicked on negative index: %v", r)
		}
	}()

	if _, err := createPCRSelector([]int{-1}); err == nil {
		t.Fatal("createPCRSelector: expected error for negative index, got nil")
	}
}

func TestUnmarshalAKBlob_RejectsOversizedLength(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("UnmarshalAKBlob panicked on oversized length: %v", r)
		}
	}()

	if _, err := UnmarshalAKBlob([]byte{0xff, 0xff, 0xff, 0xff, 0x01}); err == nil {
		t.Fatal("UnmarshalAKBlob: expected error for oversized length, got nil")
	}
}

// newTestCert issues a certificate from tmpl, self-signed when parent is nil.
func newTestCert(t *testing.T, tmpl, parent *x509.Certificate, key, parentKey *rsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return der, cert
}

func newTestCA(t *testing.T, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	_, ca := newTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TPM manufacturer CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, key, nil)
	return ca
}

func TestVerifyEKCertificate_TCGProfile(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	ekKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	ca := newTestCA(t, caKey)

	// An EK certificate has an empty subject, a critical directoryName SAN and
	// only the TCG EK extended key usage.
	rdn, err := asn1.Marshal(pkix.Name{CommonName: "tpm"}.ToRDNSequence())
	if err != nil {
		t.Fatalf("marshal name: %v", err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: rdn}})
	if err != nil {
		t.Fatalf("marshal SAN: %v", err)
	}
	der, _ := newTestCert(t, &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{2, 23, 133, 8, 1}},
		KeyUsage:           x509.KeyUsageKeyEncipherment,
		ExtraExtensions:    []pkix.Extension{{Id: oidSubjectAltName, Critical: true, Value: san}},
	}, ca, ekKey, caKey)

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if err := NewVerifier().VerifyEKCertificate(der, roots); err != nil {
		t.Errorf("genuine EK certificate rejected: %v", err)
	}

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	untrusted := x509.NewCertPool()
	untrusted.AddCert(newTestCA(t, otherKey))
	if err := NewVerifier().VerifyEKCertificate(der, untrusted); err == nil {
		t.Error("EK certificate from an untrusted manufacturer accepted")
	}
}
