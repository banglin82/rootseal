// Package tpm2 provides TPM 2.0 attestation using github.com/google/go-tpm
package tpm2

import (
	"bytes"
	"fmt"
	"io"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// CreatePrimary creates a primary key under the owner hierarchy
func CreatePrimary(t transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	primary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.RSASRKTemplate),
	}

	return primary.Execute(t)
}

// FlushContext flushes a TPM handle
func FlushContext(t transport.TPM, handle tpm2.TPMHandle) error {
	flush := tpm2.FlushContext{
		FlushHandle: handle,
	}
	_, err := flush.Execute(t)
	return err
}

// ReadPCRs reads the specified PCR values
func ReadPCRs(t transport.TPM, pcrs []int) (map[int][]byte, error) {
	remaining, err := createPCRSelector(pcrs)
	if err != nil {
		return nil, err
	}

	// A TPM returns at most 8 digests per PCR_Read, so keep asking for the
	// PCRs that are still unread.
	result := make(map[int][]byte)
	for len(selectedPCRs(remaining)) > 0 {
		pcrRead := tpm2.PCRRead{
			PCRSelectionIn: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{
					{
						Hash:      tpm2.TPMAlgSHA256,
						PCRSelect: bytes.Clone(remaining),
					},
				},
			},
		}

		resp, err := pcrRead.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("failed to read PCRs: %w", err)
		}

		digests := resp.PCRValues.Digests
		read := 0
		for _, sel := range resp.PCRSelectionOut.PCRSelections {
			for _, n := range selectedPCRs(sel.PCRSelect) {
				if sel.Hash != tpm2.TPMAlgSHA256 || read >= len(digests) ||
					n>>3 >= len(remaining) || remaining[n>>3]&(1<<(n&0x7)) == 0 {
					return nil, fmt.Errorf("unexpected PCR_Read response")
				}
				result[n] = digests[read].Buffer
				remaining[n>>3] &^= 1 << (n & 0x7)
				read++
			}
		}
		if read == 0 {
			return nil, fmt.Errorf("TPM returned no values for requested PCRs %v", selectedPCRs(remaining))
		}
	}

	return result, nil
}

// selectedPCRs returns the PCR indices set in a selection bitmap, ascending.
func selectedPCRs(mask []byte) []int {
	var pcrs []int
	for i, b := range mask {
		for j := 0; j < 8; j++ {
			if b&(1<<j) != 0 {
				pcrs = append(pcrs, i*8+j)
			}
		}
	}
	return pcrs
}

// createPCRSelector creates a PCR selection bitmap for the given PCR indices
func createPCRSelector(pcrs []int) ([]byte, error) {
	const sizeOfPCRSelect = 3
	mask := make([]byte, sizeOfPCRSelect)

	for _, n := range pcrs {
		if n < 0 || n >= 8*sizeOfPCRSelect {
			return nil, fmt.Errorf("PCR index %d is out of range", n)
		}
		mask[n>>3] |= 1 << (n & 0x7) // #nosec G602 -- 0 <= n < 8*sizeOfPCRSelect (24) is checked above, so n>>3 < 3
	}

	return mask, nil
}

// GetTPMInfo returns basic TPM information
func GetTPMInfo(t transport.TPM) (manufacturer string, err error) {
	caps := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}

	resp, err := caps.Execute(t)
	if err != nil {
		return "", fmt.Errorf("failed to get TPM capabilities: %w", err)
	}

	props, err := resp.CapabilityData.Data.TPMProperties()
	if err != nil {
		return "", err
	}

	if len(props.TPMProperty) > 0 {
		mfr := props.TPMProperty[0].Value
		manufacturer = string([]byte{
			byte(mfr >> 24), // #nosec G115 -- shift zeroes upper bits, cast is safe
			byte(mfr >> 16), // #nosec G115
			byte(mfr >> 8),  // #nosec G115
			byte(mfr),       // #nosec G115 -- low byte of uint32
		})
	}

	return manufacturer, nil
}

// TPMCloser wraps transport.TPMCloser for convenience
type TPMCloser = transport.TPMCloser

// TPM wraps transport.TPM for convenience
type TPM = transport.TPM

// Ensure io.Closer is implemented
var _ io.Closer = (TPMCloser)(nil)
