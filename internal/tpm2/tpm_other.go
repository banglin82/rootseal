//go:build !linux

package tpm2

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
)

// OpenTPM reports that TPM device access is unavailable on this platform
func OpenTPM() (transport.TPMCloser, error) {
	return nil, fmt.Errorf("TPM device access is only supported on Linux: %w", errors.ErrUnsupported)
}
