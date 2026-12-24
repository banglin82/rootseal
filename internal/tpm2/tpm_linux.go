//go:build linux

package tpm2

import (
	"fmt"
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// OpenTPM opens a connection to the TPM device
func OpenTPM() (transport.TPMCloser, error) {
	// Try /dev/tpmrm0 first (resource manager), then /dev/tpm0
	paths := []string{"/dev/tpmrm0", "/dev/tpm0"}

	var lastErr error
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			lastErr = err
			continue
		}

		t, err := linuxtpm.Open(path)
		if err != nil {
			lastErr = err
			continue
		}
		return t, nil
	}

	return nil, fmt.Errorf("failed to open TPM: %w", lastErr)
}
