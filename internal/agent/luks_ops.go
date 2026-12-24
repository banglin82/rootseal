package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strconv"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"go.uber.org/zap"
)

// LUKSKeys are the keyslot operations of the go-blockdevice LUKS provider.
type LUKSKeys interface {
	AddKey(ctx context.Context, devname string, key, newKey *encryption.Key) error
	RemoveKey(ctx context.Context, devname string, slot int, key *encryption.Key) error
	CheckKey(ctx context.Context, devname string, key *encryption.Key) (bool, error)
}

// LUKSOperator provides the operations used in the add+remove flow.
type LUKSOperator interface {
	LUKSKeys
	ReadKeyslots(devname string) (*encryption.Keyslots, error)
}

// LUKSChanger provides SetKey used in replace-in-place flow.
type LUKSChanger interface {
	SetKey(ctx context.Context, devname string, oldKey, newKey *encryption.Key) error
}

// Cryptsetup adds to the go-blockdevice LUKS provider the operations it lacks
// (luksChangeKey) or restricts: its ReadKeyslots rejects volumes that have, for
// example, a PBKDF2 keyslot.
type Cryptsetup struct{ LUKSKeys }

// ReadKeyslots lists the active keyslots of devname.
func (Cryptsetup) ReadKeyslots(devname string) (*encryption.Keyslots, error) {
	cmd := exec.Command("cryptsetup", "luksDump", "--dump-json-metadata", devname) // #nosec G204 -- fixed binary, no shell
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cryptsetup luksDump: %w", err)
	}
	var keyslots encryption.Keyslots
	var metadata struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
	}
	if err := json.Unmarshal(out, &metadata); err != nil {
		return nil, fmt.Errorf("parse LUKS2 metadata: %w", err)
	}
	keyslots.Keyslots = make(map[string]*encryption.Keyslot, len(metadata.Keyslots))
	for id := range metadata.Keyslots {
		keyslots.Keyslots[id] = &encryption.Keyslot{}
	}
	return &keyslots, nil
}

// SetKey replaces oldKey with newKey.
func (Cryptsetup) SetKey(ctx context.Context, devname string, oldKey, newKey *encryption.Key) error {
	args := []string{
		"luksChangeKey", devname,
		"--batch-mode",
		"--key-file=-",
		"--keyfile-size=" + strconv.Itoa(len(oldKey.Value)),
		"--new-keyfile-size=" + strconv.Itoa(len(newKey.Value)),
	}
	if oldKey.Slot != encryption.AnyKeyslot {
		args = append(args, "--key-slot="+strconv.Itoa(oldKey.Slot))
	}
	args = append(args, "-")

	input := slices.Concat(oldKey.Value, newKey.Value)
	defer clear(input)

	cmd := exec.CommandContext(ctx, "cryptsetup", args...) // #nosec G204 -- fixed binary, no shell
	cmd.Stdin = bytes.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("cryptsetup luksChangeKey: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// ReplaceKeyInPlace replaces the old passphrase with the new one (luksChangeKey equivalent).
func ReplaceKeyInPlace(ctx context.Context, l LUKSChanger, device string, oldKey, newKey *encryption.Key) error {
	if err := l.SetKey(ctx, device, oldKey, newKey); err != nil {
		return fmt.Errorf("replace in place failed: %w", err)
	}
	return nil
}

// keyslotOf returns the single keyslot that key unlocks.
func keyslotOf(ctx context.Context, l LUKSOperator, device string, key *encryption.Key) (int, error) {
	candidates := []int{key.Slot}
	if key.Slot == encryption.AnyKeyslot {
		keyslots, err := l.ReadKeyslots(device)
		if err != nil {
			return 0, fmt.Errorf("read keyslots: %w", err)
		}
		candidates = candidates[:0]
		for id := range keyslots.Keyslots {
			slot, err := strconv.Atoi(id)
			if err != nil {
				return 0, fmt.Errorf("invalid keyslot %q: %w", id, err)
			}
			candidates = append(candidates, slot)
		}
		slices.Sort(candidates)
	}

	var matches []int
	for _, slot := range candidates {
		ok, err := l.CheckKey(ctx, device, encryption.NewKey(slot, key.Value))
		if err != nil {
			return 0, fmt.Errorf("check keyslot %d: %w", slot, err)
		}
		if ok {
			matches = append(matches, slot)
		}
	}
	if len(matches) != 1 {
		return 0, fmt.Errorf("cannot determine the old keyslot: passphrase matches keyslots %v", matches)
	}
	return matches[0], nil
}

// AddNewAndRemoveOld adds the new key, then removes the keyslot that holds
// authKey. If logger is nil, no debug logging is performed.
func AddNewAndRemoveOld(ctx context.Context, l LUKSOperator, device string, newKey, authKey *encryption.Key, logger *zap.Logger) error {
	if logger != nil {
		logger.Info("AddNewAndRemoveOld called",
			zap.String("device", device),
			zap.Int("newKey.Slot", newKey.Slot),
			zap.Int("newKey.Value.len", len(newKey.Value)),
			zap.Int("authKey.Slot", authKey.Slot),
			zap.Int("authKey.Value.len", len(authKey.Value)),
		)
	}

	// Resolve before adding, so that nothing changes if it cannot be done.
	oldSlot, err := keyslotOf(ctx, l, device, authKey)
	if err != nil {
		return err
	}
	if newKey.Slot == oldSlot {
		return fmt.Errorf("new key slot %d is the slot being removed", oldSlot)
	}

	if logger != nil {
		logger.Info("calling library AddKey", zap.String("device", device))
	}
	if err := l.AddKey(ctx, device, authKey, newKey); err != nil {
		if logger != nil {
			logger.Error("library AddKey failed", zap.Error(err))
		}
		return fmt.Errorf("add key failed: %w", err)
	}

	if logger != nil {
		logger.Info("library AddKey succeeded")
		logger.Info("calling library RemoveKey", zap.Int("slot", oldSlot))
	}

	// Remove the old key using the NEW key to authorize
	if err := l.RemoveKey(ctx, device, oldSlot, newKey); err != nil {
		if logger != nil {
			logger.Error("library RemoveKey failed", zap.Error(err))
		}
		return fmt.Errorf("remove old key failed: %w", err)
	}

	if logger != nil {
		logger.Info("library RemoveKey succeeded")
	}

	return nil
}
