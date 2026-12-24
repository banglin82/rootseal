//go:build linux

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
)

// newLUKSImage formats a file-backed LUKS2 volume with passphrase in slot. No
// root privileges are needed for keyslot operations on a regular file.
func newLUKSImage(t *testing.T, slot, passphrase string) string {
	t.Helper()
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("cryptsetup not installed")
	}
	image := filepath.Join(t.TempDir(), "luks.img")
	f, err := os.Create(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(32 << 20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("cryptsetup", "luksFormat", "--type=luks2", "--batch-mode",
		"--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000", "--key-slot="+slot, "--key-file=-", image)
	cmd.Stdin = strings.NewReader(passphrase)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("luksFormat: %v: %s", err, out)
	}
	return image
}

func unlocks(t *testing.T, l *luks.LUKS, image string, slot int, passphrase string) bool {
	t.Helper()
	ok, err := l.CheckKey(context.Background(), image, encryption.NewKey(slot, []byte(passphrase)))
	if err != nil {
		t.Fatalf("CheckKey: %v", err)
	}
	return ok
}

func TestCryptsetup_AddNewAndRemoveOld(t *testing.T) {
	image := newLUKSImage(t, "3", "old-passphrase")
	l := luks.New(luks.AESXTSPlain64Cipher)

	newKey := encryption.NewKey(encryption.AnyKeyslot, []byte("new-passphrase"))
	auth := encryption.NewKey(encryption.AnyKeyslot, []byte("old-passphrase"))
	if err := AddNewAndRemoveOld(context.Background(), Cryptsetup{LUKSKeys: l}, image, newKey, auth, nil); err != nil {
		t.Fatal(err)
	}
	if unlocks(t, l, image, encryption.AnyKeyslot, "old-passphrase") {
		t.Error("old passphrase still unlocks")
	}
	if !unlocks(t, l, image, encryption.AnyKeyslot, "new-passphrase") {
		t.Error("new passphrase does not unlock")
	}
}

func TestCryptsetup_ReplaceKeyInPlace(t *testing.T) {
	image := newLUKSImage(t, "2", "old-passphrase")
	l := luks.New(luks.AESXTSPlain64Cipher)

	newKey := encryption.NewKey(encryption.AnyKeyslot, []byte("new-passphrase"))
	wrong := encryption.NewKey(encryption.AnyKeyslot, []byte("wrong-passphrase"))
	if err := ReplaceKeyInPlace(context.Background(), Cryptsetup{LUKSKeys: l}, image, wrong, newKey); err == nil {
		t.Fatal("replaced a key with the wrong passphrase")
	}

	auth := encryption.NewKey(encryption.AnyKeyslot, []byte("old-passphrase"))
	if err := ReplaceKeyInPlace(context.Background(), Cryptsetup{LUKSKeys: l}, image, auth, newKey); err != nil {
		t.Fatal(err)
	}
	if unlocks(t, l, image, encryption.AnyKeyslot, "old-passphrase") {
		t.Error("old passphrase still unlocks")
	}
	if !unlocks(t, l, image, encryption.AnyKeyslot, "new-passphrase") {
		t.Error("new passphrase does not unlock")
	}
}
