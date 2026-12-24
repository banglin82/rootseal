package agent

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"testing"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
)

// mockChanger implements LUKSChanger for testing ReplaceKeyInPlace
type mockChanger struct {
	setCalled bool
	old, new  *encryption.Key
	fail      bool
}

func (m *mockChanger) SetKey(ctx context.Context, devname string, oldKey, newKey *encryption.Key) error {
	m.setCalled = true
	m.old, m.new = oldKey, newKey
	if m.fail {
		return errors.New("setkey failed")
	}
	return nil
}

// mockOperator models a LUKS device as a map of keyslot to passphrase.
type mockOperator struct {
	slots       map[int]string
	added       bool
	removeCalls []int
	removeErr   error
	checkErr    error
}

func (m *mockOperator) AddKey(_ context.Context, _ string, _, newKey *encryption.Key) error {
	m.added = true
	slot := newKey.Slot
	if slot == encryption.AnyKeyslot {
		for slot = 0; m.slots[slot] != ""; slot++ {
		}
	}
	m.slots[slot] = string(newKey.Value)
	return nil
}

func (m *mockOperator) RemoveKey(_ context.Context, _ string, slot int, _ *encryption.Key) error {
	m.removeCalls = append(m.removeCalls, slot)
	if m.removeErr != nil {
		return m.removeErr
	}
	delete(m.slots, slot)
	return nil
}

func (m *mockOperator) CheckKey(_ context.Context, _ string, key *encryption.Key) (bool, error) {
	return m.slots[key.Slot] == string(key.Value), m.checkErr
}

func (m *mockOperator) ReadKeyslots(string) (*encryption.Keyslots, error) {
	keyslots := map[string]*encryption.Keyslot{}
	for slot := range m.slots {
		keyslots[strconv.Itoa(slot)] = &encryption.Keyslot{}
	}
	return &encryption.Keyslots{Keyslots: keyslots}, nil
}

func TestReplaceKeyInPlace_Success(t *testing.T) {
	mc := &mockChanger{}
	oldKey := encryption.NewKey(1, []byte{0x01})
	newKey := encryption.NewKey(1, []byte{0x02})
	ctx := context.Background()
	if err := ReplaceKeyInPlace(ctx, mc, "/dev/fake", oldKey, newKey); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if !mc.setCalled || mc.old != oldKey || mc.new != newKey {
		t.Fatalf("SetKey not called with expected args")
	}
}

func TestReplaceKeyInPlace_Failure(t *testing.T) {
	mc := &mockChanger{fail: true}
	oldKey := encryption.NewKey(1, []byte{0x01})
	newKey := encryption.NewKey(1, []byte{0x02})
	ctx := context.Background()
	if err := ReplaceKeyInPlace(ctx, mc, "/dev/fake", oldKey, newKey); err == nil {
		t.Fatalf("expected error, got nil")
	}
}

func TestAddNewAndRemoveOld_RemovesTheSlotHoldingAuthKey(t *testing.T) {
	for _, authSlot := range []int{encryption.AnyKeyslot, 3} {
		mo := &mockOperator{slots: map[int]string{0: "other", 3: "old"}}
		newKey := encryption.NewKey(encryption.AnyKeyslot, []byte("new"))
		auth := encryption.NewKey(authSlot, []byte("old"))

		if err := AddNewAndRemoveOld(context.Background(), mo, "/dev/fake", newKey, auth, nil); err != nil {
			t.Fatalf("auth slot %d: %v", authSlot, err)
		}
		if !slices.Equal(mo.removeCalls, []int{3}) {
			t.Fatalf("auth slot %d: removed %v, want [3]", authSlot, mo.removeCalls)
		}
		if want := map[int]string{0: "other", 1: "new"}; !maps.Equal(mo.slots, want) {
			t.Fatalf("auth slot %d: keyslots %v", authSlot, mo.slots)
		}
	}
}

func TestAddNewAndRemoveOld_RefusesBeforeChanging(t *testing.T) {
	cases := map[string]struct {
		device           *mockOperator
		newSlot, oldSlot int
	}{
		"passphrase in no slot":    {&mockOperator{slots: map[int]string{0: "other"}}, -1, -1},
		"passphrase in two slots":  {&mockOperator{slots: map[int]string{1: "old", 2: "old"}}, -1, -1},
		"explicit slot mismatch":   {&mockOperator{slots: map[int]string{0: "other", 2: "old"}}, -1, 0},
		"slot check fails":         {&mockOperator{slots: map[int]string{2: "old"}, checkErr: errors.New("io")}, -1, -1},
		"new key in the old slot":  {&mockOperator{slots: map[int]string{2: "old"}}, 2, -1},
		"new key in explicit slot": {&mockOperator{slots: map[int]string{2: "old"}}, 2, 2},
	}
	for name, c := range cases {
		newKey := encryption.NewKey(c.newSlot, []byte("new"))
		auth := encryption.NewKey(c.oldSlot, []byte("old"))
		if err := AddNewAndRemoveOld(context.Background(), c.device, "/dev/fake", newKey, auth, nil); err == nil {
			t.Errorf("%s: expected error", name)
		}
		if c.device.added || len(c.device.removeCalls) != 0 {
			t.Errorf("%s: device was modified", name)
		}
	}
}

func TestAddNewAndRemoveOld_RemoveFails(t *testing.T) {
	mo := &mockOperator{slots: map[int]string{2: "old"}, removeErr: errors.New("boom")}
	newKey := encryption.NewKey(encryption.AnyKeyslot, []byte("new"))
	auth := encryption.NewKey(encryption.AnyKeyslot, []byte("old"))
	if err := AddNewAndRemoveOld(context.Background(), mo, "/dev/fake", newKey, auth, nil); err == nil {
		t.Fatal("expected error")
	}
}
