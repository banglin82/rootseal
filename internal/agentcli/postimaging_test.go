package agentcli

import (
	"strings"
	"testing"
)

func TestHandlePostImaging_RejectsSecretsInArgv(t *testing.T) {
	cases := map[string]string{
		"--current-password=hunter2": "ROOTSEAL_LUKS_PASSWORD",
		"--enrollment-token=hunter2": "ROOTSEAL_ENROLLMENT_TOKEN",
	}
	for arg, envVar := range cases {
		err := HandlePostImaging([]string{"--device=/dev/null", "--server=localhost:1", arg})
		if err == nil || !strings.Contains(err.Error(), envVar) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: got %v", arg, err)
		}
	}
}

func TestValidateSecretFlags_Accepted(t *testing.T) {
	t.Setenv("ROOTSEAL_LUKS_PASSWORD", "from-env")
	t.Setenv("ROOTSEAL_ENROLLMENT_TOKEN", "from-env")
	for _, password := range []string{"", "-"} {
		if err := validateSecretFlags(password, ""); err != nil {
			t.Errorf("--current-password=%q: %v", password, err)
		}
	}
}
