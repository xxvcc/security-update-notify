package policybackup

import (
	"slices"
	"testing"
)

func TestHistoryRecognizesOnlyExactSUNNames(t *testing.T) {
	const stamp = "20260726120000"
	for format, want := range map[History]string{
		APT:       "20auto-upgrades.security-update-notify.20260726120000.bak",
		LegacyAPT: "20auto-upgrades.security-update-notify.bak.20260726120000",
		DNF:       "automatic.conf.security-update-notify.bak.20260726120000",
	} {
		if format.Name(stamp) != want || format.Stamp(want) != stamp {
			t.Errorf("did not round-trip %s", want)
		}
		names := []string{"automatic.conf.bak." + stamp, want + ".tmp", "x" + want, format.Name("bad"), format.Name(stamp + "0"), want}
		if got := Timestamps(names, format); !slices.Equal(got, []string{want}) {
			t.Errorf("matched %v", got)
		}
	}
}
