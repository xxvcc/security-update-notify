package dpkgstatus

import "testing"

func TestInstalled(t *testing.T) {
	for _, tt := range []struct {
		output string
		want   bool
	}{
		{"Package: example\nStatus: install ok installed\n", true},
		{"Status: hold ok installed\n", true},
		{"Status:\thold ok installed\r\n", true},
		{"Status: deinstall ok config-files\n", false},
		{"Status: install ok half-configured", false},
		{"Status: hold reinstreq installed", false},
		{"Status: install ok unpacked", false},
		{"Status: missing", false},
		{"Status: install ok installed\nStatus: install ok installed", false},
		{"Description: example\n Status: install ok installed", false},
		{"", false},
	} {
		if got := Installed(tt.output); got != tt.want {
			t.Errorf("Installed(%q) = %t, want %t", tt.output, got, tt.want)
		}
	}
}
