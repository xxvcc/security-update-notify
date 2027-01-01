package installer

import (
	"bytes"
	"maps"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/config"
)

func TestDefaultsMatchRuntimeSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := config.Write(&buf, configDefaults); err != nil {
		t.Fatal(err)
	}
	got, err := config.ReadForUpgrade(&buf)
	if err != nil || !maps.Equal(configDefaults, got) {
		t.Fatalf("default round trip: %v, %v", got, err)
	}
}
