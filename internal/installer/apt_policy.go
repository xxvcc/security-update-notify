package installer

import (
	"bytes"
	"errors"
	"path"

	"github.com/xxvcc/security-update-notify/internal/installer/policybackup"
)

// migrateAPTMetadata moves older SUN metadata to names ending in .bak. APT
// silently ignores that suffix; the former .absent and .bak.<timestamp> names
// produced a notice during every apt invocation.
func (i *Installer) migrateAPTMetadata(b *backup) error {
	if err := i.ensureDir(path.Dir(aptPeriodicPath), 0o755); err != nil {
		return failure("create apt configuration directory", err)
	}
	legacyMarker, err := i.validAbsentMarkerAt(aptLegacyAbsentPath, aptAbsentMarkerContents, "apt")
	if err != nil {
		return failure("inspect legacy apt absence marker", err)
	}
	if legacyMarker {
		currentMarker, err := i.validAbsentMarkerAt(aptAbsentMarkerPath, aptAbsentMarkerContents, "apt")
		if err != nil {
			return failure("inspect apt absence marker", err)
		}
		if !currentMarker {
			if err := i.fs.WriteFileAtomic(aptAbsentMarkerPath, []byte(aptAbsentMarkerContents), 0o600); err != nil {
				return failure("migrate apt absence marker", err)
			}
			// This is a transaction-owned rename, not a package-created default.
			// Restoring it together with the legacy marker would leave both names.
			b.skipDependencyCapturePath[aptAbsentMarkerPath] = true
		}
		if err := i.fs.Remove(aptLegacyAbsentPath); err != nil {
			return failure("remove legacy apt absence marker", err)
		}
	}

	entries, err := i.fs.ReadDir(path.Dir(aptPeriodicPath))
	if err != nil {
		return failure("list apt configuration backups", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		stamp := policybackup.LegacyAPT.Stamp(name)
		if stamp == "" {
			continue
		}
		source := path.Join(path.Dir(aptPeriodicPath), name)
		destination := path.Join(path.Dir(aptPeriodicPath), policybackup.APT.Name(stamp))
		if err := i.snapshotAdditionalPath(b, source); err != nil {
			return err
		}
		if err := i.snapshotAdditionalPath(b, destination); err != nil {
			return err
		}
		sourceData, sourceExists, err := i.readTrustedRegularFile(source, 4<<20)
		if err != nil || !sourceExists {
			if err == nil {
				err = errors.New("legacy apt backup disappeared")
			}
			return failure("inspect legacy apt backup", err)
		}
		destinationData, destinationExists, err := i.readTrustedRegularFile(destination, 4<<20)
		if err != nil {
			return failure("inspect migrated apt backup", err)
		}
		if destinationExists {
			if !bytes.Equal(sourceData, destinationData) {
				return failure("migrate apt backup", errors.New("legacy and migrated backups differ: "+name))
			}
		} else if err := i.copyNode(source, destination); err != nil {
			return failure("migrate apt backup", err)
		}
		if err := i.fs.Remove(source); err != nil {
			return failure("remove legacy apt backup", err)
		}
	}
	return nil
}
