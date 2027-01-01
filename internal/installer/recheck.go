package installer

import (
	"errors"
	"fmt"

	"github.com/xxvcc/security-update-notify/internal/recheck"
)

// Additional paths leave pre-3.6 journals valid without extending the old
// required snapshot set. Publish the link only after both units are durable.
func (i *Installer) installRecheckUnits(b *backup) error {
	if err := i.ensureDir(recheck.WantsDir, 0o755); err != nil {
		return err
	}
	exists, err := i.exists(recheck.WantsLink)
	if err != nil {
		return err
	}
	if exists {
		if target, err := i.fs.Readlink(recheck.WantsLink); err != nil || target != recheck.WantsTarget {
			return errors.Join(fmt.Errorf("unexpected dependency at %s", recheck.WantsLink), err)
		}
	}
	for _, unit := range []struct{ name, data string }{
		{recheck.ServiceFile, recheck.ServiceContents},
		{recheck.PathFile, recheck.PathContents},
	} {
		if _, _, err := i.readTrustedRegularFile(unit.name, 1<<20); err != nil {
			return err
		}
		if err := i.snapshotAdditionalPath(b, unit.name); err != nil {
			return err
		}
		if err := i.fs.WriteFileAtomic(unit.name, []byte(unit.data), 0o644); err != nil {
			return err
		}
	}
	if !exists {
		if err := i.snapshotAdditionalPath(b, recheck.WantsLink); err != nil {
			return err
		}
		if err := i.fs.Symlink(recheck.WantsTarget, recheck.WantsLink); err != nil {
			return err
		}
	}
	return i.fs.SyncDir(recheck.WantsDir)
}

func (i *Installer) cancelPendingRecheck(b *backup) error {
	if _, exists, err := i.readTrustedRegularFile(recheck.StatePath, 4<<10); err != nil || !exists {
		return err
	}
	if err := i.snapshotAdditionalPath(b, recheck.StatePath); err != nil {
		return err
	}
	return i.fs.Remove(recheck.StatePath)
}
