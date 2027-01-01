package installer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/xxvcc/security-update-notify/internal/aptconfig"
	"github.com/xxvcc/security-update-notify/internal/dependencyproof"
	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
	"github.com/xxvcc/security-update-notify/internal/filetrust"
	"github.com/xxvcc/security-update-notify/internal/installer/policybackup"
	"github.com/xxvcc/security-update-notify/internal/osrel"
)

// The fixed original and the absence marker are mutually exclusive baselines.
// Only APT and DNF4 packages can replace absence with a retained vendor file.
type policyFiles struct {
	backend, current, stable, marker, markerText, proof string
	history                                             policybackup.History
	limit                                               int64
}

func policyForEngine(engine string) (policyFiles, error) {
	switch engine {
	case osrel.EngineAPT:
		return policyFiles{backend: "apt", current: aptPeriodicPath, stable: aptStableBackupPath,
			marker: aptAbsentMarkerPath, markerText: aptAbsentMarkerContents, proof: aptDependencyProofPath,
			history: policybackup.APT, limit: 4 << 20}, nil
	case osrel.EngineDNF4, osrel.EngineDNF5:
		p := policyFiles{backend: "dnf", current: dnfAutomaticPath, stable: dnfStableBackupPath,
			marker: dnfAbsentMarkerPath, markerText: dnf5AbsentMarkerContents,
			history: policybackup.DNF, limit: dnfconfig.MaxAutomaticConfigBytes}
		if engine == osrel.EngineDNF4 {
			p.markerText, p.proof = dnfAbsentMarkerContents, dnfDependencyProofPath
		}
		return p, nil
	default:
		return policyFiles{}, fmt.Errorf("unsupported automatic-update engine %q", engine)
	}
}

func (i *Installer) validAbsentMarkerAt(markerPath, contents, backend string) (bool, error) {
	data, exists, err := i.readTrustedRegularFile(markerPath, 256)
	if err != nil || !exists {
		return exists, err
	}
	if string(data) != contents {
		return false, fmt.Errorf("%s absence marker has invalid contents", backend)
	}
	return true, nil
}

func (i *Installer) recordAbsentBaseline(p policyFiles) error {
	if err := i.ensureDir(path.Dir(p.current), 0o755); err != nil {
		return failure("create "+p.backend+" configuration directory", err)
	}
	_, stable, err := i.readTrustedRegularFile(p.stable, p.limit)
	if err != nil {
		return failure("inspect stable "+p.backend+" backup", err)
	}
	marker, err := i.validAbsentMarkerAt(p.marker, p.markerText, p.backend)
	if err != nil {
		return failure("inspect "+p.backend+" absence marker", err)
	}
	if stable || marker {
		return nil
	}
	// DNF5 has no dependency baseline promotion step. A legacy timestamp
	// can be the last copy of the original after the live file disappeared.
	if p.markerText == dnf5AbsentMarkerContents {
		source, err := i.oldestPolicyBackup(p, false)
		if err != nil {
			return failure("select original dnf backup", err)
		}
		if source != "" {
			if err := i.copyNode(source, p.stable); err != nil {
				return failure("create stable dnf backup", err)
			}
			return nil
		}
	}
	if err := i.fs.WriteFileAtomic(p.marker, []byte(p.markerText), 0o600); err != nil {
		return failure("record absent "+p.backend+" config", err)
	}
	return nil
}

func (i *Installer) validDependencyProof(p policyFiles, config []byte) (bool, error) {
	proof, exists, err := i.readTrustedRegularFile(p.proof, 256)
	if err != nil || !exists {
		return exists, err
	}
	if !bytes.Equal(proof, dependencyproof.Contents(p.backend, config)) {
		return false, fmt.Errorf("%s dependency proof does not match %s", p.backend, path.Base(p.current))
	}
	return true, nil
}

func (i *Installer) recordDependencyProof(p policyFiles) error {
	data, exists, err := i.readTrustedRegularFile(p.current, p.limit)
	if err != nil {
		return failure("inspect partial "+p.backend+" dependency config", err)
	}
	if !exists {
		return nil
	}
	if p.backend == "dnf" {
		if _, err := parseStrictINI(data); err != nil {
			return failure("validate partial dnf dependency config", err)
		}
	}
	matched, err := i.validDependencyProof(p, data)
	if err != nil {
		return failure("inspect "+p.backend+" dependency proof", err)
	}
	if matched {
		return nil
	}
	if err := i.fs.WriteFileAtomic(p.proof, dependencyproof.Contents(p.backend, data), 0o600); err != nil {
		return failure("record "+p.backend+" dependency proof", err)
	}
	return nil
}

// A timestamp from an older installation may be the only surviving original.
// APT absences can have a history of the exact managed templates, which must
// never be mistaken for a package-created default.
func (i *Installer) oldestPolicyBackup(p policyFiles, skipManagedAPT bool) (string, error) {
	dir := path.Dir(p.current)
	entries, err := i.fs.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	oldest := ""
	for _, entry := range entries {
		if p.history.Stamp(entry.Name()) == "" {
			continue
		}
		candidate := path.Join(dir, entry.Name())
		data, exists, err := i.readTrustedRegularFile(candidate, p.limit)
		if err != nil {
			return "", err
		}
		if !exists {
			return "", fs.ErrNotExist
		}
		if skipManagedAPT && aptconfig.IsManagedPeriodic(data) {
			continue
		}
		if oldest == "" || candidate < oldest {
			oldest = candidate
		}
	}
	return oldest, nil
}

// A live file alone cannot establish provenance after a previous invocation.
// Accept the current package transaction, a matching proof, or an original
// SUN history entry. DNF5 uses the packaged fallback outside /etc.
func (i *Installer) dependencyBaselineSource(p policyFiles, createdByPackage bool) (string, error) {
	source, err := i.oldestPolicyBackup(p, p.backend == "apt")
	if err != nil {
		return "", err
	}
	if source == "" {
		source = p.current
	}
	data, exists, err := i.readTrustedRegularFile(source, p.limit)
	if err != nil {
		return "", err
	}
	if !exists {
		if source != p.current {
			return "", fs.ErrNotExist
		}
		if p.backend == "dnf" {
			return "", errors.New("/etc/dnf/automatic.conf is missing after dependency verification. " +
				"Purge the incomplete SUN metadata, then reinstall dnf-automatic or restore a trusted vendor baseline before retrying")
		}
		if _, proof, err := i.readTrustedRegularFile(p.proof, 256); err != nil {
			return "", err
		} else if proof {
			return "", errors.New("20auto-upgrades is missing but its dependency proof remains")
		}
		return "", nil
	}
	if p.backend == "dnf" {
		if _, err := parseStrictINI(data); err != nil {
			return "", err
		}
	}
	if source != p.current || createdByPackage {
		return source, nil
	}
	if p.backend == "apt" && aptconfig.IsManagedPeriodic(data) {
		return "", nil
	}
	proven, err := i.validDependencyProof(p, data)
	if err != nil {
		return "", err
	}
	if !proven {
		return "", fmt.Errorf("cannot prove that %s is a retained dependency default; restore a trusted vendor baseline before retrying", p.current)
	}
	return source, nil
}

func (i *Installer) persistDependencyBaseline(p policyFiles, b *backup, createdByPackage bool) error {
	if p.proof == "" {
		return nil
	}
	marker, err := i.validAbsentMarkerAt(p.marker, p.markerText, p.backend)
	if err != nil {
		return failure("inspect "+p.backend+" absence marker after dependencies", err)
	}
	if !marker {
		return nil
	}
	// Validate even when a historical snapshot will supply the original.
	if _, _, err := i.readTrustedRegularFile(p.current, p.limit); err != nil {
		return failure("inspect dependency-created "+p.backend+" config", err)
	}
	_, stable, err := i.readTrustedRegularFile(p.stable, p.limit)
	if err != nil {
		return failure("inspect stable "+p.backend+" backup after dependencies", err)
	}
	if !stable {
		source, err := i.dependencyBaselineSource(p, createdByPackage)
		if err != nil {
			return failure("persist "+p.backend+" vendor baseline", err)
		}
		if source == "" {
			return nil
		}
		if err := i.copyNode(source, p.stable); err != nil {
			return failure("persist "+p.backend+" vendor baseline", err)
		}
		// The package survives rollback, so its new baseline must survive too.
		if err := i.captureDependencyDefaults(b); err != nil {
			return err
		}
	}
	metadata := []string{p.marker, p.proof}
	if p.backend == "apt" {
		metadata = append(metadata, aptLegacyAbsentPath)
	}
	for _, name := range metadata {
		// Journal the adopted absence before unlinking any superseded metadata.
		if err := i.keepPathAbsentOnRollback(b, name); err != nil {
			return err
		}
		if err := i.fs.Remove(name); err != nil {
			return failure("remove superseded "+name, err)
		}
	}
	return nil
}

// readTrustedRegularFile validates the metadata returned by the opened inode,
// not a preceding pathname lookup. Baselines and provenance records can affect
// what privileged configuration is preserved or restored, so writable,
// foreign-owned, or hard-linked files must never participate in that decision.
func (i *Installer) readTrustedRegularFile(name string, maxBytes int64) ([]byte, bool, error) {
	data, info, err := i.readTrustedRegularFileInfo(name, maxBytes)
	return data, info != nil, err
}

func (i *Installer) readTrustedRegularFileInfo(name string, maxBytes int64) ([]byte, fs.FileInfo, error) {
	data, info, err := i.fs.ReadRegularFile(name, maxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := filetrust.ValidateRegular(info, int(i.rootOwnerUID), 0o022, true); err != nil {
		return nil, nil, fmt.Errorf("%s must be a protected root-owned regular file with one hard link: %w", name, err)
	}
	return data, info, nil
}
