package uninstaller

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
	"github.com/xxvcc/security-update-notify/internal/installer/policybackup"
)

func restoreDNF(root string) (string, bool, error) {
	return restoreDNFWithRemove(root, nil)
}

func restoreDNFWithRemove(root string, beforeRemove func(string) error) (string, bool, error) {
	directory, err := openRestoreDirectory(root, "/etc/dnf")
	if err != nil {
		return "", false, fmt.Errorf("open dnf configuration directory: %w", err)
	}
	if directory == nil {
		return "", false, nil
	}
	defer directory.close()
	return restoreDNFDirectory(root, directory, beforeRemove)
}

func restoreDNFDirectory(root string, directory *restoreDirectory, beforeRemove func(string) error) (string, bool, error) {
	names, err := directory.names()
	if err != nil {
		return "", false, fmt.Errorf("list dnf backups: %w", err)
	}
	if artifact := unfinishedRestoreArtifact(names); artifact != "" {
		return "", false, fmt.Errorf("unfinished dnf restore transaction requires manual recovery: %s", directory.host(artifact))
	}
	destination := dnfAutomaticName
	fixed := dnfStableName
	marker := dnfAbsentName
	proof := dnfDependencyProofName
	projectBackups := policybackup.Timestamps(names, policybackup.DNF)
	projectSnapshots, err := directory.readSnapshots(projectBackups, restoreConfigLimit)
	if err != nil {
		return "", false, fmt.Errorf("inspect dnf timestamp backups: %w", err)
	}

	fixedSnapshot, err := directory.readTrustedRegular(fixed, restoreConfigLimit)
	if err != nil {
		return "", false, fmt.Errorf("inspect dnf fixed backup: %w", err)
	}
	markerEngine, markerSnapshot, err := readDNFMarkerSnapshot(directory, marker)
	if err != nil {
		return "", false, fmt.Errorf("inspect dnf absence marker: %w", err)
	}
	proofSnapshot, err := directory.readTrustedRegular(proof, 256)
	if err != nil {
		return "", false, fmt.Errorf("inspect dnf dependency proof: %w", err)
	}

	source := ""
	var sourceSnapshot regularSnapshot
	if fixedSnapshot.exists {
		source = fixed
		sourceSnapshot = fixedSnapshot
	}
	markerExists := markerSnapshot.exists
	if source == "" && !markerExists {
		source = oldestSnapshotName(projectBackups, projectSnapshots)
		if source != "" {
			sourceSnapshot = projectSnapshots[source]
		}
	}
	// Generic automatic.conf.bak.* names were also used by administrators.
	// Even a timestamp and trusted metadata cannot prove SUN ownership.
	legacy := source != "" && source != fixed

	preserveDependencyDefault := false
	var configSnapshot regularSnapshot
	if source != "" || markerExists {
		configSnapshot, err = directory.readTrustedRegular(destination, restoreConfigLimit)
		if err != nil {
			return "", false, fmt.Errorf("inspect dnf configuration: %w", err)
		}
	}
	// A fixed backup is the authoritative pre-SUN baseline. Dependency proof is
	// only a recovery path for an originally absent configuration when no fixed
	// baseline was durably promoted before an interrupted transaction.
	if markerExists && source == "" {
		if proofSnapshot.exists {
			if markerEngine != "dnf4" {
				return "", false, errors.New("inspect dnf dependency proof: DNF5 absence marker conflicts with DNF4 dependency proof")
			}
			if !configSnapshot.exists {
				return "", false, errors.New("inspect dnf dependency proof: automatic.conf is missing")
			}
			if !bytes.Equal(proofSnapshot.data, dnfconfig.DependencyDefaultProof(configSnapshot.data)) {
				return "", false, errors.New("inspect dnf dependency proof: proof does not match automatic.conf")
			}
			preserveDependencyDefault = true
		} else if markerEngine == "dnf4" && configSnapshot.exists {
			return "", false, errors.New("inspect dnf dependency proof: cannot prove that automatic.conf is a retained DNF4 dependency default")
		}
	}

	var committedConfig *regularSnapshot
	if preserveDependencyDefault {
		source = ""
		legacy = false
		committedConfig = &configSnapshot
	} else if source != "" {
		if err := callRestoreRemoveHook(beforeRemove, directory.host(destination)); err != nil {
			return "", legacy, fmt.Errorf("restore dnf configuration from %s: %w", logicalPath(root, directory.host(source)), err)
		}
		restored, err := directory.restoreFile(source, destination, sourceSnapshot, configSnapshot)
		if err != nil {
			return "", legacy, fmt.Errorf("restore dnf configuration from %s: %w", logicalPath(root, directory.host(source)), err)
		}
		committedConfig = &restored
	} else if markerExists && configSnapshot.exists {
		if err := callRestoreRemoveHook(beforeRemove, directory.host(destination)); err != nil {
			return "", false, fmt.Errorf("restore absent dnf configuration: %w", err)
		}
		if err := directory.unlinkValidated(destination, configSnapshot); err != nil {
			return "", false, fmt.Errorf("restore absent dnf configuration: %w", err)
		}
	}

	// Retain the authoritative source or absence marker until every other
	// snapshot has been durably removed. Even if this sync fails, a retry
	// will still select the same baseline and sync any earlier unlinks.
	for _, name := range projectBackups {
		if name == source || !projectSnapshots[name].exists {
			continue
		}
		if err := callRestoreRemoveHook(beforeRemove, directory.host(name)); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf timestamp backups: %w", err)
		}
		if err := directory.unlinkValidated(name, projectSnapshots[name]); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf timestamp backups: %w", err)
		}
	}
	if err := directory.sync(); err != nil {
		return sourcePath(directory, source), legacy, fmt.Errorf("sync dnf baseline before commit: %w", err)
	}
	if markerExists {
		if err := callRestoreRemoveHook(beforeRemove, directory.host(marker)); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("commit dnf baseline restoration: %w", err)
		}
		var expected regularSnapshot
		if committedConfig != nil {
			expected = *committedConfig
		}
		if err := directory.revalidate(destination, expected, restoreConfigLimit); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("commit dnf baseline restoration: %w",
				directory.recordConflict("dnf configuration changed before marker commit", err))
		}
		if proofSnapshot.exists {
			if err := directory.revalidate(proof, proofSnapshot, 256); err != nil {
				return sourcePath(directory, source), legacy, fmt.Errorf("commit dnf baseline restoration: %w",
					directory.recordConflict("dnf dependency proof changed before marker commit", err))
			}
		}
		if err := directory.unlinkValidated(marker, markerSnapshot); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("commit dnf baseline restoration: %w", err)
		}
		if err := directory.sync(); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("sync dnf marker commit: %w", err)
		}
	}
	if source != "" {
		if err := callRestoreRemoveHook(beforeRemove, directory.host(source)); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf baseline: %w", err)
		}
	}
	if committedConfig != nil {
		if err := directory.revalidate(destination, *committedConfig, restoreConfigLimit); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("validate restored dnf configuration before cleanup: %w",
				directory.recordConflict("dnf configuration changed before cleanup", err))
		}
	}
	if source != "" {
		if err := directory.unlinkValidated(source, sourceSnapshot); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf baseline: %w", err)
		}
	}
	if proofSnapshot.exists {
		if err := callRestoreRemoveHook(beforeRemove, directory.host(proof)); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf dependency proof: %w", err)
		}
		if err := directory.unlinkValidated(proof, proofSnapshot); err != nil {
			return sourcePath(directory, source), legacy, fmt.Errorf("clean dnf dependency proof: %w", err)
		}
	}
	if err := directory.sync(); err != nil {
		return sourcePath(directory, source), legacy, fmt.Errorf("sync dnf backup cleanup: %w", err)
	}
	return sourcePath(directory, source), legacy, nil
}

func readDNFMarkerSnapshot(directory *restoreDirectory, name string) (string, regularSnapshot, error) {
	snapshot, err := directory.readTrustedRegular(name, 256)
	if err != nil || !snapshot.exists {
		return "", snapshot, err
	}
	switch string(snapshot.data) {
	case dnf4AbsentContents:
		return "dnf4", snapshot, nil
	case dnf5AbsentContents:
		return "dnf5", snapshot, nil
	default:
		return "", regularSnapshot{}, errors.New("absence marker has invalid contents")
	}
}
