package installer

import (
	"bytes"
	"fmt"
	"path"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
)

func (i *Installer) installBackendPolicy(plan installPlan, payload Payload, b *backup) error {
	p, err := policyForEngine(plan.profile.Engine)
	if err != nil {
		return err
	}
	if err := i.ensureDir(path.Dir(p.current), 0o755); err != nil {
		return failure("create "+p.backend+" configuration directory", err)
	}
	if p.backend == "apt" {
		if err := i.ensureDir(path.Dir(needrestartPolicyPath), 0o755); err != nil {
			return failure("create needrestart directory", err)
		}
		if err := i.fs.WriteFileAtomic(needrestartPolicyPath, payload.Needrestart, 0o644); err != nil {
			return failure("install needrestart policy", err)
		}
	}
	if err := i.installAutomaticPolicy(p, b); err != nil {
		return err
	}
	if p.backend == "apt" {
		if err := i.fs.WriteFileAtomic(aptUnattendedPath, []byte(aptUnattendedPolicy), 0o644); err != nil {
			return failure("install unattended-upgrades policy", err)
		}
	}
	return nil
}

func (i *Installer) installAutomaticPolicy(p policyFiles, b *backup) error {
	original, info, err := i.readTrustedRegularFileInfo(p.current, p.limit)
	if err != nil {
		return failure("read "+p.backend+" automatic config", err)
	}
	stable, stableInfo, err := i.readTrustedRegularFileInfo(p.stable, p.limit)
	if err != nil {
		return failure("inspect stable "+p.backend+" backup", err)
	}
	marker, err := i.validAbsentMarkerAt(p.marker, p.markerText, p.backend)
	if err != nil {
		return failure("inspect "+p.backend+" absence marker", err)
	}

	// Render and validate before publishing any history that purge could later
	// mistake for an original policy. APT has a fixed template. DNF preserves
	// unmanaged keys and the verified access metadata of its source.
	data := []byte(aptPeriodicConfig)
	template, templateInfo := p.current, info
	if p.backend == "dnf" {
		data = original
		label := "dnf automatic config"
		if info == nil && stableInfo != nil {
			template, templateInfo, data = p.stable, stableInfo, stable
			label = "stable dnf backup"
		}
		if _, err := parseStrictINI(data); err != nil {
			return failure("validate "+label, err)
		}
		data = managedDNFPolicy(data)
		if _, err := parseStrictINI(data); err != nil {
			return failure("validate managed dnf automatic config", err)
		}
	}

	// Preserve the original even if it already matches our template. Without
	// this baseline a later purge could treat an existing file as SUN-owned.
	if info != nil && stableInfo == nil && !marker {
		source, err := i.oldestPolicyBackup(p, false)
		if err != nil {
			return failure("select original "+p.backend+" backup", err)
		}
		if source == "" {
			source = p.current
		}
		if err := i.copyNode(source, p.stable); err != nil {
			return failure("create stable "+p.backend+" backup", err)
		}
	}
	if info != nil {
		if bytes.Equal(original, data) {
			return nil
		}
		if err := i.snapshotPolicyChange(p, b, original); err != nil {
			return err
		}
	}
	if p.backend == "dnf" && templateInfo != nil {
		err = i.fs.WriteFileAtomicLike(p.current, data, template, templateInfo)
	} else {
		err = i.fs.WriteFileAtomic(p.current, data, 0o644)
	}
	if err != nil {
		return failure("install "+p.backend+" automatic policy", err)
	}
	return nil
}

func (i *Installer) snapshotPolicyChange(p policyFiles, b *backup, original []byte) error {
	stamp := i.now().Format("20060102150405")
	name := path.Join(path.Dir(p.current), p.history.Name(stamp))
	existing, exists, err := i.readTrustedRegularFile(name, p.limit)
	if err != nil {
		return failure("inspect policy history", err)
	}
	if exists {
		if bytes.Equal(existing, original) {
			return nil
		}
		return failure("preserve policy history", fmt.Errorf("another snapshot already exists at %s", name))
	}
	if err := i.snapshotAdditionalPath(b, name); err != nil {
		return err
	}
	if err := i.copyNode(p.current, name); err != nil {
		return failure("backup "+p.backend+" automatic config", err)
	}
	return nil
}

func managedDNFPolicy(data []byte) []byte {
	for _, setting := range [][3]string{
		{"commands", "upgrade_type", "security"},
		{"commands", "apply_updates", "yes"},
		{"commands", "reboot", "never"},
		{"emitters", "emit_via", "stdio"},
		{"base", "debuglevel", "1"},
	} {
		data = setINI(data, setting[0], setting[1], setting[2])
	}
	return data
}

func setINI(data []byte, section, key, value string) []byte {
	trimmedData := strings.TrimSuffix(string(data), "\n")
	var lines []string
	if trimmedData != "" {
		lines = strings.Split(trimmedData, "\n")
	}
	output := make([]string, 0, len(lines)+2)
	inSection, seenSection, written := false, false, false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) >= 2 && strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if inSection && !written {
				output = append(output, key+" = "+value)
				written = true
			}
			// Normalize the header exactly like dnfconfig.ParseStrict. Both run as a pair over the
			// same file, so a shape one accepts and the other misses (e.g. the padded "[ commands ]")
			// would append a second "[commands]" and make the managed config fail its own duplicate
			// -section validation, aborting the install.
			inSection = strings.EqualFold(strings.TrimSpace(trimmed[1:len(trimmed)-1]), section)
			seenSection = seenSection || inSection
			output = append(output, line)
			continue
		}
		lineKey := ""
		if before, _, ok := strings.Cut(trimmed, "="); ok {
			lineKey = strings.TrimSpace(before)
		}
		if inSection && strings.EqualFold(lineKey, key) {
			output = append(output, key+" = "+value)
			written = true
		} else {
			output = append(output, line)
		}
	}
	if !seenSection {
		output = append(output, "["+section+"]", key+" = "+value)
	} else if inSection && !written {
		output = append(output, key+" = "+value)
	}
	return []byte(strings.Join(output, "\n") + "\n")
}

func parseStrictINI(data []byte) (map[string]string, error) {
	return dnfconfig.ParseStrict(data)
}
