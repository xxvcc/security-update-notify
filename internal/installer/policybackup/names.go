// Package policybackup defines the on-disk names shared by policy installation,
// rollback and purge. Only exact SUN names can be selected as recovery sources.
package policybackup

import "strings"

const (
	APTFile      = "20auto-upgrades"
	APTPath      = "/etc/apt/apt.conf.d/" + APTFile
	DNFFile      = "automatic.conf"
	DNFPath      = "/etc/dnf/" + DNFFile
	Stable       = ".security-update-notify.bak"
	LegacyAbsent = ".security-update-notify.absent"
	Absent       = LegacyAbsent + ".bak"
	Proof        = ".security-update-notify.dependency-default.bak"
	APTAbsent    = "security-update-notify: original file absent\n"
	DNF4Absent   = "security-update-notify: original file absent; engine=dnf4\n"
	DNF5Absent   = "security-update-notify: original file absent; engine=dnf5\n"
)

// History formats contain one timestamp slot. APT now requires the .bak
// suffix so apt does not report the file as an ignored configuration.
type History string

const (
	APT       History = APTFile + ".security-update-notify.*.bak"
	LegacyAPT History = APTFile + Stable + ".*"
	DNF       History = DNFFile + Stable + ".*"
)

func ValidStamp(value string) bool {
	if len(value) != len("20060102150405") {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (h History) Name(stamp string) string {
	return strings.Replace(string(h), "*", stamp, 1)
}

func (h History) Stamp(name string) string {
	prefix, suffix, _ := strings.Cut(string(h), "*")
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return ""
	}
	stamp, ok := strings.CutSuffix(rest, suffix)
	if !ok || !ValidStamp(stamp) {
		return ""
	}
	return stamp
}

func Timestamps(names []string, formats ...History) []string {
	var matches []string
	for _, name := range names {
		for _, format := range formats {
			if format.Stamp(name) != "" {
				matches = append(matches, name)
				break
			}
		}
	}
	return matches
}
