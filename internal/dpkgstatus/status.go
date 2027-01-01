// Package dpkgstatus interprets the Status field in a single dpkg -s record.
package dpkgstatus

import "strings"

// Installed accepts a fully installed package, including one held at its
// current version. Indented lines belong to the preceding control field.
func Installed(output string) bool {
	found := false
	for _, line := range strings.Split(output, "\n") {
		value, ok := strings.CutPrefix(line, "Status:")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		if found || len(fields) != 3 || (fields[0] != "install" && fields[0] != "hold") ||
			fields[1] != "ok" || fields[2] != "installed" {
			return false
		}
		found = true
	}
	return found
}
