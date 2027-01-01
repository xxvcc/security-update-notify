package run

import (
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/backend"
	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/statefile"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

func TestCollectAPTPackageFactsClassifiesCommandAndRepositoryFailures(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "apt-get.calls")
	t.Setenv("SUN_APT_CALL_LOG", calls)
	writeTestCommand(t, dir, "apt-get", `
printf '%s\n' "$*" >> "$SUN_APT_CALL_LOG"
case "$*" in
  "-s --with-new-pkgs upgrade")
    printf '%s\n' 'Inst openssl [1] (2 Debian-Security:stable-security [amd64])'
    exit 1
    ;;
  "-s --with-new-pkgs --ignore-hold upgrade")
    printf '%s\n' \
      'Inst openssl [1] (2 Debian-Security:stable-security [amd64])' \
      'Inst linux-image [1] (2 Debian-Security:stable-security [amd64])'
    ;;
  "-s check -qq") printf '%s\n' 'E: Unmet dependencies.' >&2; exit 100 ;;
  *) exit 2 ;;
esac
`)
	writeTestCommand(t, dir, "apt-mark", "printf '%s\\n' linux-image\n")
	writeTestCommand(t, dir, "apt-config", "exit 1\n")
	writeTestCommand(t, dir, "dpkg", "printf '%s\\n' 'packages are only half configured'\n")
	writeTestCommand(t, dir, "systemctl", "printf '%s\\n' failed\n")
	writeTestCommand(t, dir, "journalctl", "printf '%s\\n' 'NO_PUBKEY DEADBEEF'\n")
	t.Setenv("PATH", dir)
	t.Setenv("SECURITY_UPDATE_NOTIFY_APT_LISTS_DIR", filepath.Join(t.TempDir(), "missing-lists"))

	pending, blocked, issues := collectAPTPackageFacts(true, time.Now(), 7)
	log, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if !strings.HasPrefix(args, "-s ") {
			t.Errorf("daily apt-get probe could take the installation lock: %q", args)
		}
	}
	if !strings.Contains(string(log), "-s check -qq\n") {
		t.Errorf("missing simulated dependency check: %s", log)
	}
	if pending.Count != 0 || len(pending.Packages) != 0 || len(blocked) != 0 {
		t.Fatalf("pending=%+v blocked=%v", pending, blocked)
	}
	for _, code := range []string{
		"apt-simulation-failed", "apt-config-unreadable", "dpkg-audit", "apt-broken",
		"apt-repository-signature", "apt-metadata-missing",
	} {
		if !hasIssueCode(issues, code) {
			t.Errorf("missing issue %q in %v", code, issues)
		}
	}
}

func TestCollectAPTPackageFactsReportsBlockedQueryFailure(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "apt-get", `
case "$*" in
  "-s --with-new-pkgs upgrade") ;;
  "-s --with-new-pkgs --ignore-hold upgrade") exit 2 ;;
  "-s check -qq") ;;
  *) exit 2 ;;
esac
`)
	writeTestCommand(t, dir, "apt-mark", "printf '%s\\n' openssl\n")
	writeTestCommand(t, dir, "apt-config", `printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' 'Unattended-Upgrade::Origins-Pattern:: "security";'`)
	writeTestCommand(t, dir, "dpkg", "exit 0\n")
	writeTestCommand(t, dir, "systemctl", "printf '%s\\n' success\n")
	t.Setenv("PATH", dir)
	lists := t.TempDir()
	metadata := filepath.Join(lists, "security_InRelease")
	if err := os.WriteFile(metadata, []byte("Valid-Until: "+time.Now().Add(24*time.Hour).Format(time.RFC1123Z)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURITY_UPDATE_NOTIFY_APT_LISTS_DIR", lists)

	_, blocked, issues := collectAPTPackageFacts(true, time.Now(), 7)
	if len(blocked) != 0 || !hasIssueCode(issues, "apt-blocked-query-failed") || hasIssueCode(issues, "apt-check") {
		t.Fatalf("blocked=%v issues=%v", blocked, issues)
	}
}

func TestCollectAPTPackageFactsDoesNotTrustFailedOutputWhenHealthDisabled(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "apt-get", `
printf '%s\n' 'Inst openssl [1] (2 Debian-Security:stable-security [amd64])'
exit 2
`)
	t.Setenv("PATH", dir)

	pending, blocked, issues := collectAPTPackageFacts(false, time.Now(), 7)
	if pending.Count != 0 || len(pending.Packages) != 0 || len(blocked) != 0 || len(issues) != 0 {
		t.Fatalf("failed APT output was trusted: pending=%+v blocked=%v issues=%v", pending, blocked, issues)
	}
}

func TestCollectAPTPackageFactsIncludesNewKernelDependenciesAndHeldMetapackages(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "apt-get", `
case "$*" in
  "-s --with-new-pkgs upgrade")
    printf '%s\n' 'Inst linux-image-2 (2 Ubuntu:jammy-security [amd64])' \
      'Inst linux-image-generic [1] (2 Ubuntu:jammy-security [amd64])' ;;
  "-s --with-new-pkgs --ignore-hold upgrade")
    printf '%s\n' 'Inst linux-image-2 (2 Ubuntu:jammy-security [amd64])' \
      'Inst linux-image-generic [1] (2 Ubuntu:jammy-security [amd64])' \
      'Inst linux-image-lowlatency [1] (2 Ubuntu:jammy-security [amd64])' ;;
  "-s upgrade"|"-s --ignore-hold upgrade")
    printf '%s\n' 'The following packages have been kept back:' 'linux-image-generic linux-image-lowlatency' ;;
  "-s check -qq") ;;
  *) exit 2 ;;
esac
`)
	writeTestCommand(t, dir, "apt-mark", "printf '%s\\n' linux-image-lowlatency\n")
	writeTestCommand(t, dir, "apt-config", "exit 1\n")
	writeTestCommand(t, dir, "dpkg", "exit 0\n")
	writeTestCommand(t, dir, "systemctl", "printf '%s\\n' success\n")
	t.Setenv("SECURITY_UPDATE_NOTIFY_APT_LISTS_DIR", t.TempDir())
	pending, observation, blocked, _ := collectAPTPackageFactsObserved(true, time.Now(), 7)
	if !pending.Known || pending.Count != 2 || observation != statefile.ObservationPresent || strings.Join(pending.Packages, ",") != "linux-image-2,linux-image-generic" {
		t.Fatalf("pending=%+v observation=%v", pending, observation)
	}
	if strings.Join(blocked, ",") != "linux-image-lowlatency" {
		t.Fatalf("held metapackage was not detected: %v", blocked)
	}
}

func TestPartialPositivePackageObservationCannotProveRecovery(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "apt-get", `printf '%s\n' \
  'Inst openssl [1] (2 Ubuntu:jammy-security [amd64])' \
  'Inst incomplete-record'
`)
	pending, observation, _, issues := collectAPTPackageFactsObserved(false, time.Now(), 7)
	if pending.Count != 1 || observation != statefile.ObservationPresent {
		t.Fatalf("confirmed positive evidence was lost: pending=%+v observation=%v", pending, observation)
	}
	if pending.Known || len(issues) != 0 {
		t.Fatalf("hidden partial-query failure could close an alert episode: pending=%+v issues=%v", pending, issues)
	}
}

func TestCollectDNFPackageFactsClassifiesSignatureAndBlockedUpdates(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
	"--version") printf '%s\n' '4.14.0' ;;
  "-q updateinfo list security")
    printf '%s\n' 'RHSA-2026:1 Important/Sec. visible.x86_64'
    printf '%s\n' 'certificate verification failed' >&2
    exit 1
    ;;
  "-q --disableplugin=versionlock --disableexcludes=all updateinfo list security")
    printf '%s\n' \
      'RHSA-2026:1 Important/Sec. visible.x86_64' \
      'RHSA-2026:2 Critical/Sec. blocked.noarch'
    ;;
  "-q check") exit 1 ;;
  *) exit 2 ;;
esac
`)
	t.Setenv("PATH", dir)
	t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", filepath.Join(t.TempDir(), "missing.conf"))

	pending, blocked, issues := collectDNFPackageFacts(true)
	if pending.Count != 0 || len(pending.Packages) != 0 || len(blocked) != 0 {
		t.Fatalf("pending=%+v blocked=%v", pending, blocked)
	}
	for _, code := range []string{"dnf-repository-signature", "dnf-automatic-config", "dnf-check"} {
		if !hasIssueCode(issues, code) {
			t.Errorf("missing issue %q in %v", code, issues)
		}
	}
}

func TestCollectDNF5PackageFactsUsesAdvisoryJSONAndTransactionConstraints(t *testing.T) {
	dir := t.TempDir()
	callLog := filepath.Join(t.TempDir(), "dnf.calls")
	writeTestCommand(t, dir, "dnf", `
printf '%s\n' "$*" >> "$SUN_DNF_CALL_LOG"
case "$*" in
  "--version")
    printf '%s\n' 'dnf5 version 5.2.18.0'
    ;;
  "-q advisory list --security --updates --json")
    printf '%s\n' '[{"name":"FEDORA-2026-visible","type":"security","severity":"Important","nevra":"visible-2-1.fc43.x86_64"},{"name":"FEDORA-2026-locked","type":"security","severity":"Moderate","nevra":"locked-2-1.fc43.noarch"}]'
    ;;
  "-q check-upgrade --security")
	printf '%s\n' 'Upgrades' 'visible.x86_64 2-1.fc43 updates'
    exit 100
    ;;
	"-q --setopt=disable_excludes=* check-upgrade --security")
	printf '%s\n' 'Upgrades' \
	  'visible.x86_64 2-1.fc43 updates' \
	  'locked.noarch 2-1.fc43 updates' \
	  'excluded.aarch64 2-1.fc43 updates'
	  exit 100
	  ;;
  "-q --setopt=exclude= --setopt=excludepkgs= --setopt=*.excludepkgs= advisory list --security --updates --json")
    printf '%s\n' '[{"name":"FEDORA-2026-visible","type":"security","severity":"Important","nevra":"visible-2-1.fc43.x86_64"},{"name":"FEDORA-2026-locked","type":"security","severity":"Moderate","nevra":"locked-2-1.fc43.noarch"},{"name":"FEDORA-2026-excluded","type":"security","severity":"Low","nevra":"excluded-2-1.fc43.aarch64"}]'
    ;;
  "-q check") exit 0 ;;
  *) exit 2 ;;
esac
`)
	conf := filepath.Join(t.TempDir(), "automatic.conf")
	if err := os.WriteFile(conf, []byte("[commands]\nupgrade_type = security\napply_updates = yes\nreboot = never\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SUN_DNF_CALL_LOG", callLog)
	t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", conf)

	pending, blocked, issues := collectDNFPackageFacts(true)
	if pending.Count != 1 || pending.Crit != 1 || len(pending.Packages) != 1 || pending.Packages[0] != "visible-2-1.fc43.x86_64" {
		t.Fatalf("pending=%+v", pending)
	}
	if got := strings.Join(blocked, ","); got != "excluded.aarch64,locked.noarch" {
		t.Fatalf("blocked=%q", got)
	}
	if len(issues) != 0 {
		t.Fatalf("issues=%v", issues)
	}
	calls, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-q advisory list --security --updates --json",
		"-q check-upgrade --security",
		"-q --setopt=disable_excludes=* check-upgrade --security",
		"-q --setopt=exclude= --setopt=excludepkgs= --setopt=*.excludepkgs= advisory list --security --updates --json",
		"-q check",
	} {
		if strings.Count(string(calls), want+"\n") != 1 {
			t.Fatalf("DNF5 command missing or repeated %q:\n%s", want, calls)
		}
	}
}

func TestCollectDNF5PackageFactsAcceptsNoSecurityUpdatesMessage(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' 'dnf5 version 5.4.2.1' ;;
  "-q advisory list --security --updates --json"|"-q --setopt=exclude= --setopt=excludepkgs= --setopt=*.excludepkgs= advisory list --security --updates --json")
    printf '%s\n' '[]'
    ;;
  "-q check-upgrade --security")
    printf '%s\n' 'No security updates needed, but 16 update(s) available'
    ;;
	"-q --setopt=disable_excludes=* check-upgrade --security")
	  printf '%s\n' 'No security updates needed, but 16 update(s) available'
	  ;;
  "-q check") ;;
  *) exit 2 ;;
esac
`)
	conf := filepath.Join(t.TempDir(), "automatic.conf")
	if err := os.WriteFile(conf, []byte("[commands]\nupgrade_type = security\napply_updates = yes\nreboot = never\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", conf)

	pending, blocked, issues := collectDNFPackageFacts(true)
	if pending.Count != 0 || len(blocked) != 0 || len(issues) != 0 {
		t.Fatalf("pending=%+v blocked=%v issues=%v", pending, blocked, issues)
	}
}

func TestCollectDNF5PackageFactsFallsBackToAdvisoriesWhenAssociationFails(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' 'dnf5 version 5.4.2.1' ;;
  "-q advisory list --security --updates --json")
    printf '%s\n' '[{"name":"FEDORA-2026-openssl","type":"security","severity":"Critical","nevra":"openssl-2-1.fc44.x86_64"}]'
    ;;
  "-q check-upgrade --security")
    printf '%s\n' 'kernel.x86_64 2-1.fc44 updates'
    exit 100
    ;;
  *) exit 2 ;;
esac
`)
	t.Setenv("PATH", dir)

	pending, blocked, issues := collectDNFPackageFacts(false)
	if pending.Count != 1 || pending.Crit != 1 || len(pending.Packages) != 1 || pending.Packages[0] != "openssl-2-1.fc44.x86_64" {
		t.Fatalf("advisory fallback pending=%+v", pending)
	}
	if len(blocked) != 0 || len(issues) != 0 {
		t.Fatalf("blocked=%v issues=%v", blocked, issues)
	}
}

func TestCollectDNFPackageFactsDoesNotTrustFailedOutputWhenHealthDisabled(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' '4.14.0' ;;
  "-q updateinfo list security")
    printf '%s\n' 'RHSA-2026:1 Important/Sec. openssl.x86_64'
    exit 2
    ;;
  *) exit 2 ;;
esac
`)
	t.Setenv("PATH", dir)

	pending, blocked, issues := collectDNFPackageFacts(false)
	if pending.Count != 0 || len(pending.Packages) != 0 || len(blocked) != 0 || len(issues) != 0 {
		t.Fatalf("failed DNF output was trusted: pending=%+v blocked=%v issues=%v", pending, blocked, issues)
	}
}

func TestCollectDNF5PackageFactsDoesNotTrustFailedOrTruncatedOutputWhenHealthDisabled(t *testing.T) {
	for _, test := range []struct {
		name, advisory string
	}{
		{
			name: "failed",
			advisory: `printf '%s\n' '[{"name":"FEDORA-2026-openssl","type":"security","severity":"Critical","nevra":"openssl-2-1.fc44.x86_64"}]'
exit 2`,
		},
		{
			name: "truncated",
			advisory: `printf '%s\n' '[{"name":"FEDORA-2026-openssl","type":"security","severity":"Critical","nevra":"openssl-2-1.fc44.x86_64"}]'
head -c 8388609 /dev/zero | tr '\000' ' '`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' 'dnf5 version 5.4.2.1' ;;
  "-q advisory list --security --updates --json")
    `+test.advisory+`
    ;;
  "-q check-upgrade --security")
    printf '%s\n' 'openssl.x86_64 2-1.fc44 updates'
    exit 100
    ;;
  *) exit 2 ;;
esac
`)
			t.Setenv("PATH", dir)

			pending, blocked, issues := collectDNFPackageFacts(false)
			if pending.Count != 0 || len(pending.Packages) != 0 || len(blocked) != 0 || len(issues) != 0 {
				t.Fatalf("%s DNF5 output was trusted: pending=%+v blocked=%v issues=%v", test.name, pending, blocked, issues)
			}
		})
	}
}

func TestCollectDNF5PackageFactsReportsUnrestrictedQueryFailures(t *testing.T) {
	for _, failingCommand := range []string{"advisory", "transaction"} {
		t.Run(failingCommand, func(t *testing.T) {
			dir := t.TempDir()
			writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' 'dnf5 version 5.4.2.1' ;;
  "-q advisory list --security --updates --json"|"-q --setopt=exclude= --setopt=excludepkgs= --setopt=*.excludepkgs= advisory list --security --updates --json")
    if [ "$SUN_FAIL_DNF_QUERY" = advisory ] && [ "$*" != "-q advisory list --security --updates --json" ]; then
      printf '%s\n' 'failed to download metadata' >&2
      exit 2
    fi
    printf '%s\n' '[{"name":"FEDORA-2026-visible","type":"security","severity":"Important","nevra":"visible-2-1.fc44.x86_64"}]'
    ;;
  "-q check-upgrade --security")
    printf '%s\n' 'visible.x86_64 2-1.fc44 updates'
    exit 100
    ;;
  "-q --setopt=disable_excludes=* check-upgrade --security")
    if [ "$SUN_FAIL_DNF_QUERY" = transaction ]; then
      printf '%s\n' 'failed to download metadata' >&2
      exit 2
    fi
    printf '%s\n' 'visible.x86_64 2-1.fc44 updates'
    exit 100
    ;;
  "-q check") ;;
  *) exit 2 ;;
esac
`)
			conf := filepath.Join(t.TempDir(), "automatic.conf")
			if err := os.WriteFile(conf, []byte("[commands]\nupgrade_type = security\napply_updates = yes\nreboot = never\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			t.Setenv("SUN_FAIL_DNF_QUERY", failingCommand)
			t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", conf)

			pending, blocked, issues := collectDNFPackageFacts(true)
			if pending.Count != 1 || len(blocked) != 0 {
				t.Fatalf("pending=%+v blocked=%v", pending, blocked)
			}
			for _, code := range []string{"dnf-repository-failed", "dnf-blocked-query-failed"} {
				if !hasIssueCode(issues, code) {
					t.Fatalf("missing issue %q in %v", code, issues)
				}
			}
		})
	}
}

func TestCollectDNFPackageFactsReportsSuccessfulButIncompleteRepositoryQueries(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' '4.14.0' ;;
  "-q updateinfo list security")
    printf '%s\n' 'Ignoring repositories: security' >&2
    ;;
  "-q --disableplugin=versionlock --disableexcludes=all updateinfo list security")
    printf '%s\n' 'failed to download metadata for repo security' >&2
    exit 1
    ;;
  "-q check") ;;
  *) exit 2 ;;
esac
`)
	conf := filepath.Join(t.TempDir(), "automatic.conf")
	if err := os.WriteFile(conf, []byte("[commands]\nupgrade_type = security\napply_updates = yes\nreboot = never\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", conf)

	_, _, issues := collectDNFPackageFacts(true)
	for _, code := range []string{"dnf-repository-failed", "dnf-blocked-query-failed"} {
		if !hasIssueCode(issues, code) {
			t.Fatalf("missing issue %q in %v", code, issues)
		}
	}
}

func TestDNFRepositoryErrorsOnStdoutAreNotIgnored(t *testing.T) {
	for _, test := range []struct {
		output, want string
	}{
		{output: "certificate verification failed", want: "dnf-repository-signature"},
		{output: "Ignoring repositories: security", want: "dnf-repository-failed"},
	} {
		issue, failed := dnfRepositoryIssue(sysexec.Result{Stdout: test.output}, true)
		if !failed || issue.Code != test.want {
			t.Fatalf("output=%q issue=%+v failed=%v want=%q", test.output, issue, failed, test.want)
		}
	}
	issue, failed := dnfRepositoryIssue(sysexec.Result{StdoutTruncated: true}, true)
	if !failed || issue.Code != "dnf-repository-failed" {
		t.Fatalf("truncated repository query issue=%+v failed=%v", issue, failed)
	}
}

func TestDNFRepositoryPackageNamesAreNotDiagnostics(t *testing.T) {
	for _, output := range []string{
		"FEDORA-2026:1 Important/Sec. gnutls.x86_64",
		"FEDORA-2026:2 Moderate/Sec. rustls.noarch",
		"FEDORA-2026:3 Low/Sec. detached-signature.aarch64",
	} {
		if issue, failed := dnfRepositoryIssue(sysexec.Result{Stdout: output}, true); failed {
			t.Fatalf("package output=%q issue=%+v", output, issue)
		}
	}
	jsonOutput := `[{"name":"tls-signature-rollup","type":"security","severity":"Important","nevra":"gnutls-1-1.x86_64"}]`
	if issue, failed := dnfStructuredRepositoryIssue(sysexec.Result{Stdout: jsonOutput}, true); failed {
		t.Fatalf("valid DNF5 JSON issue=%+v", issue)
	}
	if issue, failed := dnfStructuredRepositoryIssue(sysexec.Result{
		Stdout: jsonOutput,
		Stderr: "GPG signature verification failed for repository metadata",
	}, true); !failed || issue.Code != "dnf-repository-signature" {
		t.Fatalf("DNF5 stderr issue=%+v failed=%v", issue, failed)
	}
}

func TestAPTRepositoryStatusProbeFailureIsExplicit(t *testing.T) {
	for _, test := range []struct {
		name, body string
	}{
		{name: "failed command", body: "exit 2\n"},
		{name: "empty status", body: "exit 0\n"},
		{name: "stderr warning", body: "printf '%s\\n' success\nprintf '%s\\n' warning >&2\n"},
		{name: "multiple values", body: "printf '%s\\n' success failed\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestCommand(t, dir, "systemctl", test.body)
			t.Setenv("PATH", dir)
			lists := t.TempDir()
			metadata := filepath.Join(lists, "security_InRelease")
			if err := os.WriteFile(metadata, []byte("Valid-Until: "+time.Now().Add(24*time.Hour).Format(time.RFC1123Z)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SECURITY_UPDATE_NOTIFY_APT_LISTS_DIR", lists)
			if issues := checkAPTRepository(time.Now(), 7); !hasIssueCode(issues, "apt-daily-status-unreadable") {
				t.Fatalf("issues=%v", issues)
			}
		})
	}
}

func TestAPTRepositoryDoesNotTrustFailedJournalOutput(t *testing.T) {
	dir := t.TempDir()
	writeTestCommand(t, dir, "systemctl", "printf '%s\\n' failed\n")
	writeTestCommand(t, dir, "journalctl", "printf '%s\\n' 'NO_PUBKEY DEADBEEF'\nexit 2\n")
	lists := t.TempDir()
	metadata := filepath.Join(lists, "security_InRelease")
	if err := os.WriteFile(metadata, []byte("Valid-Until: "+time.Now().Add(24*time.Hour).Format(time.RFC1123Z)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURITY_UPDATE_NOTIFY_APT_LISTS_DIR", lists)
	issues := checkAPTRepository(time.Now(), 7)
	if !hasIssueCode(issues, "apt-daily-failed") || hasIssueCode(issues, "apt-repository-signature") {
		t.Fatalf("failed journal output affected repository classification: %v", issues)
	}
}

func TestInspectAPTMetadataRejectsUnreadableSecurityEntries(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("Valid-Until: "+time.Now().Add(24*time.Hour).Format(time.RFC1123Z)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "security_InRelease")); err != nil {
		t.Fatal(err)
	}
	issues := inspectAPTMetadata(dir, time.Now(), 7)
	for _, code := range []string{"apt-metadata-unreadable", "apt-security-metadata-missing"} {
		if !hasIssueCode(issues, code) {
			t.Fatalf("missing issue %q in %v", code, issues)
		}
	}
}

func TestCollectDNFPackageFactsFailsClosedOnUnknownGeneration(t *testing.T) {
	for _, test := range []struct {
		name          string
		probe         string
		healthEnabled bool
		wantIssue     bool
	}{
		{name: "unknown output with health enabled", probe: "printf '%s\\n' 'dnf version future'", healthEnabled: true, wantIssue: true},
		{name: "failed probe with health enabled", probe: "printf '%s\\n' '4.14.0'; exit 2", healthEnabled: true, wantIssue: true},
		{name: "unknown output with health disabled", probe: "printf '%s\\n' 'dnf version future'", healthEnabled: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			callLog := filepath.Join(t.TempDir(), "dnf.calls")
			writeTestCommand(t, dir, "dnf", `
printf '%s\n' "$*" >> "$SUN_DNF_CALL_LOG"
if [ "$*" = "--version" ]; then
  `+test.probe+`
  exit 0
fi
printf '%s\n' 'unexpected non-probe command' >&2
exit 99
`)
			t.Setenv("PATH", dir)
			t.Setenv("SUN_DNF_CALL_LOG", callLog)

			pending, blocked, issues := collectDNFPackageFacts(test.healthEnabled)
			if pending.Count != 0 || len(blocked) != 0 {
				t.Fatalf("pending=%+v blocked=%v", pending, blocked)
			}
			if got := hasIssueCode(issues, "dnf-generation-probe-failed"); got != test.wantIssue {
				t.Fatalf("generation issue=%v want %v; issues=%v", got, test.wantIssue, issues)
			}
			calls, err := os.ReadFile(callLog)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(calls); got != "--version\n" {
				t.Fatalf("calls=%q; advisory or DNF4 fallback command executed", got)
			}
		})
	}
}

func TestCollectPatchWatchdogDeduplicatesStateFailures(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(statePath, []byte("marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", statePath)
	cfg := patchTestConfig(t, "CHECK_UPDATE_HEALTH=0\nCHECK_SELF_UPDATE=0\n")
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)

	patch, pending := collectPatchWatchdog(cfg, "unsupported", backend.RestartState{
		RebootRequired:   true,
		RestartAttention: true,
	}, "2.7.3", patchCollectOptions{PersistState: true, Now: now})
	if pending.Count != 0 || !patch.RiskAttention {
		t.Fatalf("pending=%+v patch=%+v", pending, patch)
	}
	if strings.Count(patch.Sig, "patch-state-write") != 1 {
		t.Fatalf("state failure was not deduplicated: %q", patch.Sig)
	}
}

func TestCollectPatchWatchdogReportsInvalidAgeWithoutOverwritingIt(t *testing.T) {
	cfg := patchTestConfig(t, "CHECK_UPDATE_HEALTH=0\nCHECK_SELF_UPDATE=0\n")
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
	for _, value := range []string{"broken", "0", "-1"} {
		t.Run(value, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "reboot-required.first_seen")
			original := []byte(value + "\n")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", dir)
			patch, _ := collectPatchWatchdog(cfg, "unsupported", backend.RestartState{
				RebootRequired: true,
			}, "3.1.1", patchCollectOptions{PersistState: true, Now: now})
			if !patch.RiskAttention || !strings.Contains(patch.Sig, "patch-state-write") {
				t.Fatalf("invalid age was not surfaced: %+v", patch)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(original) {
				t.Fatalf("invalid age was overwritten: got %q want %q", got, original)
			}
		})
	}
}

func TestCollectPatchWatchdogReportsRestartProbeFailure(t *testing.T) {
	cfg := patchTestConfig(t, "CHECK_UPDATE_HEALTH=0\nCHECK_SELF_UPDATE=0\n")
	patch, _ := collectPatchWatchdog(cfg, "unsupported", backend.RestartState{
		ProbeIssue: "dnf-restart-probe-failed",
	}, "3.0.2", patchCollectOptions{Now: time.Date(2026, 7, 27, 12, 0, 0, 0, time.UTC)})
	if !patch.RiskAttention || !strings.Contains(patch.Sig, "dnf-restart-probe-failed") {
		t.Fatalf("patch=%+v", patch)
	}
}

func TestCollectPatchWatchdogPreservesAgesAcrossUnknownObservations(t *testing.T) {
	commandDir := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv("PATH", commandDir)
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", stateDir)
	cfg := patchTestConfig(t, "CHECK_UPDATE_HEALTH=0\nCHECK_SELF_UPDATE=0\nPENDING_ALERT_DAYS=3\nRESTART_ALERT_DAYS=3\n")
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store := statefile.Store{Dir: stateDir}
	for _, name := range []string{"pending-security.first_seen", "reboot-required.first_seen", "service-restart.first_seen"} {
		if err := store.WriteInt(name, now.Add(-4*24*time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}

	writeTestCommand(t, commandDir, "apt-get", "exit 2\n")
	patch, pending := collectPatchWatchdog(cfg, "apt", backend.RestartState{
		ProbeIssue: "apt-restart-probe-failed",
	}, "3.1.4", patchCollectOptions{PersistState: true, Now: now})
	if pending.Count != 0 || strings.Contains(patch.Sig, "pending-stale") ||
		strings.Contains(patch.Sig, "reboot-stale") || strings.Contains(patch.Sig, "service-restart-stale") {
		t.Fatalf("unknown observations triggered stale alerts: pending=%+v patch=%+v", pending, patch)
	}
	for _, name := range []string{"pending-security.first_seen", "reboot-required.first_seen", "service-restart.first_seen"} {
		if first, err := store.ReadInt(name); err != nil || first != now.Add(-4*24*time.Hour).Unix() {
			t.Fatalf("unknown observation changed %s: first=%d err=%v", name, first, err)
		}
	}

	writeTestCommand(t, commandDir, "apt-get", "printf '%s\\n' 'Inst openssl [1] (2 Debian-Security:12/stable-security [amd64])'\n")
	patch, pending = collectPatchWatchdog(cfg, "apt", backend.RestartState{
		RebootRequired:   true,
		RestartAttention: true,
	}, "3.1.4", patchCollectOptions{PersistState: true, Now: now})
	if pending.Count != 1 || !strings.Contains(patch.Sig, "pending-stale") ||
		!strings.Contains(patch.Sig, "reboot-stale") || !strings.Contains(patch.Sig, "service-restart-stale") {
		t.Fatalf("confirmed active observations lost original ages: pending=%+v patch=%+v", pending, patch)
	}

	writeTestCommand(t, commandDir, "apt-get", "exit 0\n")
	patch, pending = collectPatchWatchdog(cfg, "apt", backend.RestartState{}, "3.1.4", patchCollectOptions{PersistState: true, Now: now})
	if pending.Count != 0 || patch.RiskAttention {
		t.Fatalf("confirmed absence remained active: pending=%+v patch=%+v", pending, patch)
	}
	for _, name := range []string{"pending-security.first_seen", "reboot-required.first_seen", "service-restart.first_seen"} {
		if _, err := os.Stat(filepath.Join(stateDir, name)); !os.IsNotExist(err) {
			t.Fatalf("confirmed absence did not remove %s: %v", name, err)
		}
	}
}

func TestCollectSelfUpdateReportsLookupAndStateErrors(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(statePath, []byte("marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\n")
	wantLookupErr := errors.New("release endpoint unavailable")
	latest, available, checkErr, stateErr := collectSelfUpdate(cfg, "2.7.3", statefile.Store{Dir: statePath}, patchCollectOptions{
		PersistState: true,
		Now:          time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC),
		LatestRelease: func(*http.Client, string) (string, error) {
			return "", wantLookupErr
		},
	})
	if latest != "" || available || !errors.Is(checkErr, wantLookupErr) || stateErr == nil {
		t.Fatalf("latest=%q available=%v checkErr=%v stateErr=%v", latest, available, checkErr, stateErr)
	}
}

func TestInspectAPTMetadata(t *testing.T) {
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
	write := func(t *testing.T, name, validUntil string, modTime time.Time) string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		body := "Origin: Debian\nValid-Until: " + validUntil + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("fresh security metadata", func(t *testing.T) {
		dir := write(t, "deb.debian.org_debian-security_dists_trixie-security_InRelease", now.Add(24*time.Hour).Format(time.RFC1123Z), now)
		if got := inspectAPTMetadata(dir, now, 7); len(got) != 0 {
			t.Fatalf("issues=%v", got)
		}
	})
	t.Run("ordinary jammy main index exceeds the old 256 KiB cap", func(t *testing.T) {
		dir := write(t, "security.ubuntu.com_ubuntu_dists_jammy-security_InRelease", now.Add(24*time.Hour).Format(time.RFC1123Z), now)
		// Official jammy/InRelease measured 270087 bytes. Keep the fixture local
		// and deterministic while retaining the genuine metadata size boundary.
		prefix := "Origin: Ubuntu\nSuite: jammy\n"
		body := prefix + strings.Repeat("x", 270087-len(prefix))
		if err := os.WriteFile(filepath.Join(dir, "archive.ubuntu.com_ubuntu_dists_jammy_InRelease"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := inspectAPTMetadata(dir, now, 7); len(got) != 0 {
			t.Fatalf("legitimate distribution metadata rejected: %v", got)
		}
	})
	t.Run("expired", func(t *testing.T) {
		dir := write(t, "security_InRelease", now.Add(-time.Hour).Format(time.RFC1123Z), now)
		if !hasIssueCode(inspectAPTMetadata(dir, now, 7), "apt-metadata-expired") {
			t.Fatal("expired metadata was not reported")
		}
	})
	t.Run("stale", func(t *testing.T) {
		dir := write(t, "security_InRelease", now.Add(24*time.Hour).Format(time.RFC1123Z), now.Add(-8*24*time.Hour))
		if !hasIssueCode(inspectAPTMetadata(dir, now, 7), "apt-metadata-stale") {
			t.Fatal("stale metadata was not reported")
		}
	})
	t.Run("fresh non-security metadata does not mask stale security metadata", func(t *testing.T) {
		dir := t.TempDir()
		security := filepath.Join(dir, "debian-security_InRelease")
		main := filepath.Join(dir, "debian-main_InRelease")
		body := []byte("Valid-Until: " + now.Add(24*time.Hour).Format(time.RFC1123Z) + "\n")
		for _, path := range []string{security, main} {
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(security, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(main, now, now); err != nil {
			t.Fatal(err)
		}
		if !hasIssueCode(inspectAPTMetadata(dir, now, 7), "apt-metadata-stale") {
			t.Fatal("fresh non-security metadata masked stale security metadata")
		}
	})
	t.Run("huge stale threshold does not overflow", func(t *testing.T) {
		dir := write(t, "security_InRelease", now.Add(24*time.Hour).Format(time.RFC1123Z), now.Add(-365*24*time.Hour))
		if hasIssueCode(inspectAPTMetadata(dir, now, math.MaxInt), "apt-metadata-stale") {
			t.Fatal("an effectively unreachable stale threshold overflowed into an alert")
		}
	})
	t.Run("oversized metadata is unreadable rather than partially parsed", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "security_InRelease")
		prefix := "Valid-Until: " + now.Add(24*time.Hour).Format(time.RFC1123Z) + "\n"
		body := prefix + strings.Repeat("x", maxAPTMetadataParseBytes-len(prefix)+1)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		issues := inspectAPTMetadata(dir, now, 7)
		if !hasIssueCode(issues, "apt-metadata-unreadable") {
			t.Fatalf("oversized metadata issues=%v", issues)
		}
	})
}

func TestCollectSelfUpdateCacheForceAndSkip(t *testing.T) {
	cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\nSELF_UPDATE_CHECK_DAYS=7\n")
	store := statefile.Store{Dir: t.TempDir()}
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
	calls := 0
	lookup := func(_ *http.Client, repo string) (string, error) {
		calls++
		if repo != Repo {
			t.Fatalf("repo=%q", repo)
		}
		return "2.2.5", nil
	}

	latest, available, checkErr, stateErr := collectSelfUpdate(cfg, "2.2.4", store, patchCollectOptions{
		PersistState: true, Now: now, LatestRelease: lookup,
	})
	if latest != "2.2.5" || !available || checkErr != nil || stateErr != nil || calls != 1 {
		t.Fatalf("first check latest=%q available=%v checkErr=%v stateErr=%v calls=%d", latest, available, checkErr, stateErr, calls)
	}

	latest, available, checkErr, stateErr = collectSelfUpdate(cfg, "2.2.4", store, patchCollectOptions{
		PersistState: true, Now: now.Add(6 * 24 * time.Hour), LatestRelease: lookup,
	})
	if latest != "2.2.5" || !available || checkErr != nil || stateErr != nil || calls != 1 {
		t.Fatalf("cached check latest=%q available=%v checkErr=%v stateErr=%v calls=%d", latest, available, checkErr, stateErr, calls)
	}

	latest, available, checkErr, stateErr = collectSelfUpdate(cfg, "2.2.4", store, patchCollectOptions{
		ForceSelfUpdate: true, Now: now.Add(6 * 24 * time.Hour), LatestRelease: lookup,
	})
	if latest != "2.2.5" || !available || checkErr != nil || stateErr != nil || calls != 2 {
		t.Fatalf("forced check latest=%q available=%v checkErr=%v stateErr=%v calls=%d", latest, available, checkErr, stateErr, calls)
	}

	latest, available, checkErr, stateErr = collectSelfUpdate(cfg, "2.2.4", store, patchCollectOptions{
		SkipSelfUpdate: true, Now: now.Add(8 * 24 * time.Hour), LatestRelease: lookup,
	})
	if latest != "" || available || checkErr != nil || stateErr != nil || calls != 2 {
		t.Fatalf("skipped check latest=%q available=%v checkErr=%v stateErr=%v calls=%d", latest, available, checkErr, stateErr, calls)
	}
}

func TestCollectSelfUpdateInvalidCacheForcesRefreshAndRemainsVisible(t *testing.T) {
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name  string
		setup func(*testing.T, statefile.Store)
	}{
		{
			name: "timestamp without version",
			setup: func(t *testing.T, store statefile.Store) {
				if err := store.WriteInt("self-update.checked_at", now.Unix()); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "version without timestamp",
			setup: func(t *testing.T, store statefile.Store) {
				if err := store.WriteString("self-update.latest", "3.1.1"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "invalid version",
			setup: func(t *testing.T, store statefile.Store) {
				if err := store.WriteInt("self-update.checked_at", now.Unix()); err != nil {
					t.Fatal(err)
				}
				if err := store.WriteString("self-update.latest", "not_a_version"); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "version with surrounding whitespace",
			setup: func(t *testing.T, store statefile.Store) {
				if err := store.WriteInt("self-update.checked_at", now.Unix()); err != nil {
					t.Fatal(err)
				}
				if err := store.WriteString("self-update.latest", " 3.1.1 "); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "invalid timestamp",
			setup: func(t *testing.T, store statefile.Store) {
				if err := os.WriteFile(filepath.Join(store.Dir, "self-update.checked_at"), []byte("broken\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := store.WriteString("self-update.latest", "3.1.1"); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := statefile.Store{Dir: t.TempDir()}
			test.setup(t, store)
			cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\nSELF_UPDATE_CHECK_DAYS=7\n")
			calls := 0
			latest, available, checkErr, stateErr := collectSelfUpdate(cfg, "3.1.1", store, patchCollectOptions{
				PersistState: true,
				Now:          now,
				LatestRelease: func(*http.Client, string) (string, error) {
					calls++
					return "3.1.2", nil
				},
			})
			if calls != 1 || latest != "3.1.2" || !available || checkErr != nil || stateErr == nil {
				t.Fatalf("calls=%d latest=%q available=%v checkErr=%v stateErr=%v", calls, latest, available, checkErr, stateErr)
			}
			if repaired, err := store.ReadString("self-update.latest"); err != nil || repaired != "3.1.2" {
				t.Fatalf("repaired latest=%q err=%v", repaired, err)
			}
			if repaired, err := store.ReadInt("self-update.checked_at"); err != nil || repaired != now.Unix() {
				t.Fatalf("repaired timestamp=%d err=%v", repaired, err)
			}
		})
	}
}

func TestCollectSelfUpdateRejectsInvalidFreshVersion(t *testing.T) {
	for _, invalid := range []string{"not_a_version", " 3.1.2 "} {
		t.Run(invalid, func(t *testing.T) {
			cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\n")
			store := statefile.Store{Dir: t.TempDir()}
			latest, available, checkErr, stateErr := collectSelfUpdate(cfg, "3.1.1", store, patchCollectOptions{
				PersistState: true,
				Now:          time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC),
				LatestRelease: func(*http.Client, string) (string, error) {
					return invalid, nil
				},
			})
			if latest != "" || available || checkErr == nil || stateErr != nil {
				t.Fatalf("latest=%q available=%v checkErr=%v stateErr=%v", latest, available, checkErr, stateErr)
			}
			if _, err := os.Stat(filepath.Join(store.Dir, "self-update.latest")); !os.IsNotExist(err) {
				t.Fatalf("invalid fresh version was cached: %v", err)
			}
		})
	}
}

func TestCollectSelfUpdateReportsInvalidCurrentVersion(t *testing.T) {
	cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\n")
	store := statefile.Store{Dir: t.TempDir()}
	calls := 0
	latest, available, checkErr, stateErr := collectSelfUpdate(cfg, " 3.1.1 ", store, patchCollectOptions{
		PersistState: true,
		Now:          time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC),
		LatestRelease: func(*http.Client, string) (string, error) {
			calls++
			return "3.1.2", nil
		},
	})
	if latest != "" || available || checkErr == nil || stateErr != nil || calls != 0 {
		t.Fatalf("latest=%q available=%v checkErr=%v stateErr=%v calls=%d", latest, available, checkErr, stateErr, calls)
	}
	if _, err := os.Stat(filepath.Join(store.Dir, "self-update.latest")); !os.IsNotExist(err) {
		t.Fatalf("invalid local version caused cache mutation: %v", err)
	}
}

func TestCollectSelfUpdateHugeIntervalDoesNotOverflow(t *testing.T) {
	cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=1\nSELF_UPDATE_CHECK_DAYS="+strconv.Itoa(math.MaxInt)+"\n")
	store := statefile.Store{Dir: t.TempDir()}
	now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
	if err := store.WriteInt("self-update.checked_at", now.Add(-30*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteString("self-update.latest", "3.1.1"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	latest, available, checkErr, stateErr := collectSelfUpdate(cfg, "3.1.1", store, patchCollectOptions{
		Now: now,
		LatestRelease: func(*http.Client, string) (string, error) {
			calls++
			return "9.9.9", nil
		},
	})
	if calls != 0 || latest != "3.1.1" || available || checkErr != nil || stateErr != nil {
		t.Fatalf("calls=%d latest=%q available=%v checkErr=%v stateErr=%v", calls, latest, available, checkErr, stateErr)
	}
}

func TestTrackedAgeReadOnlyDoesNotWriteOrRemove(t *testing.T) {
	dir := t.TempDir()
	store := statefile.Store{Dir: dir}
	now := int64(1_722_000_000)
	if age, _, err := trackedAgeDays(store, "pending-security.first_seen", statefile.ObservationPresent, now, false); err != nil || age != 0 {
		t.Fatalf("missing read-only state age=%d err=%v", age, err)
	}
	path := filepath.Join(dir, "pending-security.first_seen")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("read-only tracking created state: %v", err)
	}
	if err := store.WriteInt("pending-security.first_seen", now-4*86400); err != nil {
		t.Fatal(err)
	}
	if age, _, err := trackedAgeDays(store, "pending-security.first_seen", statefile.ObservationAbsent, now, false); err != nil || age != 0 {
		t.Fatalf("inactive read-only state age=%d err=%v", age, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("read-only tracking removed state: %v", err)
	}
}

func TestReadBoundedFileRejectsSymlinksAndFIFOs(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedFile(link, 1024); err == nil {
		t.Fatal("readBoundedFile accepted a symlink")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedFile(fifo, 1024); err == nil {
		t.Fatal("readBoundedFile accepted a FIFO")
	}
}

func patchTestConfig(t *testing.T, body string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.env")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func hasIssueCode(issues []watchdog.Issue, code string) bool {
	for _, issue := range issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}
