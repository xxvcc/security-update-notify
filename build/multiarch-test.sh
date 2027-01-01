#!/usr/bin/env bash
# From the source root, run the five Linux targets on a native amd64 host with
# qemu-user-static. Keep restore syscall and packaged-runtime gates independent.
set -euo pipefail
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
architectures=(amd64 arm64 386 ppc64le s390x)

run_arch() {
  local arch="$1"
  shift
  case "$arch" in
    amd64|386) "$@" ;;
    arm64) qemu-aarch64-static "$@" ;;
    ppc64le) qemu-ppc64le-static "$@" ;;
    s390x) qemu-s390x-static "$@" ;;
    *) echo "unknown architecture: $arch" >&2; return 2 ;;
  esac
}

case "${1:-}" in
  restore)
    tests='^(TestPurgeRestorePreservesFileMetadataAndXattrs|TestPurgeRestoresFixedAPTBackupWhenDestinationIsMissing|TestPurgeAPTDoesNotDeleteFixedBackupReplacedDuringCleanup|TestPurgeDNFDoesNotDeleteConfigRecreatedAfterValidatedTargetDisappears|TestRestoreFileRetainsConcurrentDestinationChangedAfterExchange|TestRestoreFileExchangeFallbackPreservesConcurrentWritesAndCompensatesSafely|TestRestoreFileExchangeFallbackPublishesRestoredBytesWhenRenameFlagsAreRejected)$'
    for arch in "${architectures[@]}"; do
      binary="$work/uninstaller-$arch.test"
      CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$binary" ./internal/uninstaller
      run_arch "$arch" "$binary" -test.run "$tests" -test.count=1
    done
    exit 0
    ;;
  package)
    # Privileged SUN ignores all fixture path overrides. Never probe the
    # host's real configuration when testing a packaged binary.
    if (( EUID == 0 )); then
      echo "multiarch-test.sh package requires a non-root user for isolated config and state" >&2
      exit 2
    fi
    ;;
  *) echo 'usage: build/multiarch-test.sh restore|package' >&2; exit 2 ;;
esac

version="$(sed -n 's/^VERSION="\([^"]*\)"$/\1/p' VERSION)"
printf 'security-update-notify %s\n' "$version" >"$work/expected-version"
archive="dist/security-update-notify-${version}.tar.gz"
tar -xzf "$archive" -C "$work"
package_dir="$work/security-update-notify-$version"
config="$work/runtime.env"
cat >"$config" <<'EOF'
CONFIG_VERSION=4
NOTIFY_CHANNELS=telegram
TELEGRAM_BOT_TOKEN=123456:fake_TOKEN-value
TELEGRAM_CHAT_ID=-100999
HOST_LABEL=golden-host
BACKEND=apt
NOTIFY_LANG=zh
INCLUDE_PUBLIC_IP=0
CHECK_UPDATE_HEALTH=0
CHECK_EOL=0
STALE_UPDATE_DAYS=0
CHECK_SELF_UPDATE=0
EOF
chmod 0600 "$config"
want="$(python3 -I -c "import json; print({x['name']: x['hash'] for x in json.load(open('internal/golden/testdata/scenarios.json'))}['apt-test-reboot-zh'])")"
for arch in "${architectures[@]}"; do
  binary="$package_dir/files/security-update-notify-linux-$arch"
  # Check both the probe exit code (pipefail) and the exact output bytes.
  if ! run_arch "$arch" "$binary" --version | cmp -s - "$work/expected-version"; then
    echo "::error::linux/$arch runtime version probe failed or did not match $version" >&2
    exit 1
  fi
  state_dir="$work/state-$arch"
  mkdir -m 0700 "$state_dir"
  got="$(SECURITY_UPDATE_NOTIFY_ENV="$config" SECURITY_UPDATE_NOTIFY_STATE_DIR="$state_dir" \
    run_arch "$arch" "$binary" --test-reboot --no-dedupe --dry-run | awk -F '\t' '$1 == "HASH" {print $2}')"
  [[ "$got" == "$want" ]] || {
    echo "::error::$arch runtime hash $got != golden $want"
    exit 1
  }
  echo "OK linux/$arch $got"
done
