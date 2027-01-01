#!/usr/bin/env python3
"""Offline bootstrap dispatch tests. Use only synthetic runtimes and a temporary install root."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
MIRROR = "https://dl.ll.cd/security-update-notify"


def executable(path, text):
    path.write_text("#!/bin/bash\nset -eu\n" + text)
    path.chmod(0o755)


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.caller = self.work / "working directory"
        self.caller.mkdir()
        self.host = self.work / "host"
        self.bin = self.host / "usr/local/sbin"
        self.bin.mkdir(parents=True)
        self.runtime = self.bin / "security-update-notify"
        config = self.host / "etc/security-update-notify/telegram.env"
        config.parent.mkdir(parents=True)
        config.write_text("CONFIG_VERSION=4\n")
        self.commands = self.work / "commands"
        self.commands.mkdir()
        fixture_path = shlex.quote(str(self.commands))
        original = (ROOT / "sun.sh").read_text()
        self.script = self.work / "sun.sh"
        changed = original.replace("readonly INSTALL_ROOT=/\n", f"readonly INSTALL_ROOT={shlex.quote(str(self.host))}\n")
        self.assertNotEqual(original, changed)
        # A closed command path prevents actual downloads and package-manager calls.
        changed = changed.replace("readonly SYSTEM_PATH=/usr/sbin:/usr/bin:/sbin:/bin\n",
                                  f"readonly SYSTEM_PATH={fixture_path}\n")
        self.assertIn(f"readonly SYSTEM_PATH={fixture_path}\n", changed)
        self.script.write_text(changed)
        for name in "tar gzip sha256sum mktemp python3 env timeout wc rm mv cat".split():
            (self.commands / name).symlink_to("/usr/bin/" + name)
        executable(self.commands / "uname", "echo x86_64\n")
        executable(self.commands / "curl", "base=" + shlex.quote(str(self.work)) + r"""
[[ "$2" != --help ]] || exit 0
url="${!#}"
echo "$url" >>"$base/requests"
while [[ "$1" != --output ]]; do shift; done
/bin/cp -- "$base/${url##*/}" "$2"
""")
        self.set_mirror("3.3.3")
        (self.work / "latest").write_text('{"tag_name":"v3.3.3"}')
        self.package()

    def set_mirror(self, version):
        data = {"version": version, "tag": "v" + str(version), "base_url": MIRROR + "/v" + str(version)}
        (self.work / "latest.json").write_text(json.dumps(data))

    def installed(self, version):
        executable(self.runtime, "version=" + shlex.quote(version) + r"""
if [[ "$1" == --version ]]; then echo "security-update-notify $version"; exit 0; fi
if [[ "$*" == "status --json" ]]; then printf '{"version":"%s"}\n' "$version"; exit 0; fi
echo "local $version $*"
""")

    def package(self, version="3.3.3"):
        top = "security-update-notify-" + version
        archive = self.work / (top + ".tar.gz")
        runtime = br"""#!/bin/bash
set -eu
if [[ "$*" == "status --json" ]]; then echo '{"version":"3.3.3"}'; exit 0; fi
case "$1" in
  --version) echo "security-update-notify 3.3.3" ;;
  version-newer) [[ "$2" == 3.3.2 || "$2" == 2.3.0 ]] && [[ "$3" == 3.3.3 ]] ;;
  install)
    if [[ "${2:-}" == --env-file ]]; then
      [[ -f "$3" ]] || exit 2
    fi
    echo "candidate install upgrade=${SECURITY_UPDATE_NOTIFY_UPGRADE:-0}"
    ;;
  doctor|status|test|uninstall) echo "candidate $*" ;;
  *) echo 'unexpected candidate action' >&2; exit 9 ;;
esac
"""
        runtime = runtime.replace(b"3.3.3", version.encode())
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in [("VERSION", f'VERSION="{version}"\n'.encode()), ("files/security-update-notify-linux-amd64", runtime)]:
                member = tarfile.TarInfo(top + "/" + name)
                member.size = len(data)
                member.mode = 0o755
                tar.addfile(member, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.work / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n")

        return archive

    def run_script(self, *args, status=0, steps=(), verify="off"):
        cmd = ["/bin/bash", "-p", self.script, "--lang", "en", "--verify-signature", verify, *args]
        log = self.work / "tty"
        if steps:
            driver = [sys.executable, "-I", ROOT / "build/pty-driver.py", "--output", log, "--timeout", "10"]
            for prompt, value in steps:
                driver.extend(["--step", "eof" if value is None else "visible", prompt, "" if value is None else value + "\n"])
            cmd = driver + ["--"] + cmd
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=20, cwd=self.caller,
                           stdin=subprocess.DEVNULL, start_new_session=True)
        output = log.read_text() if steps else p.stdout + p.stderr
        self.assertEqual(p.returncode, status, (args, output))
        return output

    def test_status_json_with_terminal(self):
        self.installed("3.4.0")
        log = self.work / "status-output"
        # No --lang and no answers. The status command must not open a prompt.
        p = subprocess.run(
            [sys.executable, "-I", ROOT / "build/pty-driver.py", "--output", log, "--timeout", "5",
             "--", "/bin/bash", "-p", self.script, "status", "--json"],
            env={"PATH": "/usr/bin:/bin"}, cwd=self.caller, capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, (p.stderr, log.read_text()))
        self.assertEqual(json.loads(log.read_text()), {"version": "3.4.0"})
        self.assertFalse((self.work / "requests").exists())

    def test_local_dispatch(self):
        self.installed("2.3.0")
        self.assertIn("Upgrade the installed SUN", self.run_script("configure", status=1))
        for version in ("2.3.0", "3.3.2", "3.3.3", "3.3.4"):
            self.installed(version)
            self.assertIn(f"local {version} --check-upgrade", self.run_script("check-upgrade"))
        self.assertIn("local 3.3.4 configure notifications", self.run_script("configure", "notifications"))
        self.assertIn("local 3.3.4 configure notifications", self.run_script("install", "--configure-notifications"))
        self.assertIn("Cannot combine", self.run_script("upgrade", "--configure-notifications", status=2))
        for version in ("3.0.0", "3.3.4", "3.4.0", "3.5.0"):
            self.installed(version)
            for action, args in [("doctor", ["--skip-notify"]), ("test", ["--simulate-reboot", "--no-dedupe"]),
                                 ("uninstall", ["--purge-config", "--yes"])]:
                self.assertIn(f"local {version} {action} {' '.join(args)} --lang en", self.run_script(action, *args))
        self.installed("3.4.0")
        self.assertIn("local 3.4.0 status --lang en", self.run_script("status"))
        self.installed("3.3.4")
        self.assertIn("--rescue status", self.run_script("status", status=1))
        self.bin.rename(self.bin.parent / "bin")
        self.bin.symlink_to("bin")
        self.assertIn("local 3.3.4 configure notifications", self.run_script("configure"))
        self.assertFalse((self.work / "requests").exists())

    def test_missing_and_untrusted_local_runtime(self):
        for action in ("configure", "check-upgrade", "upgrade", "doctor", "test", "uninstall", "status"):
            self.assertIn("not installed", self.run_script(action, status=1))
        self.installed("3.3.2")
        self.runtime.chmod(0o775)
        self.assertIn("Cannot safely read", self.run_script("configure", status=1))
        self.runtime.chmod(0o755)
        self.bin.chmod(0o777)
        self.assertIn("Cannot safely read", self.run_script("check-upgrade", status=1))
        self.bin.chmod(0o755)
        self.runtime.rename(self.bin / "target")
        self.runtime.symlink_to("target")
        for action in ("configure", "test", "uninstall", "doctor", "status", "menu"):
            self.assertIn("Cannot safely read", self.run_script(action, status=1))
        self.assertFalse((self.work / "requests").exists())

    def test_menu_help_never_prompts_or_downloads(self):
        self.assertIn("Bootstrap options:", self.run_script("menu", "--help"))
        self.installed("3.1.6")
        self.assertIn("Bootstrap options:", self.run_script("menu", "-h"))
        for version in ("3.2.0", "3.5.0"):
            self.installed(version)
            for flag in ("-h", "--help"):
                self.assertIn(f"local {version} menu {flag} --lang en", self.run_script("menu", flag))
        log = self.work / "menu-help"
        p = subprocess.run(
            [sys.executable, "-I", ROOT / "build/pty-driver.py", "--output", log, "--timeout", "5",
             "--", "/bin/bash", "-p", self.script, "menu", "--help"],
            env={"PATH": "/usr/bin:/bin"}, cwd=self.caller, capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, (p.stderr, log.read_text()))
        self.assertEqual(log.read_text().strip(), "local 3.5.0 menu --help")
        self.assertFalse((self.work / "requests").exists())

    def test_menu(self):
        prompt = "Enter choice [1/0]: "
        output = self.run_script(steps=[(prompt, "x" * 1025), (prompt, "2"), (prompt, "0")])
        self.assertIn("Input is too long", output)
        self.assertIn("Invalid choice", output)
        self.assertIn("--rescue", output)
        self.assertIn("Cancelled", self.run_script("menu", status=2, steps=[(prompt, None)]))
        for version in ("2.3.0", "3.1.6"):
            self.installed(version)
            self.assertIn("--rescue", self.run_script("menu", steps=[(prompt, "0")]))
        for version in ("3.2.0", "3.3.4", "3.4.0", "3.5.0"):
            self.installed(version)
            self.assertIn(f"local {version} menu --lang en", self.run_script("menu"))
            self.assertIn(f"local {version} menu --lang en", self.run_script())
        self.assertFalse((self.work / "requests").exists())
        self.runtime.unlink()
        self.assertIn("candidate install upgrade=0", self.run_script("menu", steps=[(prompt, "1")]))
        self.installed("2.3.0")
        self.assertIn("candidate install upgrade=1", self.run_script("menu", steps=[(prompt, "1")]))

    def test_rescue(self):
        for mode in ("install", "upgrade", "configure", "menu", "check-upgrade"):
            self.assertIn("--rescue requires", self.run_script("--rescue", mode, status=2, verify="required"))
        self.assertIn("Signature verification is required", self.run_script("--rescue", "doctor", status=2))
        self.installed("2.3.0")
        self.assertIn("--rescue uninstall", self.run_script("uninstall", status=1))
        self.assertFalse((self.work / "requests").exists())

        # Sign only this synthetic archive, pin only the test key in the copy.
        for name in "gpg mkdir chmod".split():
            (self.commands / name).symlink_to("/usr/bin/" + name)
        home = self.work / "gpg"
        home.mkdir(mode=0o700)
        def gpg(*args):
            return subprocess.check_output(
                ["gpg", "--no-options", "--batch", "--no-tty", "--homedir", home,
                 "--pinentry-mode", "loopback", "--passphrase", "", *args],
                stderr=subprocess.PIPE, text=True, timeout=15)
        gpg("--quick-generate-key", "Rescue fixture <fixture@example.invalid>", "ed25519", "sign", "1d")
        pin = next(row.split(":")[9] for row in gpg("--with-colons", "--list-keys").splitlines() if row.startswith("fpr:"))
        archive = self.package("3.5.0")
        self.set_mirror("3.5.0")
        gpg("--armor", "--detach-sign", archive)
        source = re.sub(r'RELEASE_SIGNING_FINGERPRINT="[A-F0-9]+"', f'RELEASE_SIGNING_FINGERPRINT="{pin}"', self.script.read_text())
        source = re.sub(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
                        gpg("--armor", "--export", pin).strip(), source, flags=re.S)
        self.script.write_text(source)
        for mode in ("uninstall", "doctor", "status", "test"):
            output = self.run_script("--rescue", mode, "--help", verify="required")
            self.assertIn("Signature verified", output)
            self.assertIn(f"candidate {mode} --help --lang en", output)
            self.runtime.unlink(missing_ok=True)
        p = subprocess.run(
            ["/bin/bash", "-p", self.script, "--rescue", "status", "--json"],
            env={"PATH": "/usr/bin:/bin"}, cwd=self.caller, capture_output=True, text=True,
            stdin=subprocess.DEVNULL, start_new_session=True, timeout=20)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout), {"version": "3.5.0"})
        self.assertIn(f"{MIRROR}/v3.5.0/{archive.name}", p.stderr)
        Path(str(archive) + ".asc").write_text("invalid")
        output = self.run_script("--rescue", "doctor", verify="auto", status=1)
        self.assertIn("Signature verification failed", output)
        self.assertNotIn("candidate doctor", output)

    def test_upgrade(self):
        for version in ("3.3.2", "3.3.3", "2.3.0"):
            self.installed(version)
            self.assertIn("candidate install upgrade=1", self.run_script("upgrade"))
        self.installed("3.3.4")
        for action in ("install", "upgrade"):
            output = self.run_script(action, status=1)
            self.assertIn("Refusing downgrade", output)
            self.assertNotIn("candidate install", output)
        self.installed("unknown")
        self.assertIn("Cannot safely read", self.run_script("upgrade", status=1))

    def test_relative_env_file(self):
        config = self.caller / "test config.env"
        config.write_text("NOTIFY_LANG=en\n")
        for path in ("./test config.env", str(config)):
            self.assertIn("candidate install upgrade=0", self.run_script("install", "--env-file", path))
        self.run_script("install", "--env-file", "./missing.env", status=2)

    def test_version_fallback(self):
        for version in ("dev", "v3.3.3", "3..3", "3.3.3-01", "3.3.3\n", "3_3", 3):
            self.set_mirror(version)
            output = self.run_script("install")
            self.assertIn("falling back to GitHub", output)
            self.assertIn("candidate install upgrade=0", output)
        self.set_mirror("dev")
        for tag in ("3.3.3", "vv3.3.3", "v3.3.3-01"):
            (self.work / "latest").write_text(json.dumps({"tag_name": tag}))
            self.assertNotIn("candidate install", self.run_script("install", status=1))


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("bootstrap dispatch test requires the same root-owned fixtures as bootstrap-test.sh")
    unittest.main()
